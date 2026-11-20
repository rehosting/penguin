from penguin import Plugin, plugins
from hyper.portal import PortalCmd
from hyper.consts import HYPER_OP as hop
from hyper.restore import run_now
from typing import List, Dict, Generator, Optional, Tuple
from hyperfile.models.base import SysFile


class Sysfs(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.proj_dir = self.get_arg("proj_dir")
        self._pending_sysfs: List[Tuple[str, SysFile, int]] = []
        self._sysfs: Dict[str, SysFile] = {}
        self._sysfs_dirs: Dict[str, int] = {}  # path -> dir id
        # Files the guest holds, and those a snapshot this run booted from
        # holds (see hyper/restore.py)
        self._created = set()
        self._restored = set()
        plugins.portal.register_interrupt_handler(
            "sysfs", self._hypersysfs_interrupt_handler)

    def _get_overridden_methods(self, sysfs_file: SysFile) -> Dict[str, callable]:
        base = SysFile
        overridden = {}
        for name in ["show", "store"]:
            meth = getattr(sysfs_file, name, None)
            base_meth = getattr(base, name, None)
            if (
                meth is not None and base_meth is not None
                and hasattr(meth, "__code__") and hasattr(base_meth, "__code__")
                and meth.__code__ is not base_meth.__code__
            ):
                overridden[name] = meth
        return overridden

    def _make_ops_struct(self, sysfs_file: SysFile, fname: str):
        """
        Build an igloo_sysfs_ops struct with function pointers for only the overridden methods,
        extracting the exact function signature from DWARF metadata.
        """
        kffi = plugins.kffi
        overridden = self._get_overridden_methods(sysfs_file)

        # Look up the struct definition in dwarffi to extract signatures
        sysfs_ops_type = kffi.ffi.get_type("struct igloo_sysfs_ops")

        # Build the initialization dictionary dynamically
        init_data = {}
        for name, fn in overridden.items():
            op_signature = None
            if sysfs_ops_type and name in sysfs_ops_type.members:
                member_type = sysfs_ops_type.members[name].type_info

                # Function pointers are stored as pointers to functions.
                # We must unwrap the pointer layer so kffi sees the raw function signature.
                if member_type and member_type.get("kind") == "pointer":
                    op_signature = member_type.get("subtype")
                else:
                    op_signature = member_type

            # Pass the unwrapped function signature into kffi callback registration
            init_data[name] = yield from kffi.callback(
                fn, func_type=op_signature, key=f"sysfs:{fname}:{name}")

        return kffi.new("struct igloo_sysfs_ops", init_data)

    def register(self, sysfs_file: SysFile, path: Optional[str] = None, mode: int = 0o644):
        return self.register_sysfs(sysfs_file, path, mode)

    def register_sysfs(self, sysfs_file: SysFile, path: Optional[str] = None, mode: int = 0o644):
        raw_path = path if path else getattr(sysfs_file, "PATH", None)
        if not raw_path:
            raise ValueError("SysFile must define PATH or define it in register_sysfs")
        sysfs_file.PATH = raw_path
        plugins.netdevs.ensure_netdev_from_path(sysfs_file.full_path)
        fname = sysfs_file.fs_relative_path
        if fname not in self._sysfs and sysfs_file not in [f for _, f, _ in self._pending_sysfs]:
            plugins.portal.queue_interrupt("sysfs")
            self._pending_sysfs.append((fname, sysfs_file, mode))
        self._sysfs[fname] = sysfs_file

    def _get_or_create_sysfs_dir(self, dir_path: str) -> Generator[int, None, int]:
        parts = [p for p in dir_path.strip("/").split("/") if p]
        if not parts:
            self._sysfs_dirs[""] = 0
            return 0
        parent_id = 0
        cur_path = ""
        for part in parts:
            cur_path = cur_path + "/" + part if cur_path else part
            if cur_path in self._sysfs_dirs:
                parent_id = self._sysfs_dirs[cur_path]
            else:
                kffi = plugins.kffi

                init_data = {
                    "parent_id": parent_id,
                    "replace": 0,
                    "mode": 0o755,
                    "path": part.encode("latin-1", errors="ignore")
                }

                req = kffi.new("struct portal_sysfs_create_req", init_data)
                req_bytes = bytes(req)

                result = yield PortalCmd(
                    hop.HYPER_OP_SYSFS_CREATE_OR_LOOKUP_DIR,
                    0,
                    len(req_bytes),
                    None,
                    req_bytes
                )
                if not result or result < 0:
                    raise RuntimeError(
                        f"Failed to create/lookup sysfs dir '{cur_path}'")
                self._sysfs_dirs[cur_path] = result
                parent_id = result
        return parent_id

    def _split_sysfs_path(self, path: str):
        path = path.strip("/")
        if "/" in path:
            parent, fname = path.rsplit("/", 1)
            return parent, fname
        else:
            return "", path

    def _register_sysfs(self, sysfs_list: List[Tuple[str, SysFile, int]]) -> Generator[int, None, None]:
        for fname, sysfs_file, mode in sysfs_list:
            if fname in self._restored:
                # The guest has it: just take its trampolines over.
                yield from self._make_ops_struct(sysfs_file, fname)
                self._created.add(fname)
                continue
            # Require at least one directory level (e.g., "foo/bar")
            norm_path = fname.strip("/")
            if "/" not in norm_path:
                self.logger.error(
                    f"Cannot register sysfs file '{fname}': must be in a directory (e.g., 'foo/bar')."
                )
                continue

            parent_dir, file_name = self._split_sysfs_path(fname)
            parent_id = yield from self._get_or_create_sysfs_dir(parent_dir)

            if not file_name or "/" in file_name:
                self.logger.error(
                    f"Invalid sysfs file name: '{file_name}' from path '{fname}'")
                continue

            ops = yield from self._make_ops_struct(sysfs_file, fname)
            kffi = plugins.kffi

            init_data = {
                "path": file_name.encode("latin-1", errors="ignore"),
                "ops": ops,
                "parent_id": parent_id,
                "replace": 1,
                "mode": mode
            }

            req = kffi.new("struct portal_sysfs_create_req", init_data)
            req_bytes = bytes(req)

            result = yield PortalCmd(
                hop.HYPER_OP_SYSFS_CREATE_FILE,
                0,
                len(req_bytes),
                None,
                req_bytes
            )
            if result == 0 or result is None:
                self.logger.error(
                    f"Failed to register sysfs '{fname}' (kernel returned 0)")
                continue
            self._created.add(fname)
            self.logger.debug(f"Registered sysfs '{fname}' with kernel")

    def save_state(self):
        """The files and directories the guest holds."""
        if not self._created:
            return None
        return {"files": sorted(self._created), "dirs": self._sysfs_dirs}

    def load_state(self, data) -> None:
        self._restored = set(data.get("files", []))
        self._sysfs_dirs.update(data.get("dirs", {}))

    def on_restore(self, tag: str) -> None:
        """Serve the snapshot's files before the guest runs."""
        done = []
        for entry in self._pending_sysfs:
            if entry[0] in self._restored:
                try:
                    run_now(self._register_sysfs([entry]))
                    done.append(entry)
                except RuntimeError:
                    pass    # a new trampoline: the interrupt handler does it
        self._pending_sysfs = [e for e in self._pending_sysfs if e not in done]
        self.logger.info("restore: %d sysfs files taken over", len(done))

    def _hypersysfs_interrupt_handler(self) -> Generator[bool, None, bool]:
        if not self._pending_sysfs:
            return False

        # Honor the portal's per-window install budget (see portal docstring).
        while self._pending_sysfs and plugins.portal.take_install_budget():
            sysfs = self._pending_sysfs.pop(0)
            yield from self._register_sysfs([sysfs])
        if self._pending_sysfs:
            plugins.portal.queue_interrupt("sysfs")
        return False
