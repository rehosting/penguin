from penguin import Plugin, plugins
from hyper.portal import (PortalCmd, PortalOpError, portal_errno,
                          portal_errno_name, portal_result_kind,
                          pseudofile_abi_fields)
from hyper.consts import HYPER_OP as hop
from typing import List, Dict, Generator, Optional, Tuple
from hyperfile.models.base import SysFile


class SysfsDirError(PortalOpError):
    """A sysfs dir component could not be looked up or created."""

    def __init__(self, path: str, result):
        super().__init__("sysfs dir", path, result)


class Sysfs(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.proj_dir = self.get_arg("proj_dir")
        self._pending_sysfs: List[Tuple[str, SysFile, int]] = []
        self._sysfs: Dict[str, SysFile] = {}
        self._sysfs_dirs: Dict[str, int] = {}  # path -> dir id
        # fname -> (file, mode): waiting for a netdev event to retry (-EAGAIN)
        self._deferred_sysfs: Dict[str, Tuple[SysFile, int]] = {}
        self._defer_attempts: Dict[str, int] = {}
        self._deferred_seq: Optional[int] = None
        self._refused_dirs = set()  # dir paths already warned about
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

    def _make_ops_struct(self, sysfs_file: SysFile):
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
            init_data[name] = yield from kffi.callback(fn, func_type=op_signature)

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

    def _abi_fields(self) -> dict:
        """host_abi for this driver's request struct (see pseudofile_abi_fields)."""
        return pseudofile_abi_fields(
            plugins.kffi, "struct portal_sysfs_create_req", self.logger)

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
                    "path": part.encode("latin-1", errors="ignore"),
                    **self._abi_fields(),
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
                if portal_result_kind(result) != "ok":
                    raise SysfsDirError(cur_path, result)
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

    def _forget_dirs(self, dir_path: str) -> None:
        """Drop cached dir ids at and below ``dir_path`` (the kernel removed it)."""
        dir_path = dir_path.strip("/")
        for p in list(self._sysfs_dirs):
            if p == dir_path or p.startswith(dir_path + "/"):
                del self._sysfs_dirs[p]

    def _defer(self, fname: str, sysfs_file: SysFile, mode: int, why: str) -> None:
        # Retried once per guest netdev event, for the whole run, with no cap:
        # a cap counts other interfaces' events (a firmware that brings up
        # many interfaces before br0 would exhaust it), and a retry costs one
        # portal op per deferred entry per event.
        attempts = self._defer_attempts.get(fname, 0) + 1
        self._defer_attempts[fname] = attempts
        if attempts == 1:
            self.logger.info(
                f"Deferring sysfs '{fname}': {why}; will retry when the guest "
                f"registers a network interface")
        else:
            self.logger.debug(f"Still deferring sysfs '{fname}' (attempt {attempts}): {why}")
        self._deferred_sysfs[fname] = (sysfs_file, mode)
        if self._deferred_seq is None:
            self._deferred_seq = getattr(plugins.portal, "netdev_event_seq", 0)
        subscribe = getattr(plugins.portal, "subscribe_netdev_events", None)
        if callable(subscribe):
            subscribe("sysfs")

    def _retry_deferred(self) -> None:
        """Move deferred entries back to pending if a netdev appeared since."""
        if not self._deferred_sysfs:
            return
        seq = getattr(plugins.portal, "netdev_event_seq", 0)
        if seq == self._deferred_seq:
            return
        self._deferred_seq = seq
        for fname, (sysfs_file, mode) in self._deferred_sysfs.items():
            self._pending_sysfs.append((fname, sysfs_file, mode))
        self._deferred_sysfs.clear()

    def _dir_failed(self, fname: str, sysfs_file: SysFile, mode: int,
                    e: SysfsDirError) -> None:
        if e.kind == "refused":
            if e.path not in self._refused_dirs:
                self._refused_dirs.add(e.path)
                self.logger.warning(
                    f"Cannot model sysfs '{fname}': the kernel owns "
                    f"/sys/{e.path} and the driver refused it "
                    f"({portal_errno_name(e.errno)}); skipping")
            else:
                self.logger.debug(f"Skipping sysfs '{fname}': /sys/{e.path} refused")
        elif e.kind == "defer":
            self._defer(fname, sysfs_file, mode,
                        f"/sys/{e.path} does not exist yet")
        else:
            self.logger.error(f"Skipping sysfs '{fname}': {e}")

    def _register_one(self, fname: str, sysfs_file: SysFile, mode: int) -> Generator:
        """
        Register one sysfs file; failures are logged, never raised.

        A cached dir id goes stale when the kernel removes the dir (ip link
        del), and the ids above it may be stale too. If the interface is back
        already, no later netdev event says so. So walk the path again at once:
        each try drops at least one stale id, and ends with the file created or
        with -EAGAIN for an interface that doesn't exist.
        """
        for _ in range(fname.count("/") + 1):
            gone = yield from self._try_register(fname, sysfs_file, mode)
            if not gone:
                return
            self._forget_dirs(gone)
        self._defer(fname, sysfs_file, mode, f"the kernel removed /sys/{gone}")

    def _try_register(self, fname: str, sysfs_file: SysFile, mode: int) -> Generator:
        """
        One try for _register_one(). Returns the path of a cached dir that the
        kernel has removed, else None (created, or the failure was handled).
        """
        # Require at least one directory level (e.g., "foo/bar")
        norm_path = fname.strip("/")
        if "/" not in norm_path:
            self.logger.error(
                f"Cannot register sysfs file '{fname}': must be in a directory (e.g., 'foo/bar')."
            )
            return

        parent_dir, file_name = self._split_sysfs_path(fname)
        try:
            parent_id = yield from self._get_or_create_sysfs_dir(parent_dir)
        except SysfsDirError as e:
            if e.kind == "gone":
                return e.path.rsplit("/", 1)[0]
            self._dir_failed(fname, sysfs_file, mode, e)
            return

        if not file_name or "/" in file_name:
            self.logger.error(
                f"Invalid sysfs file name: '{file_name}' from path '{fname}'")
            return

        ops = yield from self._make_ops_struct(sysfs_file)
        kffi = plugins.kffi

        init_data = {
            "path": file_name.encode("latin-1", errors="ignore"),
            "ops": ops,
            "parent_id": parent_id,
            "replace": 1,
            "mode": mode,
            **self._abi_fields(),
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
        kind = portal_result_kind(result)
        if kind == "ok":
            self._defer_attempts.pop(fname, None)
            self.logger.debug(f"Registered sysfs '{fname}' with kernel")
        elif kind == "refused":
            self.logger.warning(
                f"Cannot model sysfs '{fname}' in kernel-owned /sys/{parent_dir}: "
                f"the driver refused it ({portal_errno_name(portal_errno(result))}); skipping")
        elif kind == "defer":
            self._defer(fname, sysfs_file, mode, f"/sys/{parent_dir} is not ready")
        elif kind == "gone":
            return parent_dir
        else:
            self.logger.error(
                f"Failed to register sysfs '{fname}' "
                f"({portal_errno_name(portal_errno(result))})")

    def _register_sysfs(self, sysfs_list: List[Tuple[str, SysFile, int]]) -> Generator[int, None, None]:
        for fname, sysfs_file, mode in sysfs_list:
            # One bad entry must not drop the rest of the batch.
            try:
                yield from self._register_one(fname, sysfs_file, mode)
            except Exception as e:
                self.logger.error(
                    f"Skipping sysfs '{fname}': {type(e).__name__}: {e}")

    def _drain_pending_netdevs(self) -> Generator:
        """Register pending netdevs first, so /sys/class/net/<if> exists
        before we resolve paths under it (same as the sysctl handler)."""
        netdevs = getattr(plugins, "netdevs", None)
        pending = getattr(netdevs, "_pending_netdevs", None) if netdevs else None
        if isinstance(pending, list) and pending:
            yield from netdevs._netdevs_interrupt_handler()

    def _hypersysfs_interrupt_handler(self) -> Generator[bool, None, bool]:
        yield from self._drain_pending_netdevs()
        self._retry_deferred()
        if not self._deferred_sysfs:
            unsubscribe = getattr(plugins.portal, "unsubscribe_netdev_events", None)
            if callable(unsubscribe) and not self._pending_sysfs:
                unsubscribe("sysfs")
        if not self._pending_sysfs:
            return False

        # Honor the portal's per-window install budget (see portal docstring).
        while self._pending_sysfs and plugins.portal.take_install_budget():
            sysfs = self._pending_sysfs.pop(0)
            yield from self._register_sysfs([sysfs])
        if self._pending_sysfs:
            plugins.portal.queue_interrupt("sysfs")
        return False

    def uninit(self) -> None:
        if self._deferred_sysfs:
            self.logger.warning(
                "sysfs entries still waiting for their parent at exit: "
                + ", ".join(sorted(self._deferred_sysfs)))
