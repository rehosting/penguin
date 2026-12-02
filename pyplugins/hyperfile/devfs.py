import os

from penguin import Plugin, plugins
from penguin.common import yaml
from hyper.portal import (PortalCmd, PortalOpError, log_portal_op_failure, portal_errno,
                          portal_errno_name, portal_result_kind)
from hyper.consts import HYPER_OP as hop
from typing import List, Dict, Generator, Optional, Tuple
from hyperfile.models.base import DevFile

# record_failure() default: no portal op result (None is a real one, WRITE_FAIL).
_NO_OP_RESULT = object()

# Every /dev node penguin failed to create, with the reason. Written at init
# (empty) and rewritten on each failure, so "devfs ran, nothing failed" ({})
# is distinguishable from "devfs never ran" (no file). See penguin#847/#931.
DEVFS_FAILURES_FILE = "devfs_failures.yaml"


class Devfs(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.proj_dir = self.get_arg("proj_dir")
        self._pending_devfs: List[Tuple[str, DevFile, int, int]] = []
        self._devfs: Dict[str, DevFile] = {}

        # Cache for directory IDs (path -> id). Root "" is ID 0.
        self._dev_dirs: Dict[str, int] = {"": 0}

        # Every ancestor directory of a registered node (relative to /dev).
        # A /dev path cannot be both a device node and a directory, so a new
        # node at one of these, or under an existing node, is refused.
        self._dev_parents: Dict[str, str] = {}

        # path (/dev/...) -> {"reason": ..., ...}; see DEVFS_FAILURES_FILE.
        self.failures: Dict[str, dict] = {}
        self._write_failures()

        plugins.portal.register_interrupt_handler(
            "devfs", self._hyperdevfs_interrupt_handler)
        self._is_32bit = self.panda.bits == 32

    def _get_overridden_methods(self, devfs_file: DevFile) -> Dict[str, callable]:
        base = DevFile
        overridden = {}
        for name in [
            "open", "read", "read_iter", "write", "write_iter", "lseek", "release", "poll",
            "ioctl", "compat_ioctl", "mmap", "get_unmapped_area",
            "flush", "fsync", "fasync", "lock"
        ]:
            meth = getattr(devfs_file, name, None)
            base_meth = getattr(base, name, None)
            # Check if method is overridden (different code object)
            if (
                meth is not None and base_meth is not None
                and hasattr(meth, "__code__") and hasattr(base_meth, "__code__")
                and meth.__code__ is not base_meth.__code__
            ):
                overridden[name] = meth
        '''
        compat_ioctl runs on 64-bit systems in a 32-bit context
        We auto-register it for 64-bit systems if they don't override it
        '''
        if not self._is_32bit:
            if "ioctl" in overridden and "compat_ioctl" not in overridden:
                overridden["compat_ioctl"] = overridden["ioctl"]
        return overridden

    def _make_ops_struct(self, devfs_file: DevFile):
        """
        Build an igloo_dev_ops struct with function pointers for only the overridden methods,
        extracting the exact function signature from DWARF metadata.
        """
        kffi = plugins.kffi
        overridden = self._get_overridden_methods(devfs_file)

        # Look up the struct definition in dwarffi to extract signatures
        dev_ops_type = kffi.ffi.get_type("struct igloo_dev_ops")

        # Build the initialization dictionary dynamically
        init_data = {}
        for name, fn in overridden.items():
            op_signature = None
            if dev_ops_type and name in dev_ops_type.members:
                member_type = dev_ops_type.members[name].type_info

                # Function pointers are stored as pointers to functions.
                # We must unwrap the pointer layer so kffi sees the raw function signature.
                if member_type and member_type.get("kind") == "pointer":
                    op_signature = member_type.get("subtype")
                else:
                    op_signature = member_type

            # Register the callback with the explicit signature found in DWARF
            init_data[name] = yield from kffi.callback(fn, func_type=op_signature)

        return kffi.new("struct igloo_dev_ops", init_data)

    def register(self, devfs_file: DevFile, path: Optional[str] = None, major: Optional[int] = None, minor: Optional[int] = None):
        return self.register_devfs(devfs_file, path, major, minor)

    def register_devfs(self, devfs_file: DevFile, path: Optional[str] = None, major: Optional[int] = None, minor: Optional[int] = None):
        """
        Register a DevFile for later portal registration.
        """
        raw_path = path if path else getattr(devfs_file, "PATH", None)
        if not raw_path:
            raise ValueError("DevFile must define PATH or define it in register_devfs")
        devfs_file.PATH = raw_path

        plugins.netdevs.ensure_netdev_from_path(devfs_file.full_path)

        fname = devfs_file.fs_relative_path

        major_num = major if major is not None else getattr(devfs_file, "MAJOR", -1)
        minor_num = minor if minor is not None else getattr(devfs_file, "MINOR", 0)

        if fname in self._devfs:
            raise ValueError(f"Cannot register '{fname}': A devfs file is already registered at this path.")

        conflict = self._path_conflict(fname)
        if conflict is not None:
            # Registering both would make one of them silently unusable:
            # devtmpfs can't create /dev/X/Y when /dev/X is a device node, and
            # if /dev/X/Y goes first then /dev/X is a directory and opening
            # the "device" yields EISDIR / ENOTTY (penguin#931). Refuse the
            # later one, loudly.
            self.record_failure(
                f"/dev/{fname}",
                f"conflicts with /dev/{conflict}, which is already registered: a /dev "
                "path can't be both a device node and a directory. Not registering "
                f"/dev/{fname}.",
                conflicts_with=f"/dev/{conflict}",
            )
            return

        parts = fname.split("/")
        for i in range(1, len(parts)):
            self._dev_parents.setdefault("/".join(parts[:i]), fname)

        # Check against the 4-tuple format (fname, devfs_file, major, minor)
        if not any(f == fname for f, _, _, _ in self._pending_devfs):
            plugins.portal.queue_interrupt("devfs")
            self._pending_devfs.append(
                (fname, devfs_file, major_num, minor_num))

        self._devfs[fname] = devfs_file

    def _path_conflict(self, fname: str) -> Optional[str]:
        """
        Return a registered devfs path (relative to /dev) that can't coexist
        with ``fname``, or None. ``fname`` conflicts with a registered node it
        would sit under, and with a registered node that would sit under it.
        """
        if fname in self._dev_parents:
            return self._dev_parents[fname]
        parts = fname.split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            if parent in self._devfs:
                return parent
        return None

    def record_failure(self, path: str, reason: str, *, op_result=_NO_OP_RESULT,
                       op_what: Optional[str] = None, **details) -> None:
        """
        Record that the /dev node ``path`` was not created, log it, and
        rewrite ``devfs_failures.yaml``. Also used by the pseudofiles plugin
        for config entries it drops.

        ``op_result`` is the failed portal op's result (or a PortalOpError)
        when the driver answered: its decoded kind and errno go in the record,
        and it is logged by log_portal_op_failure (a refusal by design is a
        warning, anything else an error) as ``op_what``. Without it the
        failure is logged at error level.
        """
        entry = {"reason": reason}
        if op_result is _NO_OP_RESULT:
            self.logger.error(f"devfs: {path} not created: {reason}")
        else:
            log_portal_op_failure(self.logger, op_what or f"devfs '{path}'", op_result)
            raw = op_result.result if isinstance(op_result, PortalOpError) else op_result
            err = portal_errno(raw)
            entry["kind"] = portal_result_kind(raw)
            entry["errno"] = err
            entry["errno_name"] = portal_errno_name(err)
        entry.update(details)
        self.failures[path] = entry
        self._write_failures()

    def _write_failures(self) -> None:
        if not self.outdir:
            return
        try:
            with open(os.path.join(self.outdir, DEVFS_FAILURES_FILE), "w") as f:
                yaml.dump(self.failures, f, sort_keys=True)
        except OSError as e:
            self.logger.warning(f"Could not write {DEVFS_FAILURES_FILE}: {e}")

    def _split_dev_path(self, path: str) -> Tuple[str, str]:
        """
        Splits 'a/b/c' into ('a/b', 'c'). Returns ('', 'c') if no slashes.
        """
        path = path.strip("/")
        if "/" in path:
            parent, fname = path.rsplit("/", 1)
            return parent, fname
        else:
            return "", path

    def _get_or_create_dev_dir(self, dir_path: str) -> Generator[int, None, int]:
        """
        Recursively creates directories via portal and returns the ID of the final directory.
        """
        parts = [p for p in dir_path.strip("/").split("/") if p]
        if not parts:
            return 0  # Root

        parent_id = 0
        cur_path = ""

        for part in parts:
            cur_path = cur_path + "/" + part if cur_path else part

            # Use cache if available
            if cur_path in self._dev_dirs:
                parent_id = self._dev_dirs[cur_path]
                continue

            kffi = plugins.kffi
            init_data = {
                "name": part.encode("latin-1", errors="ignore"),
                "parent_id": parent_id,
                "replace": 0
            }

            req = kffi.new("struct portal_devfs_dir_req", init_data)
            req_bytes = bytes(req)

            # Ensure HYPER_OP_DEVFS_CREATE_OR_LOOKUP_DIR is defined in your hop consts
            result = yield PortalCmd(
                hop.HYPER_OP_DEVFS_CREATE_OR_LOOKUP_DIR,
                0,
                len(req_bytes),
                None,
                req_bytes
            )

            # Dir ids may be 0 here (the existing check accepted it); only an
            # errno, None or a negative value is a failure.
            if result is None or portal_errno(result) is not None or result < 0:
                raise PortalOpError("devfs dir", cur_path, result)

            self._dev_dirs[cur_path] = result
            parent_id = result

        return parent_id

    def _register_devfs(self, devfs_list: List[Tuple[str, DevFile, int, int]]) -> Generator[int, None, None]:
        for fname, devfs_file, major, minor in devfs_list:

            # 1. Resolve path hierarchy
            parent_dir, file_name = self._split_dev_path(fname)

            try:
                parent_id = yield from self._get_or_create_dev_dir(parent_dir)
            except PortalOpError as e:
                self.record_failure(
                    f"/dev/{fname}", str(e), op_result=e,
                    op_what=f"devfs '{fname}' (dir '{e.path}')")
                continue
            except RuntimeError as e:
                self.record_failure(f"/dev/{fname}", str(e))
                continue

            # Validate final filename (should be flat now)
            if not file_name or "/" in file_name:
                self.record_failure(f"/dev/{fname}", f"invalid device name '{file_name}'")
                continue

            ops = yield from self._make_ops_struct(devfs_file)
            kffi = plugins.kffi
            mmap_phys_addr = self._mmap_phys_addr(devfs_file)
            support_mmap = any(
                (
                    getattr(devfs_file, "SUPPORT_MMAP", False),
                    mmap_phys_addr,
                )
            )

            init_data = {
                "name": file_name.encode("latin-1", errors="ignore"),
                "major": major,
                "minor": minor,
                "ops": ops,
                "replace": 1,
                # Dwarffi safely ignores keys that don't exist on the target struct,
                # entirely replacing the need for 'hasattr(req, "parent_id")' checks!
                "parent_id": parent_id,
                "size": getattr(devfs_file, "SIZE", 0),
                "mode": getattr(devfs_file, "MODE", 0o666),
                "support_mmap": 1 if support_mmap else 0,
                "is_block": 1 if getattr(devfs_file, "IS_BLOCK", False) else 0,
                "logical_block_size": getattr(devfs_file, "LOGICAL_BLOCK_SIZE", 512),
                # Periodic poll heartbeat cadence (PollPeriodic sets this; 0 =
                # disabled). dwarffi drops keys the target struct lacks, so this
                # is a no-op against a driver that predates the field.
                "poll_interval_ms": int(getattr(devfs_file, "POLL_INTERVAL_MS", 0) or 0),
            }
            if mmap_phys_addr:
                init_data["mmap_phys_addr"] = mmap_phys_addr

            req = kffi.new("struct portal_devfs_create_req", init_data)
            req_bytes = bytes(req)

            result = yield PortalCmd(
                hop.HYPER_OP_DEVFS_CREATE_DEVICE,
                0,
                len(req_bytes),
                None,
                req_bytes
            )

            # A successful create returns a positive entry id. Anything else
            # (WRITE_FAIL, which reaches us as None, 0 from an old driver, or
            # -errno) is a failure; the decoded errno goes in the record.
            if portal_result_kind(result) != "ok":
                self.record_failure(
                    f"/dev/{fname}",
                    "the guest driver refused to create the device (see the "
                    "guest console for the kernel's reason, e.g. no free device "
                    "numbers or a name that already exists)",
                    op_result=result, op_what=f"devfs device '{fname}'",
                    major=major, minor=minor,
                )
                continue

            self.logger.debug(f"Registered devfs device '{fname}' with kernel")

    def _mmap_phys_addr(self, devfs_file: DevFile) -> int:
        if not self._supports_default_mmap(devfs_file):
            return 0
        if "qemu_mem" not in plugins:
            return 0
        qemu_mem = plugins.get_plugin_by_name("qemu_mem")
        return qemu_mem.allocate_file(devfs_file)

    def _supports_default_mmap(self, devfs_file: DevFile) -> bool:
        return any(
            (
                getattr(devfs_file, "SUPPORT_MMAP", False),
                getattr(devfs_file, "SIZE", 0),
            )
        ) and not devfs_file._is_overridden("mmap")

    def _hyperdevfs_interrupt_handler(self) -> Generator[bool, None, bool]:
        if not self._pending_devfs:
            return False

        # Honor the portal's per-window install budget so a large batch of
        # device installs is spread across interrupt windows instead of
        # flooding the portal in one go (see portal.take_install_budget).
        while self._pending_devfs and plugins.portal.take_install_budget():
            devfs = self._pending_devfs.pop(0)
            yield from self._register_devfs([devfs])
        if self._pending_devfs:
            plugins.portal.queue_interrupt("devfs")
        return False

    def uninit(self):
        self._write_failures()
