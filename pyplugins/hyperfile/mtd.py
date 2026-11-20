import os
import re
import io
import inspect
from typing import Dict
from pydantic import Field
from penguin import Plugin, plugins, PluginArgs
from hyper.portal import PortalCmd
from hyper.consts import HYPER_OP as hop
from hyper.restore import run_now
from hyperfile.models.base import MtdDevice


class MTD(Plugin):
    class Args(PluginArgs):
        devices: Dict = Field(
            default={}, description="MTD device definitions keyed by name (geometry, model, backing file, etc.)."
        )
        pseudofiles: Dict = Field(
            default={}, description="Legacy pseudofiles block; /dev/mtdX entries are migrated into native MTD devices."
        )

    def __init__(self):
        # Fetch configurations (accounting for global conf fallback)
        conf = self.get_arg("conf") or {}
        self.proj_dir = self.get_arg("proj_dir")
        self.config = self.get_arg("devices") or conf.get("devices") or {}
        self.pseudofiles = self.get_arg(
            "pseudofiles") or conf.get("pseudofiles") or {}

        if not isinstance(self.config, dict):
            self.config = {}
        if not isinstance(self.pseudofiles, dict):
            self.pseudofiles = {}

        # Backwards Compatibility: Migrate legacy pseudofiles MTDs
        self._migrate_pseudofiles()

        self.internal_devices = self._validate_and_build(self.config)

        # Registries
        # { mtd_id: file_object } (Legacy YAML)
        self._handles = {}
        # { mtd_id: MtdDevice } (OOP dynamic)
        self._mtd_objects = {}
        self._registered_mtds = []          # Queue for dynamic registrations

        # State & CFFI
        self._initialized = False
        self._c_callbacks = []
        self._cb_ptrs = {}  # { 'read': int_addr, ... }
        # Device name -> mtd id, of those the guest holds, and of those a
        # snapshot this run booted from holds (see hyper/restore.py)
        self._created = {}
        self._restored = None

        plugins.portal.register_interrupt_handler(
            "mtd", self._mtd_interrupt_handler)

        if self.internal_devices:
            plugins.portal.queue_interrupt("mtd")

    def register(self, dev: MtdDevice):
        return self.register_mtd(dev)

    def register_mtd(self, dev: MtdDevice):
        """Dynamically queue a new object-oriented MTD device for registration."""
        self._registered_mtds.append(dev)
        # Only queue an interrupt if one isn't already pending
        if not any(interrupt == "mtd" for interrupt in plugins.portal._pending_interrupts):
            plugins.portal.queue_interrupt("mtd")

    def _migrate_pseudofiles(self):
        """
        Scans the legacy pseudofiles block for /dev/mtdX definitions and
        dynamically injects them into the native MTD devices configuration.
        """
        for path, details in list(self.pseudofiles.items()):
            match = re.match(r"^/dev/mtd(\d+)$", path)
            if match:
                mtd_id = int(match.group(1))
                name = details.get("name", f"mtd{mtd_id}")
                read_model = details.get("read", {}).get("model", "zeros")

                dev_config = {
                    "id": mtd_id,
                    "name": name,
                }

                # Convert const_buf string payloads to byte arrays
                if read_model in ("const_buf", "return_const"):
                    dev_config["model"] = "const_buf"
                    val = details["read"].get("val", b"")
                    if isinstance(val, str):
                        val = val.encode('utf-8')
                    dev_config["val"] = val
                else:
                    dev_config["model"] = "zeros"

                # Merge into the native MTD configuration
                self.config[name] = dev_config

    # -------------------------------------------------------------------------
    # Guest -> Host Callbacks
    # -------------------------------------------------------------------------

    def _mtd_read(self, ptregs, mtd_id, offset, length, buf_ptr):
        """Called by Guest Kernel to read data from Host file."""
        mtd_id_val = int(mtd_id)

        # 1. Check for OOP MtdDevice
        dev = self._mtd_objects.get(mtd_id_val)
        if dev:
            try:
                ptregs.retval = 0
                # Pass raw arguments to maintain type context (BoundTypeInstance/Ptr)
                res = dev.read(ptregs, offset, length, buf_ptr)
                if inspect.isgenerator(res):
                    ret = yield from res
                else:
                    ret = res
                return ret if ret is not None else getattr(ptregs, 'retval', 0)
            except Exception as e:
                self.logger.error(f"MTD Read Error on {dev.NAME}: {e}")
                return -5

        # 2. Fallback to Legacy Handle (io.BytesIO or file)
        f = self._handles.get(mtd_id_val)
        if not f:
            return -19  # -ENODEV

        try:
            offset_val = int(offset)
            length_val = int(length)
            f.seek(offset_val)
            data = f.read(length_val)
            read_len = len(data)

            yield from plugins.mem.write_bytes(buf_ptr, data)

            if read_len < length_val:
                pad_len = length_val - read_len
                pad_ptr = buf_ptr.address + \
                    read_len if hasattr(
                        buf_ptr, "address") else buf_ptr + read_len
                yield from plugins.mem.write_bytes(pad_ptr, b'\xff' * pad_len)

            return 0
        except Exception as e:
            self.logger.error(f"MTD Read Error (ID {mtd_id_val}): {e}")
            return -5

    def _mtd_write(self, ptregs, mtd_id, offset, length, buf_ptr):
        mtd_id_val = int(mtd_id)

        dev = self._mtd_objects.get(mtd_id_val)
        if dev:
            try:
                ptregs.retval = 0
                # Pass raw arguments to maintain type context
                res = dev.write(ptregs, offset, length, buf_ptr)
                if inspect.isgenerator(res):
                    ret = yield from res
                else:
                    ret = res
                return ret if ret is not None else getattr(ptregs, 'retval', 0)
            except Exception as e:
                self.logger.error(f"MTD Write Error on {dev.NAME}: {e}")
                return -5

        f = self._handles.get(mtd_id_val)
        if not f:
            return -19

        try:
            offset_val = int(offset)
            length_val = int(length)
            data = yield from plugins.mem.read_bytes(buf_ptr, length_val)
            f.seek(offset_val)
            f.write(data)
            return 0
        except Exception as e:
            self.logger.error(f"MTD Write Error (ID {mtd_id_val}): {e}")
            return -5

    def _mtd_erase(self, ptregs, mtd_id, offset, length):
        """Called by Guest Kernel to erase a block."""
        mtd_id_val = int(mtd_id)

        dev = self._mtd_objects.get(mtd_id_val)
        if dev:
            try:
                ptregs.retval = 0
                # Pass raw arguments to maintain type context
                res = dev.erase(ptregs, offset, length)
                if inspect.isgenerator(res):
                    ret = yield from res
                else:
                    ret = res
                return ret if ret is not None else getattr(ptregs, 'retval', 0)
            except Exception as e:
                self.logger.error(f"MTD Erase Error on {dev.NAME}: {e}")
                return -5

        f = self._handles.get(mtd_id_val)
        if not f:
            return -19

        try:
            offset_val = int(offset)
            length_val = int(length)
            # Simulate erase by writing 0xFFs to the file
            f.seek(offset_val)
            f.write(b'\xff' * length_val)
            return 0
        except Exception as e:
            self.logger.error(f"MTD Erase Error (ID {mtd_id_val}): {e}")
            return -5

    # -------------------------------------------------------------------------
    # Initialization Logic
    # -------------------------------------------------------------------------

    def _mtd_interrupt_handler(self):
        # Initial Boot Setup
        if not self._initialized:
            yield from self._setup_callbacks()
            yield from self._cmd_nuke()
            self._initialized = True

            # Create YAML Defined Devices
            for dev in self.internal_devices:
                yield from self._cmd_create_from_dict(dev)

        # Process any dynamically registered MTD objects
        while self._registered_mtds:
            dev = self._registered_mtds.pop(0)
            yield from self._cmd_create_from_obj(dev)

        return False

    def _setup_callbacks(self):
        self.logger.info("Initializing MTD Subsystem Callbacks...")
        kffi = plugins.kffi

        # Explicitly define the callback signatures using ISF dictionaries
        # to ensure correct 32-bit/64-bit argument packing by dwarffi.

        # int (*)(int id, unsigned long offset, unsigned long len, unsigned char *buf)
        read_write_sig = {
            "kind": "function",
            "return_type": {"kind": "base", "name": "int"},
            "parameters": [
                {"type": {"kind": "base", "name": "int"}},
                {"type": {"kind": "base", "name": "unsigned long"}},
                {"type": {"kind": "base", "name": "unsigned long"}},
                {"type": {"kind": "pointer", "subtype": {
                    "kind": "base", "name": "unsigned char"}}}
            ]
        }

        # int (*)(int id, unsigned long offset, unsigned long len)
        erase_sig = {
            "kind": "function",
            "return_type": {"kind": "base", "name": "int"},
            "parameters": [
                {"type": {"kind": "base", "name": "int"}},
                {"type": {"kind": "base", "name": "unsigned long"}},
                {"type": {"kind": "base", "name": "unsigned long"}}
            ]
        }

        cb_read = yield from kffi.callback(self._mtd_read, func_type=read_write_sig, key="mtd:read")
        cb_write = yield from kffi.callback(self._mtd_write, func_type=read_write_sig, key="mtd:write")
        cb_erase = yield from kffi.callback(self._mtd_erase, func_type=erase_sig, key="mtd:erase")

        self._c_callbacks = [cb_read, cb_write, cb_erase]
        self._cb_ptrs = {'read': cb_read, 'write': cb_write, 'erase': cb_erase}

    def _cmd_nuke(self):
        kffi = plugins.kffi
        req = kffi.new("struct portal_mtd_nuke_req")
        req.max_scan_index = 64
        req_bytes = bytes(req)

        result = yield PortalCmd(hop.HYPER_OP_MTD_NUKE, 0, len(req_bytes), None, req_bytes)

        if result is None:
            self.logger.error("MTD Nuke command failed (IPC error)")
        else:
            self.logger.info(f"MTD Nuke complete. Removed {result} devices.")

    def _cmd_create_from_obj(self, dev: MtdDevice):
        kffi = plugins.kffi
        req = kffi.new("struct portal_mtd_create_req")

        label_bytes = dev.NAME.encode('utf-8')[:63]
        for i, b in enumerate(label_bytes):
            req.label[i] = b

        req.total_size = dev.SIZE
        req.erase_size = dev.ERASE_SIZE
        req.write_size = dev.WRITE_SIZE
        req.oob_size = dev.OOB_SIZE
        req.is_nand = 1 if dev.TYPE == 'nand' else 0

        # OOP Devices always use Callback Mode
        req.mode = 1
        req.cb_read_ptr = self._cb_ptrs['read']
        req.cb_write_ptr = self._cb_ptrs['write']
        req.cb_erase_ptr = self._cb_ptrs['erase']

        req_bytes = bytes(req)
        result_id = yield PortalCmd(hop.HYPER_OP_MTD_CREATE, 0, len(req_bytes), None, req_bytes)

        if result_id is None or result_id < 0:
            self.logger.error(f"Failed to create MTD device '{dev.NAME}'")
        else:
            self.logger.info(
                f"Created MTD device '{dev.NAME}' as mtd{result_id}")
            self._mtd_objects[result_id] = dev
            dev.MTD_ID = result_id
            self._created[dev.NAME] = result_id

    def _cmd_create_from_dict(self, dev):
        kffi = plugins.kffi
        req = kffi.new("struct portal_mtd_create_req")

        # --- 1. Basic Metadata ---
        label_bytes = dev['name'].encode('utf-8')[:63]
        for i, b in enumerate(label_bytes):
            req.label[i] = b

        req.total_size = dev['total_size']
        req.erase_size = dev['geometry']['erase_size']
        req.write_size = dev['geometry']['write_size']
        req.oob_size = dev['geometry']['oob_size']
        req.is_nand = 1 if dev['geometry']['type'] == 'nand' else 0

        # --- 2. Mode Selection ---
        if dev['model'] == 'zeros':
            req.mode = 0  # RAM Mode
            req.cb_read_ptr = 0
            req.cb_write_ptr = 0
            req.cb_erase_ptr = 0
            # Callbacks are ignored in this mode
        else:
            req.mode = 1  # Callback Mode
            req.cb_read_ptr = self._cb_ptrs['read']
            req.cb_write_ptr = self._cb_ptrs['write']
            req.cb_erase_ptr = self._cb_ptrs['erase']
        ok, f_handle = self._open_dict_device(dev)
        if not ok:
            return  # Skip this device

        # --- 3. Send Command ---
        req_bytes = bytes(req)

        result_id = yield PortalCmd(hop.HYPER_OP_MTD_CREATE, 0, len(req_bytes), None, req_bytes)

        if result_id is None or result_id < 0:
            self.logger.error(f"Failed to create MTD device '{dev['name']}'")
            if f_handle:
                f_handle.close()
        else:
            self.logger.info(
                f"Created MTD device '{dev['name']}' as mtd{result_id}")
            # Map the returned ID to the file handle for the callbacks to use
            if f_handle:
                self._handles[result_id] = f_handle
            self._created[dev['name']] = result_id

    def _open_dict_device(self, dev):
        """(ok, the file handle the callbacks use, if any) for a YAML device."""
        if dev['model'] == 'zeros':
            return True, None
        if dev['model'] == 'const_buf':
            # Use io.BytesIO to simulate a file handle entirely in RAM
            initial_buf = dev.get('val', b'')
            # Pad to total_size to mimic real flash behavior
            if isinstance(initial_buf, str):
                initial_buf = initial_buf.encode('utf-8')

            if len(initial_buf) < dev['total_size']:
                initial_buf += b'\xff' * \
                    (dev['total_size'] - len(initial_buf))
            return True, io.BytesIO(initial_buf)
        try:
            # Open with rb+ for Read/Write, rb for Read-Only
            mode_str = "rb" if dev.get('mode') == 'ro' else "rb+"
            return True, open(dev['backing_path'], mode_str)
        except Exception as e:
            self.logger.error(
                f"Failed to open backing file {dev['backing_path']}: {e}")
            return False, None

    def save_state(self):
        """The devices the guest holds, by name."""
        if not self._initialized:
            return None
        return {"devices": self._created}

    def load_state(self, data) -> None:
        self._restored = data.get("devices", {})

    def on_restore(self, tag: str) -> None:
        """Serve the snapshot's devices instead of recreating them.

        A const_buf device restarts from its configured contents: what the
        guest wrote to it before the snapshot was only in the old process.
        """
        if self._restored is None:
            return
        try:
            run_now(self._setup_callbacks())
        except RuntimeError:
            self.logger.error("restore: the snapshot's MTD callbacks are gone; recreating the devices")
            self._restored = None
            return
        self._initialized = True
        for dev in self.internal_devices:
            mtd_id = self._restored.get(dev['name'])
            if mtd_id is None:
                continue
            ok, f_handle = self._open_dict_device(dev)
            if ok and f_handle:
                self._handles[mtd_id] = f_handle
            self._created[dev['name']] = mtd_id
        pending = []
        for dev in self._registered_mtds:
            mtd_id = self._restored.get(dev.NAME)
            if mtd_id is None:
                pending.append(dev)
                continue
            self._mtd_objects[mtd_id] = dev
            dev.MTD_ID = mtd_id
            self._created[dev.NAME] = mtd_id
        self._registered_mtds = pending
        self.logger.info("restore: %d MTD devices taken over", len(self._created))

    # --- Utility Methods ---

    def _parse_size(self, size_input):
        if isinstance(size_input, int):
            return size_input
        units = {"k": 1024, "m": 1024**2, "g": 1024**3}
        match = re.match(r"(\d+)([kmgKMG]?)", str(size_input))
        if not match:
            raise ValueError(f"Invalid size format: {size_input}")
        number, unit = match.groups()
        return int(number) * units.get(unit.lower(), 1)

    #: Geometry defaults per flash technology. `nand` is the fallback when a
    #: device declares no personality.
    PERSONALITIES = {
        "nand": {"type": "nand", "erase_size": 131072, "write_size": 2048, "oob_size": 64},
        "nor": {"type": "nor", "erase_size": 65536, "write_size": 1, "oob_size": 0},
    }

    def _get_personality_defaults(self, p_type):
        return dict(self.PERSONALITIES[p_type])

    def _validate_and_build(self, raw_devices):
        device_list = []
        used_ids = set()

        # --- Pass 1: Reserve Explicit IDs ---
        for name, dev in raw_devices.items():
            if "id" in dev:
                did = int(dev["id"])
                if did in used_ids:
                    raise ValueError(
                        f"Duplicate device ID explicitly defined: {did} (device: '{name}')")
                used_ids.add(did)

        # --- Pass 2: Assign Missing IDs Alphabetically ---
        resolved_configs = []
        next_candidate_id = 0

        for name in sorted(raw_devices.keys()):
            dev = raw_devices[name]

            if "id" in dev:
                final_id = int(dev["id"])
            else:
                while next_candidate_id in used_ids:
                    next_candidate_id += 1
                final_id = next_candidate_id
                used_ids.add(final_id)

            resolved_configs.append((name, final_id, dev))

        # --- Pass 3: Build Device Nodes ---
        for name, dev_id, dev in resolved_configs:

            model = dev.get("model")
            final_size = 0
            backing_path = None

            raw_pers = dev.get("personality") or {}
            p_type = raw_pers.get("type", "nand")
            if p_type not in self.PERSONALITIES:
                # Unknown types used to yield an empty geometry dict, which
                # became a KeyError at device registration rather than a config
                # error naming the offending value.
                raise ValueError(
                    f"Unknown MTD personality type '{p_type}' for device "
                    f"'{name}' (expected one of "
                    f"{', '.join(sorted(self.PERSONALITIES))})"
                )

            if model == "backing_file":
                backing_path = dev.get("backing_file")
                if not backing_path:
                    raise ValueError(
                        f"Device '{name}' (backing_file) missing 'backing_file' path")

                if not os.path.isabs(backing_path) and self.proj_dir:
                    backing_path = os.path.join(self.proj_dir, backing_path)

                backing_path = os.path.abspath(
                    os.path.expanduser(backing_path))
                if not os.path.exists(backing_path):
                    raise FileNotFoundError(f"File not found: {backing_path}")

                final_size = os.path.getsize(backing_path)

            elif model == "zeros":
                if "size" in dev:
                    final_size = self._parse_size(dev["size"])
                else:
                    # Pick a reasonable default based on the intended technology
                    # NAND defaults to 256MB, NOR defaults to 16MB
                    if p_type == "nor":
                        final_size = 16 * 1024 * 1024  # 16MB
                    else:
                        final_size = 256 * 1024 * 1024  # 256MB

            elif model == "const_buf":
                # Fallback to an erase block size minimum (128KB) to avoid kernel panics
                val_len = len(dev.get("val", b""))
                final_size = max(val_len, 131072)

            else:
                raise ValueError(
                    f"Unknown model type '{model}' for device '{name}'")

            # Personality & Geometry
            personality = self._get_personality_defaults(p_type)

            if "erase_size" in raw_pers:
                personality["erase_size"] = self._parse_size(
                    raw_pers["erase_size"])
            if "write_size" in raw_pers:
                personality["write_size"] = self._parse_size(
                    raw_pers["write_size"])
            if "oob_size" in raw_pers:
                personality["oob_size"] = int(raw_pers["oob_size"])

            device_list.append({
                "name": name,
                "id": dev_id,
                "model": model,
                "mode": dev.get("mode", "rw"),
                "total_size": final_size,
                "backing_path": backing_path,
                "geometry": personality,
                "val": dev.get("val")
            })

        device_list.sort(key=lambda x: x["id"])

        return device_list
