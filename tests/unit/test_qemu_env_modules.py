"""
The compiled CPUArchState modules (_penguin_qemu_env_*) that QemuCompat.cpu_env()
uses: QemuCompat must not use one it cannot resolve, and every one QEMU ships
must resolve.
"""

import glob
import importlib.util
import json
import os
from pathlib import Path

import cffi
import pytest

from pyplugins.compat import qemu_compat
from pyplugins.compat.qemu_compat import MINIMAL_CDEF, QemuCompat, check_env_ffi

# Set by the flake's unit-tests check; the second is where the image has them.
ENV_DIR = os.environ.get("PENGUIN_TEST_QEMU_ENV_DIR", "/usr/local/lib/penguin-qemu-env")
MODULES = {Path(p).name.split(".", 1)[0]: p
           for p in sorted(glob.glob(f"{ENV_DIR}/_penguin_qemu_env_*.so"))}

# Modules the pinned QEMU ships broken: cffi gets the size of cp15 wrong, as
# it holds anonymous unions and its type has no tag. Remove an entry once the
# pinned QEMU's module resolves (the test fails until you do).
BROKEN = {
    "_penguin_qemu_env_system_arm": "cp15",
    "_penguin_qemu_env_system_aarch64": "cp15",
}

GOOD = """
import cffi
ffi = cffi.FFI()
ffi.cdef("typedef struct { struct { int b; } inner[2]; int a; } CPUArchState;")
"""
BAD = """
class FFI:
    class error(Exception):
        pass
    def typeof(self, name):
        raise self.error(name + ": wrong size for field 'cp15'")
ffi = FFI()
"""
ENV_HEADER = """
#define PENGUIN_CPU_STATE_SIZE 16
struct penguin_env_CPUArchState { uint32_t regs[4]; };
typedef struct penguin_env_CPUArchState CPUArchState;
"""


@pytest.fixture
def compat(tmp_path, monkeypatch):
    """compat(module source, header) -> a QemuCompat with only its env loaded"""
    monkeypatch.setattr(qemu_compat, "QEMU_INSTALL_HEADER_DIR", tmp_path / "none")
    monkeypatch.setattr(qemu_compat, "QEMU_INSTALL_LIB_DIR", tmp_path / "none")

    def make(module, header=ENV_HEADER):
        (tmp_path / "penguin-qemu-env").mkdir()
        (tmp_path / "penguin-qemu-env" / "env_mod.py").write_text(module)
        (tmp_path / "qemu_cffi_system_manifest.json").write_text(json.dumps(
            {"headers": [{"arch": "armel", "env_module": "env_mod.py"}]}))
        if header:
            (tmp_path / "qemu_cffi_system_armel_env.h").write_text(header)
        q = QemuCompat.__new__(QemuCompat)
        q.mode, q._requested_arch = "system", "armel"
        q.lib_path, q.header_path = tmp_path / "lib.so", None
        q.ffi = cffi.FFI()
        q.ffi.cdef(MINIMAL_CDEF)
        q._env_ffi = q._cpu_state_size = q._env_module_error = None
        q._env_cdef_loaded = False
        q._load_env_module()
        q._load_env_cdef()
        q._lib_symbol = lambda name: None   # env follows CPUState
        return q
    return make


def test_unusable_module_falls_back_to_the_header(compat):
    q = compat(BAD)
    assert q._env_ffi is None and q.env_supported
    cpu = q.ffi.new("uint32_t[8]", [0, 0, 0, 0, 10, 11, 12, 13])
    env = q.cpu_env(q.ffi.cast("CPUState *", cpu))
    assert list(env.regs) == [10, 11, 12, 13]


def test_unusable_module_is_reported_once(compat, monkeypatch):
    q = compat(BAD)
    seen = []
    monkeypatch.setattr(qemu_compat.logger, "warning", lambda m, *a: seen.append(m % a))
    cpu = q.ffi.cast("CPUState *", q.ffi.new("uint32_t[8]"))
    q.cpu_env(cpu)
    q.cpu_env(cpu)
    assert len(seen) == 1 and "wrong size for field 'cp15'" in seen[0]


def test_unusable_module_without_a_header_says_why(compat):
    q = compat(BAD, header=None)
    assert not q.env_supported
    with pytest.raises(RuntimeError, match="wrong size for field 'cp15'"):
        q.cpu_env(1)


def test_usable_module_is_preferred(compat):
    q = compat(GOOD)
    assert q._env_ffi is not None
    env = q.cpu_env(q.ffi.cast("CPUState *", q.ffi.new("uint32_t[16]")))
    assert env.a == 0 and env.inner[1].b == 0


@pytest.mark.skipif(not MODULES, reason=f"no QEMU env modules in {ENV_DIR}")
def test_known_broken_modules_exist():
    """A renamed module must not leave a stale entry in BROKEN."""
    assert set(BROKEN) <= set(MODULES)


@pytest.mark.parametrize("name", MODULES or [
    pytest.param("none", marks=pytest.mark.skip(f"no QEMU env modules in {ENV_DIR}"))])
def test_shipped_module_resolves(name):
    spec = importlib.util.spec_from_file_location(name, MODULES[name])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if name in BROKEN:
        with pytest.raises(module.ffi.error, match=BROKEN[name]):
            check_env_ffi(module.ffi)
    else:
        check_env_ffi(module.ffi)
