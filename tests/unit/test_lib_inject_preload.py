"""Regression coverage for the dual-ABI lib_inject preload wiring.

``penguin.penguin_prep`` must write the **bare soname** ``lib_inject.so`` to
``/etc/ld.so.preload`` rather than the absolute ``/igloo/dylibs/lib_inject.so``
path.  The absolute path is symlinked to the *default* ABI, so on a mixed
32/64-bit target (e.g. an aarch64 platform that also runs 32-bit ARM daemons)
it pins the 64-bit class -- 32-bit processes then hit ``wrong ELF class
ELFCLASS64: ignored`` and get no interception.  A slashless entry is
class-filtered by the loader and resolves per-ABI via the ``lib_inject.so``
symlinks placed next to each ``libc.so``, matching the env
``LD_PRELOAD=lib_inject.so`` mechanism.

``add_lib_inject_all_abis`` normally shells out to clang to build a ``.so``
per ABI (impossible host-side without the toolchain image), so we stub the
per-ABI builder and exercise only the static-file wiring.
"""
from pathlib import Path

from penguin import penguin_prep
from penguin.testing import load_module

REPO_ROOT = Path(__file__).resolve().parents[2]
NVRAM2 = REPO_ROOT / "pyplugins" / "interventions" / "nvram2.py"

# aarch64 is genuinely multi-ABI: default (64-bit) + soft_float/hard_float
# (32-bit ARM), which is exactly the mixed-ABI case this guards.
MULTI_ABI_ARCH = "aarch64"


def _base_conf():
    return {"core": {"arch": MULTI_ABI_ARCH}, "static_files": {}}


def test_nvram2_uses_penguin_prep():
    """The plugin must not grow its own copy of the lib_inject setup again."""
    mod, _mgr = load_module(str(NVRAM2))
    assert mod.prep_config is penguin_prep.prep_config


def test_ld_so_preload_is_bare_soname(monkeypatch):
    # Skip the clang build; we only care about the static-file wiring.
    monkeypatch.setattr(penguin_prep, "add_lib_inject_for_abi", lambda *a, **k: None)
    conf = _base_conf()
    penguin_prep.add_lib_inject_all_abis(conf, cache_dir=None)

    preload = conf["static_files"]["/etc/ld.so.preload"]
    assert preload["contents"] == "lib_inject.so\n", (
        "ld.so.preload must be the bare soname so the loader resolves it "
        "per-ABI; an absolute path pins the default (64-bit) ABI and breaks "
        "32-bit daemons on a mixed 32/64-bit target"
    )
    # A slash-bearing entry would be pinned to one class rather than resolved
    # per-process, defeating dual-ABI injection.
    assert "/" not in preload["contents"].strip()

    # The /igloo/dylibs symlink itself is still needed by /igloo/utils binaries.
    symlink = conf["static_files"]["/igloo/dylibs/lib_inject.so"]
    assert symlink["type"] == "symlink"
    assert symlink["target"] == "/igloo/lib_inject_default.so"
