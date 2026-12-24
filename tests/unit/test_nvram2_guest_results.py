"""nvram2 (pyplugins/interventions/nvram2.py): what the guest library is told,
what is logged, and which saved values a run starts with."""
from types import SimpleNamespace

import pytest

from penguin.abi_info import arch_abi_info
from penguin.testing import load_pyplugin
from test_nvram2 import KEY, NVRAM2, _boot, _load, _rows


@pytest.mark.parametrize("event, args", [
    ("igloo_nvram_get_hit", ()), ("igloo_nvram_get_miss", ()),
    ("igloo_nvram_set", ("dhcp",)), ("igloo_nvram_clear", ())])
def test_the_guest_library_is_told_the_event_was_handled(tmp_path, event, args):
    """The hypercall's second argument is its result; libnvram expects 0."""
    lp, _p = _load(tmp_path)
    regs = object()
    results = lp.dispatch(event, regs, KEY, *args)
    assert ("panda.arch.set_arg", (regs, 1, 0), {}) in lp.calls
    assert results == [0]


def test_logging_mask_reaches_the_guest(tmp_path):
    lp, _p = _load(tmp_path, log_mask=2)
    regs = object()
    lp.dispatch("igloo_nvram_logging_enabled", regs)
    assert ("panda.arch.set_retval", (regs, 2), {}) in lp.calls


def test_accesses_are_logged_unless_turned_off(tmp_path, monkeypatch):
    lp, _seen = _boot(tmp_path, monkeypatch, {}, persist=False)
    lp.dispatch("igloo_nvram_get_miss", None, KEY)
    assert _rows(tmp_path) == ["key,operation,value", "wan_proto,miss,"]
    assert lp.dispatch("igloo_nvram_logging_enabled", None) == [3]


def test_no_log_when_logging_is_off(tmp_path, monkeypatch):
    lp, _seen = _boot(tmp_path, monkeypatch, {}, persist=False, logging=False)
    lp.dispatch("igloo_nvram_get_miss", None, KEY)
    assert not (tmp_path / "nvram.csv").exists()
    assert lp.dispatch("igloo_nvram_logging_enabled", None) == [0]


def _old_and_new_state(tmp_path):
    """The project directory, where nvram_state.yaml used to be, and state/."""
    proj, state = tmp_path / "proj", tmp_path / "proj" / "state"
    state.mkdir(parents=True)
    return proj, state


def test_saved_values_move_from_the_project_to_the_state_directory(tmp_path, monkeypatch):
    proj, state = _old_and_new_state(tmp_path)
    (proj / "nvram_state.yaml").write_text("nvram: {wan_proto: dhcp}\n")
    dirs = dict(proj_dir=str(proj), statedir=str(state))

    _lp, seen = _boot(tmp_path, monkeypatch, {"wan_proto": "static"}, persist=False, **dirs)
    assert seen == {"wan_proto": "static"}
    assert (proj / "nvram_state.yaml").exists()  # not ours to move without persist

    _lp, seen = _boot(tmp_path, monkeypatch, {"wan_proto": "static"}, **dirs)
    assert seen == {"wan_proto": "dhcp"}
    assert (state / "nvram_state.yaml").exists()
    assert not (proj / "nvram_state.yaml").exists()


def test_an_old_state_file_does_not_replace_a_newer_one(tmp_path, monkeypatch):
    proj, state = _old_and_new_state(tmp_path)
    (proj / "nvram_state.yaml").write_text("nvram: {wan_proto: old}\n")
    (state / "nvram_state.yaml").write_text("nvram: {wan_proto: new}\n")
    _lp, seen = _boot(tmp_path, monkeypatch, {}, proj_dir=str(proj), statedir=str(state))
    assert seen == {"wan_proto": "new"}


@pytest.mark.parametrize("arch, both", [("armel", True), ("aarch64", True), ("x86_64", True),
                                        ("mipsel", False), ("mips64eb", False)])
def test_hash_style_of_the_injected_library(tmp_path, monkeypatch, arch, both):
    """Old loaders need DT_HASH, so it is asked for next to DT_GNU_HASH. The
    linker refuses DT_GNU_HASH for MIPS, so there the build would fail."""
    ns = type(load_pyplugin(str(NVRAM2), outdir=tmp_path, call_init=False).plugin).__init__.__globals__
    links = []

    def run(args, **kwargs):
        links.append(args)
        return SimpleNamespace(returncode=0, stdout=b"so", stderr=b"")

    monkeypatch.setattr("subprocess.run", run)
    config = {"core": {"arch": arch}, "lib_inject": {}, "static_files": {}}
    for abi in arch_abi_info(arch)["abis"]:
        ns["add_lib_inject_for_abi"](config, abi, str(tmp_path / "cache"), proj_dir=str(tmp_path),
                                     build_log_path=str(tmp_path / "build.log"))
    assert links
    for link in links:
        assert ("-Wl,--hash-style=both" in link) is both
