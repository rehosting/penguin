"""Which context values a uprobe/kprobe callback receives after ``regs``.

The rules live in pyplugins/wrappers/probe_signature.py and are shared by the
uprobes and kprobes APIs. ``call`` below mirrors how _uprobe_event /
_kprobe_event apply the result.
"""
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin
from pyplugins.wrappers.probe_signature import analyze_probe_signature

REPO_ROOT = Path(__file__).resolve().parents[2]

IS_ENTER, TGID_PID = True, (7 << 32) | 9


def call(func, *, regs="regs"):
    pos, kw = analyze_probe_signature(func)
    ctx = (IS_ENTER, TGID_PID)
    args = [ctx[i] if i >= 0 else None for i in pos]
    return func(regs, *args, **{k: ctx[i] for k, i in kw.items()})


def test_default_valued_parameter_keeps_its_default():
    # The closure idiom: `name` must not be replaced by is_enter.
    def cb(regs, name="x"):
        return name
    assert call(cb) == "x"


def test_two_default_valued_parameters_keep_their_defaults():
    def cb(regs, name="x", n=3):
        return (name, n)
    assert call(cb) == ("x", 3)


def test_unnamed_parameters_get_is_enter_then_tgid_pid():
    def one(regs, a):
        return a

    def two(regs, a, b):
        return (a, b)
    assert call(one) is IS_ENTER
    assert call(two) == (IS_ENTER, TGID_PID)


def test_named_parameters_are_filled_even_with_defaults():
    def cb(regs, is_enter, tgid_pid):
        return (is_enter, tgid_pid)

    def with_defaults(regs, tgid_pid=None, is_enter=None):
        return (is_enter, tgid_pid)
    assert call(cb) == (IS_ENTER, TGID_PID)
    assert call(with_defaults) == (IS_ENTER, TGID_PID)


def test_unnamed_parameter_gets_the_value_not_taken_by_name():
    # Review found (regs, is_enter, pid) gave pid is_enter as well, though the
    # docs said a second extra parameter gets tgid_pid.
    def cb(regs, is_enter, pid):
        return (is_enter, pid)
    assert call(cb) == (IS_ENTER, TGID_PID)

    def swapped(regs, a, tgid_pid):
        return (a, tgid_pid)
    assert call(swapped) == (IS_ENTER, TGID_PID)

    def kw_named(regs, pid, *, is_enter):
        return (pid, is_enter)
    assert call(kw_named) == (TGID_PID, IS_ENTER)


def test_more_unnamed_parameters_than_free_values_are_rejected():
    def cb(regs, is_enter, a, b):
        return None
    with pytest.raises(TypeError, match="only 1 context value"):
        analyze_probe_signature(cb)

    def both_named(regs, x, is_enter=None, tgid_pid=None):
        return None
    with pytest.raises(TypeError):
        analyze_probe_signature(both_named)


def test_named_after_a_default_goes_by_keyword():
    def cb(regs, name="x", is_enter=None):
        return (name, is_enter)
    assert call(cb) == ("x", IS_ENTER)


def test_kwargs_and_keyword_only():
    def cb(regs, is_enter=True, **kwargs):
        return (is_enter, kwargs)

    def kwonly(regs, *, tgid_pid, label="l"):
        return (tgid_pid, label)
    assert call(cb) == (IS_ENTER, {"tgid_pid": TGID_PID})
    assert call(kwonly) == (TGID_PID, "l")


def test_methods_skip_self():
    class P:
        def cb(self, regs, name="x"):
            return name
    assert analyze_probe_signature(P.cb) == ([], {})


def test_unfillable_signatures_are_rejected():
    def three(regs, a, b, c):
        pass

    def kwonly(regs, *, label):
        pass
    with pytest.raises(TypeError, match="3 extra parameters"):
        analyze_probe_signature(three)
    with pytest.raises(TypeError, match="label"):
        analyze_probe_signature(kwonly)


@pytest.mark.parametrize("api,decorate", [
    ("uprobes", lambda p: p.uprobe(path="/bin/x", symbol=0x100)),
    ("kprobes", lambda p: p.kprobe(symbol="do_sys_open")),
])
def test_registration_rejects_unfillable_callback(tmp_path, igloo_ko_isf, api, decorate):
    path = REPO_ROOT / "pyplugins" / "apis" / f"{api}.py"
    lp = load_pyplugin(str(path), outdir=tmp_path, real_isf=igloo_ko_isf, call_init=False)
    plugin = lp.plugin
    plugin._pending_uprobes = []
    plugin._pending_kprobes = []

    def three(regs, a, b, c):
        pass
    with pytest.raises(TypeError, match="3 extra parameters"):
        decorate(plugin)(three)
    assert not plugin._pending_uprobes and not plugin._pending_kprobes
