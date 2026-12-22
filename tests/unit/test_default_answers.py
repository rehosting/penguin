"""Host-side tests for counting the answers a guest gets from pseudofile models
that Penguin chose (stubs, the built-in device list, the fallback poll): which
accesses the models report, and that reporting never changes the answer.

The counts file is covered in test_pseudofile_tracker.py and the summary.json
digest in test_run_summary.py.
"""
import sys
from pathlib import Path

import pytest

from penguin.testing import drive, load_pyplugin

PSEUDOFILES = str(Path(__file__).resolve().parents[2] / "pyplugins" / "hyperfile" / "pseudofiles.py")


class _Regs:
    retval = None


class _Kffi:
    def deref(self, ptr):
        yield from ()
        return 0


class _GuestMem:
    def read(self, addr, size=None, fmt=None):
        yield from ()
        return b"x"

    def write(self, addr, data):
        yield from ()


@pytest.fixture
def answers(monkeypatch):
    """(serve, counted, failures): serve(details) builds a /dev node and does
    one read, write, ioctl and poll on it, returning what the guest got."""
    lp = load_pyplugin(PSEUDOFILES, call_init=False, class_name="Pseudofiles",
                       doubles={"mem": _GuestMem(), "kffi": _Kffi()})
    for name in ("read", "write", "ioctl", "poll"):
        monkeypatch.setattr(sys.modules[f"hyperfile.models.{name}"], "plugins", lp.manager)
    counted, failures = [], []

    def count(path, op, cmd, provenance):
        yield from ()
        counted.append((op, cmd, provenance))

    p = lp.plugin
    p._tracking = True
    p._count_default_answer = count
    p._record_default_hit = lambda path, op, details: failures.append(op)
    base = type(p)._populate_hf_config.__globals__["DevFile"]

    def serve(details):
        node = p._create_dynamic_class("/dev/x", details, base)
        got = []
        for op, args in (("read", (None, 0x1000, 4, 0x2000)), ("write", (None, 0x1000, 1, 0x2000)),
                         ("ioctl", (None, 7, 0)), ("poll", (None, None))):
            regs = _Regs()
            res = getattr(node, op)(regs, *args)
            if res is not None:
                drive(res)
            got.append(regs.retval)
        return got
    serve.plugin = p
    return serve, counted, failures


def test_expert_stubs_count_without_becoming_failures(answers):
    from penguin.defaults import expert_knowledge_pseudofiles
    serve, counted, failures = answers
    assert serve(expert_knowledge_pseudofiles["/dev/watchdog"]) == [1, 1, 0, 0x145]
    assert counted == [("read", None, "expert"), ("write", None, "expert"),
                       ("ioctl", 7, "expert"), ("poll", None, "implicit")]
    assert failures == []


def test_default_stub_counts_every_hit_but_fails_once(answers):
    serve, counted, failures = answers
    node = {"read": {"model": "zero", "provenance": "default"},
            "poll": {"model": "always_ready"}}
    assert serve(node) == [1, 1, -25, 0x145]
    assert counted == [("read", None, "default")]
    assert failures == ["read"]


def test_authored_model_counts_only_the_implicit_poll(answers):
    serve, counted, failures = answers
    assert serve({"read": {"model": "const_buf", "val": "1"}}) == [1, 1, -25, 0x145]
    assert counted == [("poll", None, "implicit")]
    assert failures == []


def test_a_counting_error_does_not_change_the_answer(answers):
    serve, _counted, failures = answers

    def broken(path, op, cmd, provenance):
        yield from ()
        raise RuntimeError("no caller")

    serve.plugin._count_default_answer = broken
    assert serve({"read": {"model": "zero", "provenance": "default"}})[0] == 1
    assert failures == ["read"]


def test_every_expert_model_is_tagged():
    from penguin.defaults import expert_knowledge_pseudofiles
    for path, ops in expert_knowledge_pseudofiles.items():
        models = [ops["read"], ops["write"], *ops.get("ioctl", {}).values()]
        assert all(m.get("provenance") == "expert" for m in models), path
