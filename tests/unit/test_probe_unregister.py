"""unregister() of uprobes and kprobes: a handle names one probe, a function or a
name all probes on it."""
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import load_pyplugin, resolve_igloo_ko_isf

APIS = Path(__file__).resolve().parents[2] / "pyplugins" / "apis"


def on_hit(regs):
    pass


def _handle(func):
    def wrapper(*args):
        return func(*args)
    wrapper._original_func = func
    return wrapper


@pytest.fixture(params=["uprobes", "kprobes"])
def probes(request, tmp_path):
    """(plugin, its queue, two handles on on_hit with probe ids 1 and 2)"""
    isf = resolve_igloo_ko_isf()
    if not isf:
        pytest.skip("no igloo.ko ISF available")
    kind = request.param
    p = load_pyplugin(str(APIS / f"{kind}.py"), outdir=tmp_path, real_isf=isf, call_init=False).plugin
    queue = []
    setattr(p, f"_pending_{kind}", queue)
    p.portal = SimpleNamespace(queue_interrupt=lambda name: None)
    p._hooks, p._hook_info = {}, {}
    p._registering = []  # uprobes only
    p._handle_to_probe_ids = defaultdict(list)
    p._func_to_probe_ids = defaultdict(list)
    p._name_to_probe_ids = defaultdict(list)
    handles = _handle(on_hit), _handle(on_hit)
    for probe_id, handle in enumerate(handles, 1):
        p._hooks[probe_id] = (handle, False, True, on_hit, None)
        p._handle_to_probe_ids[handle].append(probe_id)
        p._func_to_probe_ids[on_hit].append(probe_id)
        p._name_to_probe_ids["on_hit"].append(probe_id)
    return p, queue, handles


def test_handle_removes_only_its_probe(probes):
    p, queue, (first, second) = probes
    p.unregister(first)
    assert queue == [("unregister", 1)] and list(p._hooks) == [2]
    p.unregister(first)  # already gone: must not reach for the other one
    assert queue == [("unregister", 1)]


def test_handle_bound_to_a_plugin_removes_only_its_probe(probes):
    p, queue, (first, second) = probes
    p.unregister(second.__get__(object()))
    assert queue == [("unregister", 2)]


@pytest.mark.parametrize("target", [on_hit, "on_hit"])
def test_function_or_name_removes_all(probes, target):
    p, queue, _ = probes
    p.unregister(target)
    assert queue == [("unregister", 1), ("unregister", 2)]
