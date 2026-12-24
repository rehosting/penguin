"""The Execs plugin (pyplugins/apis/execs.py), driven host-side with no guest."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import load_pyplugin

EXECS = Path(__file__).resolve().parents[2] / "pyplugins" / "apis" / "execs.py"


class _Guest:
    """The plugin APIs Execs uses, for one exec by pid 7 whose parent is pid 5."""

    def __init__(self, procs):
        self.procs, self.published = procs, []
        self.mem = self.OSI = self

    def read_str(self, ptr):
        yield
        return "/trace_me"

    def read_ptr_array(self, ptr):
        yield
        return ["trace_me"]

    def get_proc(self, pid=None):
        yield
        return self.procs.get(pid)

    def portal_publish(self, plugin, event, data):
        self.published.append((event, data))
        yield


@pytest.mark.parametrize("parent", [SimpleNamespace(pid=5), None], ids=["alive", "exited"])
def test_exec_is_published(tmp_path, monkeypatch, igloo_ko_isf, parent):
    """An exec whose parent has exited (a script ending in `cmd &`) is not dropped."""
    lp = load_pyplugin(str(EXECS), outdir=tmp_path, real_isf=igloo_ko_isf)
    guest = _Guest({None: SimpleNamespace(pid=7, ppid=5), 5: parent})
    monkeypatch.setitem(type(lp.plugin)._handle_exec_event.__globals__, "plugins", guest)

    list(lp.plugin._handle_exec_event(None, None, SimpleNamespace(pid=7, retval=0), 1, 2, 3))

    [(name, event)] = guest.published
    assert name == "exec_event"
    assert (event.procname, event.proc.pid, event.parent) == ("/trace_me", 7, parent)


def test_exec_that_fails_is_reported(tmp_path, monkeypatch, igloo_ko_isf):
    """exec_event comes before the result is known, so a failed call has a second event."""
    lp = load_pyplugin(str(EXECS), outdir=tmp_path, real_isf=igloo_ko_isf)
    guest = _Guest({None: SimpleNamespace(pid=7, ppid=5)})
    monkeypatch.setitem(type(lp.plugin)._handle_exec_event.__globals__, "plugins", guest)

    list(lp.plugin._handle_exec_event(None, None, SimpleNamespace(pid=7, retval=0), 1, 2, 3))
    list(lp.plugin.on_execve_error(None, None, SimpleNamespace(pid=8, retval=-2), 1, 2, 3))  # its start was not seen
    assert [name for name, _ in guest.published] == ["exec_event"]
    list(lp.plugin.on_execve_error(None, None, SimpleNamespace(pid=7, retval=-2), 1, 2, 3))
    name, event = guest.published[-1]
    assert (name, event.procname, event.argv, event.retval) == ("exec_failed", "/trace_me", ["trace_me"], -2)

    list(lp.plugin.on_execve_error(None, None, SimpleNamespace(pid=7, retval=-2), 1, 2, 3))
    assert len(guest.published) == 2      # one report per call
