"""hyper/restore.py: taking over a snapshot's guest objects by registration key."""
import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "penguin_test_hyper_restore",
    Path(__file__).resolve().parents[2] / "pyplugins" / "hyper" / "restore.py",
)
restore = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(restore)


class Handlers:
    def on_open(self):
        pass

    def on_read(self):
        pass


def test_key_is_the_same_for_the_same_registration_in_another_run():
    a, b = Handlers(), Handlers()
    config = {"name": "open", "on_enter": True, "callback": a.on_open, "procname": None}
    again = {"name": "open", "on_enter": True, "callback": b.on_open, "procname": None}
    assert restore.registration_key(config, a.on_open) == \
        restore.registration_key(again, b.on_open)


def test_key_tells_callbacks_and_settings_apart():
    h = Handlers()
    base = restore.registration_key({"name": "open"}, h.on_open)
    assert restore.registration_key({"name": "open"}, h.on_read) != base
    assert restore.registration_key({"name": "read"}, h.on_open) != base


def test_saved_handles_are_claimed_once_each():
    saved = restore.GuestHandles()
    saved.add(0x10, "a")
    saved.add(0x20, "a")
    saved.add(0x30, "b")
    state = saved.state(unregistering=[0x40])

    restored = restore.GuestHandles()
    assert restored.load(state) == [0x40]
    assert restored.claim("a") in (0x10, 0x20)
    assert restored.claim("a") in (0x10, 0x20)
    assert restored.claim("a") is None
    assert restored.unclaimed() == [0x30]
    assert restored.claim("b") is None
    assert sorted(restored.live) == [0x10, 0x20]


def test_nothing_to_save():
    handles = restore.GuestHandles()
    assert handles.state() is None
    handles.add(1, "k")
    handles.discard(1)
    assert handles.state() is None


def test_run_now():
    def done():
        if False:
            yield
        return 7

    def needs_portal():
        yield "tramp_generate"
        return 8

    assert restore.run_now(done()) == 7
    with pytest.raises(RuntimeError):
        restore.run_now(needs_portal())
