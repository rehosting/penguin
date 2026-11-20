"""
Guest objects across a snapshot restore
=======================================

Plugins register objects in the guest driver -- syscall hooks, probes,
trampolines, pseudofiles -- and keep the handle the guest gave back. A run that
boots from a snapshot (``core.snapshot.boot_from``) gets a guest that already
holds every object registered before the snapshot, and a fresh process whose
plugins know none of the handles and register everything again: hooks fire
twice, once for a handle nothing knows, and pseudofile creates fail because the
file exists, leaving it calling trampolines nothing serves.

So a plugin saves each live object under a key that is the same in every run
(what was asked for, not the handle), and on restore claims the saved handle
for a registration that asks for the same thing instead of registering again.
Saved objects nobody claims are unregistered.
"""

import json
from collections import defaultdict, deque
from typing import Any, Dict, Iterator, List, Optional


def registration_key(config: Dict[str, Any], func: Any = None) -> str:
    """A run-independent key for a registration: its settings and callback.

    Callables in ``config`` are left out; ``func`` is named by its qualified
    name. A setting whose repr isn't the same in every run (an object address)
    makes a key nothing will claim, so that registration is simply made again.
    """
    settings = {k: v for k, v in config.items() if not callable(v)}
    name = ""
    if func is not None:
        name = getattr(func, "__qualname__", None) or repr(func)
    return name + json.dumps(settings, sort_keys=True, default=repr)


class GuestHandles:
    """The guest handles a plugin holds, by registration key."""

    def __init__(self) -> None:
        self.live: Dict[int, str] = {}
        self._saved: Dict[str, deque] = defaultdict(deque)

    def add(self, handle: int, key: str) -> None:
        self.live[handle] = key

    def discard(self, handle: int) -> None:
        self.live.pop(handle, None)

    def state(self, unregistering: List[int] = ()) -> Optional[Dict[str, Any]]:
        """For save_state; ``unregistering``: handles whose unregister is queued."""
        if not self.live and not unregistering:
            return None
        return {"live": [[key, handle] for handle, key in self.live.items()],
                "unregister": list(unregistering)}

    def load(self, data: Optional[Dict[str, Any]]) -> List[int]:
        """Take a snapshot's handles; returns those still to be unregistered."""
        for key, handle in (data or {}).get("live", []):
            self._saved[key].append(handle)
        return list((data or {}).get("unregister", []))

    def claim(self, key: str) -> Optional[int]:
        """The snapshot's handle for this registration, which is now live."""
        saved = self._saved.get(key)
        if not saved:
            return None
        handle = saved.popleft()
        self.live[handle] = key
        return handle

    def unclaimed(self) -> List[int]:
        """The snapshot's handles nothing claimed; forgets them."""
        handles = [h for saved in self._saved.values() for h in saved]
        self._saved.clear()
        return handles


def run_now(gen: Iterator) -> Any:
    """Run a portal generator that needs no portal round trip; its value.

    Raises RuntimeError if it does yield a command: the caller must then run it
    through the portal instead.
    """
    try:
        cmd = next(gen)
    except StopIteration as stop:
        return stop.value
    gen.close()
    raise RuntimeError(f"needs the portal ({cmd!r})")
