"""Internal transport selection for event subscriptions.

Observation only requests notification; it never grants access to a live
execution context. Producers must keep live callbacks on the reply path.
"""

import inspect
from typing import Optional

# Wire values: enum igloo_delivery. Stream defaults are for captured records,
# not live hooks. A bind syscall row is distinct from a network bind event.
_DELIVERY = {"ring": 0, "ring+flush": 1, "sync": 2}
_DEFAULT_DELIVERY = {"syscall": "ring", "exec": "ring", "bind": "ring+flush", "crash": "ring+flush"}


def validate_observer(callback, kind: str) -> None:
    """Deferred publish neither iterates nor awaits callback results."""
    for func in (callback, type(callback).__call__):
        for target in (func, inspect.unwrap(func)):
            if (inspect.isgeneratorfunction(target) or inspect.iscoroutinefunction(target)
                    or inspect.isasyncgenfunction(target)):
                raise TypeError(f"{kind} observers must be ordinary non-yielding callbacks")


def observation_delivery(timely: bool) -> str:
    """Request a notification on commit, not a blocking callback or deadline."""
    if not isinstance(timely, bool):
        raise TypeError("timely must be a boolean")
    return "ring+flush" if timely else "ring"


def resolve_delivery(kind: str, *requests: Optional[str], intervention: bool = False) -> str:
    """Use the strongest matching requirement; never defer an intervention."""
    default = _DEFAULT_DELIVERY[kind]
    modes = [default if value is None else value for value in requests] or [default]
    for mode in modes:
        if mode not in _DELIVERY:
            raise ValueError(f"invalid delivery {mode!r}; expected ring, ring+flush or sync")
    return "sync" if intervention else max(modes, key=_DELIVERY.__getitem__)
