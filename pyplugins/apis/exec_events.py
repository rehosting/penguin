"""Exec subscription helpers, independent of the Execs plugin and its hooks."""

import inspect
from functools import partial

from apis.delivery import observation_delivery, validate_observer


def exec_observer(callback=None, *, timely: bool = False):
    """Accept deferred exec snapshots. Do not yield, access live state or use raw_args.

    Set timely=True to request prompt notification, not a blocking callback.
    Apply below @plugins.subscribe so the marker is visible at registration.
    """
    delivery = observation_delivery(timely)

    def mark(cb):
        validate_observer(cb, "exec")
        if inspect.ismethod(cb):
            # Mark this bound subscription, not the function shared by all instances.
            cb = partial(cb)
        cb._exec_delivery = delivery
        return cb

    return mark if callback is None else mark(callback)
