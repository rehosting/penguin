"""
Which context values a uprobe/kprobe callback receives after ``regs``.

Shared by the uprobes and kprobes APIs. A callback is called as
``cb(regs, *args, **kwargs)``; this module decides ``args`` and ``kwargs``
from its signature.

Accepted forms (``self`` is skipped for methods, then ``regs``):

- ``cb(regs)``
- ``cb(regs, is_enter)`` -- one extra parameter without a default gets
  ``is_enter``, whatever it is called;
- ``cb(regs, is_enter, tgid_pid)`` -- two extra parameters without defaults
  get ``is_enter`` then ``tgid_pid``;
- parameters named ``is_enter`` / ``tgid_pid`` get that value wherever they
  are (positional, keyword-only, or with a default);
- ``**kwargs`` receives whichever of ``is_enter`` / ``tgid_pid`` is not
  already a named parameter.

A parameter with a default that is not named ``is_enter`` / ``tgid_pid`` is
never filled: it keeps its default. This is what makes the closure idiom
``def cb(regs, name=name)`` work. A callback with three or more extra
parameters that have no default, or a keyword-only parameter without a
default that is not one of the two names, cannot be filled and is rejected
with ``TypeError`` when it is registered.
"""

import inspect

CTX_ENTER = 0
CTX_TGID_PID = 1
_NAMED = {"is_enter": CTX_ENTER, "tgid_pid": CTX_TGID_PID}


def analyze_probe_signature(func):
    """
    Return ``(pos_indices, kw_indices)`` for ``func``.

    ``pos_indices`` lists, in order, the context index passed positionally
    after ``regs``; ``kw_indices`` maps keyword names to context indices.
    Context index 0 is ``is_enter`` and 1 is ``tgid_pid``.

    Raises TypeError for a signature that cannot be filled (see module doc).
    """
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return [], {}
    params = list(sig.parameters.values())

    # Skip 'self' if method, then 'regs' (always first).
    if params and params[0].name == "self":
        params = params[1:]
    if params:
        params = params[1:]

    name = getattr(func, "__qualname__", repr(func))
    param_names = {p.name for p in params}
    pos_indices = []
    kw_indices = {}
    unnamed = []          # positions in pos_indices awaiting sugar
    positional_open = True

    for p in params:
        if p.kind == p.VAR_KEYWORD:
            for n, idx in _NAMED.items():
                if n not in param_names:
                    kw_indices[n] = idx
            continue
        if p.kind == p.VAR_POSITIONAL:
            positional_open = False
            continue

        mapped = _NAMED.get(p.name)
        if p.kind == p.KEYWORD_ONLY:
            if mapped is not None:
                kw_indices[p.name] = mapped
            elif p.default is p.empty:
                raise TypeError(
                    f"probe callback {name}: keyword-only parameter '{p.name}' "
                    "has no default and is not is_enter/tgid_pid, so it cannot be filled")
            continue

        # Positional-capable parameter.
        if mapped is None and p.default is not p.empty:
            # Leave it (and every later positional) to its default.
            positional_open = False
            continue
        if mapped is not None:
            if positional_open:
                pos_indices.append(mapped)
            else:
                kw_indices[p.name] = mapped
        else:
            # No default, not a known name: filled by the sugar rule below.
            unnamed.append(len(pos_indices))
            pos_indices.append(None)

    if len(unnamed) == 1:
        pos_indices[unnamed[0]] = CTX_ENTER
    elif len(unnamed) == 2:
        pos_indices[unnamed[0]] = CTX_ENTER
        pos_indices[unnamed[1]] = CTX_TGID_PID
    elif len(unnamed) > 2:
        raise TypeError(
            f"probe callback {name}: {len(unnamed)} extra parameters without "
            "defaults after regs; accepted forms are (regs), (regs, is_enter) "
            "and (regs, is_enter, tgid_pid). Give the others default values "
            "or name them is_enter / tgid_pid.")

    return pos_indices, kw_indices
