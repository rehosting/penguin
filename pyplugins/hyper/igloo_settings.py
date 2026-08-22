"""
IGLOO Settings Plugin
=====================

Serves the guest kernel's setting queries. Built-in kernel code calls
``igloo_setting_u64("some.key", ...)`` (see ``drivers/igloobase/igloo_settings.c``
in the linux_builder patch series) and this plugin answers from a declared
registry overlaid with the project's config.

The point is that a rehosting knob wired into the kernel does not also need a
new kernel command line argument, a new portal op, or a driver change --
only an entry in ``SETTINGS`` and a value in the project's YAML.

Usage
-----

::

    plugins:
      igloo_settings:
        settings:
          random:
            mode: deterministic

Keys nest in YAML and flatten to the dotted names the kernel asks for, so the
dict follows the kernel's namespace directly.

Contract
--------

Every query resolves to exactly one of four outcomes, which the kernel maps to
``0`` / ``-ENODATA`` / ``-ENOENT`` / ``-ENODEV``:

- **OK** -- the key is registered and the project set a value.
- **UNSET** -- the key is registered but unconfigured; the kernel uses its own
  default. This is the normal case for most settings.
- **UNKNOWN** -- the key is not in ``SETTINGS`` at all, meaning this kernel and
  this Penguin disagree about the setting namespace. Logged as an error,
  because it is a version-skew bug rather than a configuration choice.
- **absent** -- not produced here. The kernel pre-seeds its status word with a
  sentinel, so a Penguin too old to implement this hypercall leaves it
  untouched and the kernel infers ``-ENODEV`` on its own.

Settings are immutable for the run: the kernel memoises a resolved answer, so
changing one mid-run is not possible by design.

Arguments
---------

- ``settings``: nested dict of setting values.
- ``outdir``: where ``igloo_settings.yaml`` (the resolved set plus every query
  observed) is written at teardown.
"""

import os
from dataclasses import dataclass, field
from typing import Any, Dict, Generator, Optional

import yaml

from penguin import Plugin, plugins

# drivers/igloobase/igloobasehypercalls.h. Preferred from the kernel's own
# debug info when it is new enough to carry the enumerator; the literal is the
# fallback so this plugin still works against a kernel whose ISF predates it.
IGLOO_HYP_GET_SETTING_FALLBACK = 0x5337

# Low byte of the status word: how the key resolved. Bit 8: may the kernel
# cache this answer. Must match igloo_settings.c.
STATUS_OK = 0
STATUS_UNSET = 1
STATUS_UNKNOWN = 2
STATUS_CACHEABLE = 0x100


@dataclass
class Setting:
    """One registered setting.

    **Fields:**
    - `default` (int): documentation only -- the kernel owns its own default,
      so that a kernel newer than Penguin still behaves sanely. Recorded here
      so the generated docs can state it.
    - `doc` (str): one-line description.
    - `cacheable` (bool): whether the kernel may memoise the answer. Almost
      always True; settings are immutable for a run.
    - `choices` (dict): symbolic name -> integer, so YAML can say
      `mode: deterministic` instead of `mode: 2`.
    """

    default: int
    doc: str
    cacheable: bool = True
    choices: Dict[str, int] = field(default_factory=dict)

    def encode(self, value: Any) -> int:
        """Convert a config value to the integer the kernel receives."""
        if isinstance(value, bool):
            return 1 if value else 0
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            if value in self.choices:
                return self.choices[value]
            raise ValueError(
                f"expected one of {sorted(self.choices)} or an integer, got {value!r}")
        raise ValueError(f"unsupported value type {type(value).__name__}")


# The authoritative list of settings this Penguin knows about. A key the kernel
# asks for that is not here resolves UNKNOWN and is logged; a key in the
# project's YAML that is not here is a hard config error.
SETTINGS: Dict[str, Setting] = {
    "random.mode": Setting(
        default=0,
        cacheable=True,
        choices={"off": 0, "unblock": 1, "deterministic": 2},
        doc=(
            "How the guest kernel handles randomness. 'off' is stock behaviour. "
            "'unblock' makes waits for CRNG seeding return immediately, so a "
            "daemon calling blocking getrandom() or reading /dev/random cannot "
            "wedge (penguin#918). 'deterministic' additionally replaces "
            "guest-visible random output with a reproducible stream. In-kernel "
            "randomness is never substituted."
        ),
    ),
}


def _flatten(tree: Any, prefix: str = "") -> Dict[str, Any]:
    """Flatten nested config dicts into dotted keys."""
    flat: Dict[str, Any] = {}
    if not isinstance(tree, dict):
        return flat
    for key, value in tree.items():
        dotted = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten(value, f"{dotted}."))
        else:
            flat[dotted] = value
    return flat


class IglooSettings(Plugin):
    """Answers guest kernel setting queries from the project config."""

    def __init__(self) -> None:
        self.outdir = self.get_arg("outdir")
        self.resolved: Dict[str, int] = {}
        # Every key the kernel asked for, and how it resolved. Written out at
        # teardown: it is the only accurate record of which settings a given
        # kernel actually consults.
        self.queries: Dict[str, str] = {}

        configured = _flatten(self.get_arg("settings") or {})
        unknown = sorted(set(configured) - set(SETTINGS))
        if unknown:
            raise ValueError(
                "unknown igloo_settings key(s): " + ", ".join(unknown) +
                ". Known keys: " + ", ".join(sorted(SETTINGS)))

        for key, raw in configured.items():
            try:
                self.resolved[key] = SETTINGS[key].encode(raw)
            except ValueError as exc:
                raise ValueError(f"igloo_settings: bad value for {key}: {exc}") from exc

        for key, value in self.resolved.items():
            self.logger.info(f"setting {key} = {value}")

        plugins.hypercall.hypercall(self._hypercall_nr())(self._get_setting)

    def _hypercall_nr(self) -> int:
        """Prefer the kernel's own enumerator; fall back to the literal."""
        try:
            from hyper.consts import igloo_base_hypercalls as bconsts
            nr = getattr(bconsts, "IGLOO_HYP_GET_SETTING", None)
            if nr is not None:
                return int(nr)
        except Exception:  # noqa: BLE001 - any failure just means "use the literal"
            pass
        self.logger.debug(
            "kernel debug info has no IGLOO_HYP_GET_SETTING; using "
            f"{IGLOO_HYP_GET_SETTING_FALLBACK:#x}")
        return IGLOO_HYP_GET_SETTING_FALLBACK

    def _get_setting(self, cpu: Any) -> Generator[Any, Any, None]:
        """Handle one query.

        Guest passes: arg1 key pointer, arg2 u64 value slot, arg3 reserved,
        arg4 u32 status slot.
        """
        arg = self.panda.arch.get_arg
        key_ptr = arg(cpu, 1, convention="syscall")
        value_ptr = arg(cpu, 2, convention="syscall")
        status_ptr = arg(cpu, 4, convention="syscall")

        key = yield from plugins.mem.read_str(key_ptr)

        setting: Optional[Setting] = SETTINGS.get(key)
        if setting is None:
            # Version skew, not a user mistake: the guest kernel consults a
            # setting this Penguin has never heard of.
            self.logger.error(
                f"guest kernel queried unknown setting {key!r}; it will use its "
                "compiled-in default. Kernel and Penguin disagree about the "
                "setting namespace.")
            self.queries[key] = "unknown"
            status, value = STATUS_UNKNOWN, 0
        elif key in self.resolved:
            self.queries[key] = "ok"
            status, value = STATUS_OK, self.resolved[key]
        else:
            self.queries[key] = "unset"
            status, value = STATUS_UNSET, 0

        if setting is None or setting.cacheable:
            status |= STATUS_CACHEABLE

        yield from plugins.mem.write_long(value_ptr, value)
        # Status last: it is what releases the kernel from its ABSENT sentinel,
        # so the value must already be in place when the kernel reads it.
        yield from plugins.mem.write_int(status_ptr, status)
        self.logger.debug(f"{key} -> value={value} status={status:#x}")

    def uninit(self) -> None:
        """Write the resolved settings and observed queries to the outdir."""
        if not self.outdir:
            return
        path = os.path.join(self.outdir, "igloo_settings.yaml")
        try:
            with open(path, "w") as handle:
                yaml.dump(
                    {
                        "schema_version": 1,
                        "configured": dict(sorted(self.resolved.items())),
                        "queried": dict(sorted(self.queries.items())),
                        "known": {k: SETTINGS[k].doc for k in sorted(SETTINGS)},
                    },
                    handle, sort_keys=False, default_flow_style=False, width=None)
        except OSError as exc:
            self.logger.warning(f"could not write {path}: {exc}")
