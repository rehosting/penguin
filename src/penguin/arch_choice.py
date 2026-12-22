"""
Firmware that more than one guest architecture can run (32-bit ARM programs on
an ``armel`` or an ``aarch64`` guest).

``penguin init`` picks one and records the other in ``static/ArchIdReport.yaml``
as ``alternative``. Nothing else init generates differs between the two, so
editing ``core.arch`` in config.yaml is all it takes to switch. Every message
about it starts with :data:`MARK`.
"""
import os

from .common import yaml

MARK = "ARCH CHOICE"


def switch_hint(arch: str, other: str) -> str:
    """The exact edit that switches from ``arch`` to ``other``."""
    return (f"To switch, change `arch: {arch}` to `arch: {other}` under `core:` "
            "in config.yaml; nothing else needs to change")


def arch_alternative(static_dir, arch: str):
    """
    ``(other_arch, reason)`` if init found that ``arch`` and ``other_arch`` can
    both run this firmware, else None. Works from either of the two, so it
    still answers after the user has switched.
    """
    try:
        with open(os.path.join(static_dir, "ArchIdReport.yaml")) as f:
            report = yaml.safe_load(f)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    if not isinstance(report, dict) or not report.get("alternative"):
        return None
    pair = [report.get("arch"), report["alternative"]]
    if arch not in pair:
        return None
    pair.remove(arch)
    return pair[0], report.get("reason", "")
