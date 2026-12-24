"""
Firmware that more than one guest architecture can run (32-bit ARM programs on
an ``armel`` or an ``aarch64`` guest).

``penguin init`` picks one and records the other in ``static/ArchIdReport.yaml``
as ``alternative``. Nothing else init generates differs between the two, so
editing ``core.arch`` in config.yaml is all it takes to switch. Every message
about it starts with :data:`MARK`.
"""
import os

from penguin import getColoredLogger
from .common import yaml

logger = getColoredLogger("penguin.arch_choice")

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


def _wrong_arch_evidence(result_dir: str, arch: str) -> str | None:
    """What in a run's results suggests that ``arch`` was the wrong choice."""
    from .run_summary import load_crash_records

    # Only a 32-bit guest can fail this way because of the choice: the aarch64
    # kernel also runs 32-bit ARM programs.
    if arch == "armel":
        try:
            with open(os.path.join(result_dir, "console.log"), errors="ignore") as f:
                for line in f:
                    if "Exec format error" in line:
                        return f"the console shows \"{line.strip()[:200]}\""
        except OSError:
            pass
    for crash in load_crash_records(result_dir) or []:
        if isinstance(crash, dict) and crash.get("signame") == "SIGILL":
            return f"{crash.get('proc')} hit an illegal instruction (SIGILL, see crashes.yaml)"
    return None


def warn_if_arch_looks_wrong(proj_dir: str, result_dir: str, arch: str) -> bool:
    """After a run: if init had two architectures to choose from and the run
    failed the way a wrong choice does, say how to switch. True if it warned."""
    alternative = arch_alternative(os.path.join(proj_dir, "static"), arch)
    evidence = _wrong_arch_evidence(result_dir, arch) if alternative else None
    if not evidence:
        return False
    other, reason = alternative
    logger.warning(f"{MARK}: {arch} may be the wrong architecture for this firmware: {evidence}. "
                   f"{other} is also possible ({reason}). {switch_hint(arch, other)}.")
    return True
