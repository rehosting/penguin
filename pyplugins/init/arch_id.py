"""
Identify the guest architecture from ELF binaries in the extracted filesystem.
"""

import os

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

import yaml
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from penguin import getColoredLogger
from penguin.arch import arch_filter
from penguin.arch_choice import MARK, arch_alternative, switch_hint
from penguin.init_plugin import InitPlugin, cached_analysis

logger = getColoredLogger("penguin.init.arch_id")

# Archs one guest kernel can run together. Within a family the 64-bit arch is
# preferred (a mips64 kernel runs mips32 userland too, #286); across families
# nothing runs, so the family is chosen first, by binary count (#922).
# Endianness is part of the family: a mips64eb kernel cannot run mipsel.
_ARCH_FAMILY = {
    "intel": "x86",
    "intel64": "x86",
    "armel": "arm",
    "aarch64": "arm",
    "mipsel": "mipsel",
    "mips64el": "mipsel",
    "mips64el_octeon": "mipsel",
    "mipseb": "mipseb",
    "mips64eb": "mipseb",
    "mips64eb_octeon": "mipseb",
    "ppc": "ppc",
    "ppc64": "ppc",
    "ppc64le": "ppc64le",
    "riscv32": "riscv",
    "riscv64": "riscv",
    "loongarch64": "loongarch",
}

# The runner-up family is reported as ambiguous when it has at least this
# fraction of the winning family's binaries.
AMBIGUOUS_RATIO = 0.5

# ArchInfo.arm_cpu_arch from which a 32-bit ARM binary needs an ARMv8 CPU.
ARM_CPU_ARCH_V8 = 14


def arch_family(arch: str) -> str:
    """ISA family (including endianness) an arch belongs to; unknown archs are
    their own family."""
    return _ARCH_FAMILY.get(arch, arch)


@dataclass
class ArchSelection:
    """Outcome of :func:`select_arch`: the chosen arch plus the evidence."""
    arch: str
    family: str
    family_counts: Dict[str, int]
    counts: Dict[int, Dict[str, int]]
    unknown: int
    ignored: Dict[str, int] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    # Another arch that can also run this firmware, and why (see
    # penguin.arch_choice).
    alternative: Optional[str] = None
    reason: str = ""

    @property
    def ambiguous(self) -> bool:
        return bool(self.warnings)

    def report(self) -> dict:
        choice = {"alternative": self.alternative, "reason": self.reason} if self.alternative else {}
        return {
            "arch": self.arch,
            **choice,
            "family": self.family,
            "ambiguous": self.ambiguous,
            "warnings": list(self.warnings),
            "family_counts": dict(sorted(self.family_counts.items())),
            "counts_32bit": dict(sorted(self.counts[32].items())),
            "counts_64bit": dict(sorted(self.counts[64].items())),
            "unknown": self.unknown,
            "ignored": dict(sorted(self.ignored.items())),
        }


def select_arch(
    counts32: Dict[str, int],
    counts64: Dict[str, int],
    unknown: int = 0,
    shell_arch: Optional[str] = None,
    module_counts64: Optional[Dict[str, int]] = None,
    armv8_32bit: int = 0,
    aarch64_programs: Sequence[str] = (),
) -> ArchSelection:
    """
    Pick the guest architecture from per-arch ELF counts.

    1. x86 binaries are dropped when any other ISA is present (build-host
       leftovers are common in firmware images).
    2. The ISA family (32- and 64-bit counted together) with the most binaries
       wins. A tie is broken by the family of ``/bin/sh`` (``shell_arch``) if it
       is one of the tied families, else alphabetically; either way it is
       reported as ambiguous.
    3. Within that family the most common 64-bit arch wins if there is one,
       else the most common 32-bit arch (#286: a mips64 kernel runs both).
       ARM exception (#617): if every aarch64 ELF is a kernel module
       (``module_counts64``), the userland is all 32-bit and armel is chosen.
       Penguin boots its own kernel, so those modules are never loaded. If any
       32-bit binary needs an ARMv8 CPU (``armv8_32bit`` of them) aarch64 is
       kept, because armel's default CPU is an ARMv7 one. In both cases the
       other arch is reported as ``alternative``. So is armel when aarch64 is
       chosen for a few 64-bit files (``aarch64_programs``, named in the
       reason): /bin/sh and most binaries are 32-bit.
    4. If that pick is generic mips64 and any Octeon-tagged 64-bit ELF of the
       same endianness is present, the Octeon variant is chosen instead.

    :raises ValueError: if nothing was identified, or unidentifiable ELFs
        outnumber the winning family.
    """
    counts = {32: Counter(counts32), 64: Counter(counts64)}
    ignored: Dict[str, int] = {}
    warnings: List[str] = []

    intel_archs = ("intel", "intel64")
    present = [a for bits in (32, 64) for a, n in counts[bits].items() if n > 0]
    if any(a in intel_archs for a in present) and any(a not in intel_archs for a in present):
        for bits in (32, 64):
            for a in intel_archs:
                if counts[bits].get(a):
                    ignored[a] = ignored.get(a, 0) + counts[bits].pop(a)
                else:
                    counts[bits].pop(a, None)

    family_counts: Counter = Counter()
    for bits in (32, 64):
        for a, n in counts[bits].items():
            if n > 0:
                family_counts[arch_family(a)] += n

    if not family_counts:
        raise ValueError("Failed to determine architecture of filesystem")

    ranked = sorted(family_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    top_n = ranked[0][1]
    tied = [f for f, n in ranked if n == top_n]
    shell_family = arch_family(shell_arch) if shell_arch else None
    if len(tied) > 1:
        family = shell_family if shell_family in tied else tied[0]
        warnings.append(
            f"tie between ISA families {tied} ({top_n} binaries each); "
            f"chose {family}"
            + (" (the family of /bin/sh)" if family == shell_family else "")
        )
    else:
        family = tied[0]
        if len(ranked) > 1 and ranked[1][1] >= AMBIGUOUS_RATIO * top_n:
            warnings.append(
                f"runner-up ISA family {ranked[1][0]} has {ranked[1][1]} binaries "
                f"vs {top_n} for {family}"
            )
    if shell_family is not None and shell_family != family:
        warnings.append(
            f"/bin/sh is {shell_arch} (family {shell_family}) but the chosen "
            f"family is {family}"
        )

    for f, n in ranked:
        if f != family:
            for bits in (32, 64):
                for a, c in counts[bits].items():
                    if c > 0 and arch_family(a) == f:
                        ignored[a] = ignored.get(a, 0) + c

    def best_in_family(bits):
        cands = [(a, n) for a, n in counts[bits].items() if n > 0 and arch_family(a) == family]
        cands.sort(key=lambda kv: (-kv[1], kv[0]))
        return cands[0] if cands else None

    best = best_in_family(64) or best_in_family(32)
    arch = best[0]
    n_aarch64 = counts[64].get("aarch64", 0)
    n_armel = counts[32].get("armel", 0)
    n_user64 = n_aarch64 - (module_counts64 or {}).get("aarch64", 0)
    alternative, reason = None, ""
    if arch == "aarch64" and n_armel > 0:
        if n_user64 <= 0:
            reason = f"all {n_aarch64} aarch64 files are kernel modules and the programs are 32-bit ARM"
            if armv8_32bit:
                alternative = "armel"
                reason += f" ({armv8_32bit} of them built for an ARMv8 CPU, which armel's default is not)"
            else:
                arch, alternative = "armel", "aarch64"
        elif shell_arch == "armel" and n_armel > n_user64:
            alternative = "armel"
            examples = ", ".join([*aarch64_programs[:3], *(["..."] if n_user64 > 3 else [])])
            reason = ("/bin/sh and most programs are 32-bit ARM, but armel can't run the "
                      f"aarch64 ones ({n_user64}: {examples})")
    if alternative:
        warnings.append(reason)
    # Octeon-tagged ELFs are counted apart from the generic mips64 ones of the
    # same endianness, which can split the vote. Octeon's CPU model also runs
    # generic MIPS64 code, so a single Octeon binary is enough.
    if arch in ("mips64eb", "mips64el") and counts[64].get(f"{arch}_octeon", 0) > 0:
        arch = f"{arch}_octeon"

    if unknown > family_counts[family]:
        raise ValueError(
            "Failed to determine architecture of filesystem: "
            f"{unknown} unidentifiable ELF files outnumber the {family_counts[family]} "
            f"identified as {family} ({dict(family_counts)})"
        )

    return ArchSelection(
        arch=arch,
        family=family,
        family_counts=dict(family_counts),
        counts={32: dict(counts[32]), 64: dict(counts[64])},
        unknown=unknown,
        ignored=ignored,
        warnings=warnings,
        alternative=alternative,
        reason=reason,
    )


class ArchId(InitPlugin):
    """
    Identify the most common architecture in the extracted filesystem.

    The result (``static/ArchId.yaml``) is the arch string. The evidence
    behind it - per-arch counts, what was ignored, and any ambiguity - is
    written to ``static/ArchIdReport.yaml``.

    If the architecture can't be determined, this analysis (and everything
    consuming it, notably BasePatch) fails and is skipped - init still
    completes so the user can fill in core.arch by hand.

    A user-chosen arch (``penguin init --arch``, or core.arch in an existing
    project's config.yaml for ``penguin refresh``) arrives as
    ``ctx.options["arch"]`` and replaces detection; see :attr:`override`.
    """
    # Config arch names whose detection spelling (arch_filter's vocabulary,
    # which LibrarySymbols' arch_end() expects) differs.
    _DETECTED_SPELLING = {
        "x86_64": "intel64",
        "powerpc": "ppc",
        "powerpc64": "ppc64",
        "powerpc64le": "ppc64le",
    }

    @property
    def override(self):
        """The user-chosen arch as a canonical config name, or None."""
        from penguin import arch_registry
        value = self.ctx.options.get("arch")
        if not value:
            return None
        if not arch_registry.is_known(value):
            raise ValueError(
                f"Unknown architecture {value!r}; expected one of "
                f"{', '.join(arch_registry.canonical_names())}"
            )
        return arch_registry.normalize_arch(value)

    @cached_analysis
    def selection(self) -> ArchSelection:
        '''
        Count ELF architectures and choose one with :func:`select_arch`.

        :raises ValueError: If unable to determine architecture.
        '''
        extracted_fs = str(self.ctx.extracted_fs)

        arch_counts = {32: Counter(), 64: Counter(), "unknown": 0}
        module_counts64 = Counter()
        aarch64_programs = []
        armv8_32bit = 0
        for entry in self.ctx.file_index.entries:
            path = entry.path

            if (
                entry.is_file
                and not entry.is_symlink
                and self._binary_filter(extracted_fs, path)
            ):
                logger.debug(f"Checking architecture in {path}")
                info = self._elf_info(path)
                if info is False:
                    continue
                if info is None or info.bits is None or info.arch is None:
                    arch_counts["unknown"] += 1
                else:
                    arch_counts[info.bits][info.arch] += 1
                    if info.bits == 64 and self._is_kernel_file(entry.rel):
                        module_counts64[info.arch] += 1
                    elif info.arch == "aarch64":
                        aarch64_programs.append(entry.rel)
                    if (info.arm_cpu_arch or 0) >= ARM_CPU_ARCH_V8:
                        armv8_32bit += 1

        if arch_counts[32]["armel"] and 0 < arch_counts[64]["aarch64"] == module_counts64["aarch64"]:
            # About to conclude that nothing in userland is 64-bit, so also
            # look where _binary_filter doesn't: /init, /opt, /usr/libexec...
            for entry in self.ctx.file_index.entries:
                if (
                    entry.is_file
                    and not entry.is_symlink
                    and not self._is_kernel_file(entry.rel)
                    and not self._binary_filter(extracted_fs, entry.path)
                ):
                    info = self._elf_info(entry.path)
                    if not info:
                        continue
                    if info.arch == "aarch64":
                        arch_counts[64]["aarch64"] += 1
                        aarch64_programs.append(entry.rel)
                    elif (info.arm_cpu_arch or 0) >= ARM_CPU_ARCH_V8:
                        armv8_32bit += 1

        shell = self._shell_arch(extracted_fs)
        try:
            sel = select_arch(
                arch_counts[32], arch_counts[64], arch_counts["unknown"],
                shell_arch=shell,
                module_counts64=module_counts64,
                armv8_32bit=armv8_32bit,
                aarch64_programs=aarch64_programs,
            )
        except ValueError:
            for bits in (32, 64):
                for arch, count in arch_counts[bits].items():
                    logger.info(f"{bits}-bit arch {arch} has {count} files")
            logger.info(f"Unknown architecture count: {arch_counts['unknown']}")
            raise

        if sel.alternative:
            logger.warning(
                f"{MARK}: using {sel.arch}, but {sel.alternative} is also possible: "
                f"{sel.reason}. {switch_hint(sel.arch, sel.alternative)}."
            )
        other_warnings = [w for w in sel.warnings if w != sel.reason]
        if other_warnings:
            logger.warning(
                f"Architecture detection is ambiguous, chose {sel.arch}: "
                + "; ".join(other_warnings)
                + ". Per-arch counts are in static/ArchIdReport.yaml."
            )
        if sel.ignored:
            logger.info(
                f"Identified architecture {sel.arch} from family {sel.family} "
                f"({sel.family_counts[sel.family]} binaries); ignored binaries of "
                f"other ISAs: {dict(sorted(sel.ignored.items()))}"
            )
        logger.debug(f"Identified architecture: {sel.arch}")
        return sel

    @cached_analysis
    def arch(self) -> str:
        '''
        The guest architecture: the user's override if given (in detection
        spelling), else the detected one (see :attr:`selection`).

        :return: Architecture string.
        :raises ValueError: If unable to determine architecture, or the
            override is not a known arch.
        '''
        override = self.override
        if override:
            logger.info(f"Using user-specified architecture {override} (detection skipped)")
            return self._DETECTED_SPELLING.get(override, override)
        return self.selection.arch

    def static_result(self) -> str:
        arch = self.arch
        if self.override:
            # Detection was skipped: record that instead of counts, so a
            # report from an earlier detection run isn't left behind.
            # Keep an earlier run's finding that another arch also works.
            report = {"arch": self.override, "override": True}
            alternative = arch_alternative(self.ctx.static_dir, self.override)
            if alternative:
                report["alternative"], report["reason"] = alternative
        else:
            report = self.selection.report()
        try:
            self.ctx.static_dir.mkdir(parents=True, exist_ok=True)
            with open(self.ctx.static_dir / "ArchIdReport.yaml", "w") as f:
                yaml.safe_dump(report, f, sort_keys=False)
        except OSError as e:
            logger.warning(f"Could not write ArchIdReport.yaml: {e}")
        return arch

    @staticmethod
    def _elf_info(path):
        """arch_filter() info for an ELF file, False if not an ELF, None if
        unparseable."""
        try:
            with open(path, "rb") as f:
                if f.read(4) != b"\x7fELF":
                    return False
                f.seek(0)
                try:
                    ef = ELFFile(f)
                except ELFError as e:
                    logger.warning(f"Failed to parse ELF file {path}: {e}. Ignoring")
                    return False
                return arch_filter(ef)
        except OSError:
            return False

    @classmethod
    def _shell_arch(cls, fsbase: str) -> Optional[str]:
        """Arch of the ELF that /bin/sh resolves to inside the rootfs, if any."""
        path = cls._resolve_in_root(fsbase, "/bin/sh")
        if path is None:
            return None
        info = cls._elf_info(path)
        if not info or info.arch is None:
            return None
        return info.arch

    @staticmethod
    def _resolve_in_root(fsbase: str, guest_path: str, max_hops: int = 16) -> Optional[str]:
        """Follow symlinks for guest_path, treating fsbase as /."""
        cur = guest_path
        for _ in range(max_hops):
            host = os.path.join(fsbase, cur.lstrip("/"))
            if os.path.islink(host):
                target = os.readlink(host)
                if not target.startswith("/"):
                    target = os.path.join(os.path.dirname(cur), target)
                cur = os.path.normpath(target)
                continue
            return host if os.path.isfile(host) else None
        return None

    @staticmethod
    def _is_kernel_file(rel: str) -> bool:
        """
        Whether the ELF at guest path ``rel`` is for the vendor's kernel or a
        coprocessor, not a program: a module, the vdso installed next to the
        modules, a kernel image, or a firmware blob.
        """
        return (
            rel.endswith(".ko")
            or "/lib/modules/" in rel
            or "/lib/firmware/" in rel
            or os.path.basename(rel).startswith("vmlinux")
        )

    @staticmethod
    def _binary_filter(fsbase: str, name: str) -> bool:
        """
        Filter for binary files of interest.

        :param fsbase: Base directory.
        :param name: File path.
        :return: True if file is a relevant binary.
        """
        base_directories = ["sbin", "bin", "usr/sbin", "usr/bin"]
        for base in base_directories:
            if name.startswith(os.path.join(fsbase, base)):
                return True
        # Shared libraries, kernel modules, or busybox
        return name.endswith((".so", ".ko")) or \
            ".so." in name or \
            name.endswith("busybox")
