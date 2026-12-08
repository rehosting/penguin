"""Host-side test of the igloo_settings plugin (pyplugins/hyper/igloo_settings.py).

This plugin is the host half of a two-repo contract: built-in guest kernel code
calls ``igloo_setting_u64("random.mode", ...)``
(``drivers/igloobase/igloo_settings.c`` in the linux_builder patch series) and
this plugin answers. Everything the plugin does is pure host logic — parse the
project's YAML, resolve a key, write two words into guest memory — so all of it
is testable here rather than through a per-arch guest boot.

The parts worth guarding, in rough order of how badly they'd bite:

* **The wire contract.** The status word's encoding is duplicated in C. If the
  two drift, the guest silently takes its compiled-in default forever and the
  setting looks like it was ignored. Several tests below pin the numbers.
* **The ABSENT sentinel.** The kernel pre-seeds its status word with
  ``0xffffffff`` and reads "host too old to answer" from it still being there.
  The plugin must therefore never *write* that value.
* **Write ordering.** Status is what releases the kernel from the sentinel, so
  the value has to land first.
* **Config validation.** A typo'd key in YAML has to be a loud startup error,
  not a silently ignored setting.
"""
from pathlib import Path

import pytest
import yaml

from penguin.testing import drive, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
IGLOO_SETTINGS = str(REPO_ROOT / "pyplugins" / "hyper" / "igloo_settings.py")

# The kernel's sentinel for "this Penguin does not implement the op"
# (IGLOO_SETTING_ABSENT in igloo_settings.c). Never a legal reply.
ABSENT = 0xFFFFFFFF


class _Mem:
    """plugins.mem double: a sparse address space plus an ordered write log.

    ``write_long``/``write_int`` are separate ops on purpose — the value slot is
    a u64 and the status slot a u32, and mixing them up would corrupt whichever
    happens to follow in the kernel image.
    """

    def __init__(self, strings=None):
        self.strings = dict(strings or {})
        self.writes = []          # ordered [(op, addr, value)]

    def read_str(self, addr):
        yield from ()
        return self.strings.get(addr, "")

    def write_long(self, addr, value):
        yield from ()
        self.writes.append(("long", addr, value))
        return None

    def write_int(self, addr, value):
        yield from ()
        self.writes.append(("int", addr, value))
        return None

    # Convenience accessors for assertions.
    def written(self, addr):
        return [(op, v) for op, a, v in self.writes if a == addr]

    def ops(self):
        return [op for op, _, _ in self.writes]


class _Hypercall:
    """plugins.hypercall double, recording (number, handler) registrations."""

    def __init__(self):
        self.registered = []

    def hypercall(self, nr):
        def decorate(fn):
            self.registered.append((nr, fn))
            return fn
        return decorate


class _Arch:
    def __init__(self, args):
        self.args = args

    def get_arg(self, cpu, n, convention=None):
        return self.args.get(n, 0)


class _Panda:
    """Minimal self.panda: only `.arch.get_arg` is reached by this plugin."""

    def __init__(self, args, endianness="little"):
        self.arch = _Arch(args)
        self.endianness = endianness


KEY_PTR, VALUE_PTR, STATUS_PTR = 0x1000, 0x2000, 0x3000


def _load(tmp_path, settings=None, mem=None, hypercall=None, outdir=True):
    """Construct the plugin with a settings block and our doubles."""
    return load_pyplugin(
        IGLOO_SETTINGS,
        outdir=tmp_path if outdir else None,
        args={"settings": settings} if settings is not None else {},
        doubles={"mem": mem or _Mem(), "hypercall": hypercall or _Hypercall()},
    )


def _query(lp, key, mem):
    """Drive one setting query for `key` and return (value, status)."""
    lp.plugin.panda = _Panda({1: KEY_PTR, 2: VALUE_PTR, 4: STATUS_PTR})
    mem.strings[KEY_PTR] = key
    mem.writes.clear()
    drive(lp.plugin._get_setting(cpu=None))
    value = next(v for op, a, v in mem.writes if a == VALUE_PTR)
    status = next(v for op, a, v in mem.writes if a == STATUS_PTR)
    return value, status


# --- the registry itself ---------------------------------------------------- #

def test_random_mode_is_registered_with_the_three_modes():
    from pyplugins.hyper.igloo_settings import SETTINGS
    s = SETTINGS["random.mode"]
    assert s.choices == {"off": 0, "unblock": 1, "deterministic": 2}
    # The kernel's own default must be the passive one: a kernel newer than the
    # Penguin serving it has to behave like a stock kernel, not silently
    # substitute randomness.
    assert s.default == 0


def test_every_setting_is_documented():
    """`doc` feeds generated docs; an undocumented knob is an undiscoverable one."""
    from pyplugins.hyper.igloo_settings import SETTINGS
    for key, setting in SETTINGS.items():
        assert setting.doc.strip(), f"{key} has no doc"


def test_every_default_is_a_representable_value():
    from pyplugins.hyper.igloo_settings import SETTINGS
    for key, setting in SETTINGS.items():
        assert isinstance(setting.default, int)
        if setting.choices:
            assert setting.default in setting.choices.values(), key


def test_status_encoding_matches_the_kernel_contract():
    """Pins the numbers duplicated in drivers/igloobase/igloo_settings.c."""
    from pyplugins.hyper.igloo_settings import (
        STATUS_CACHEABLE, STATUS_OK, STATUS_UNKNOWN, STATUS_UNSET)
    assert (STATUS_OK, STATUS_UNSET, STATUS_UNKNOWN) == (0, 1, 2)
    assert STATUS_CACHEABLE == 0x100
    # The kernel reads the outcome from the low byte and the cache bit from
    # bit 8, so the two fields must not overlap.
    assert STATUS_CACHEABLE & 0xFF == 0
    for outcome in (STATUS_OK, STATUS_UNSET, STATUS_UNKNOWN):
        assert outcome & 0xFF == outcome


# --- value encoding --------------------------------------------------------- #

@pytest.mark.parametrize("raw,expected", [
    ("off", 0), ("unblock", 1), ("deterministic", 2),
    (0, 0), (1, 1), (2, 2),
    # YAML 1.1 reads an unquoted `mode: off` as False.
    (False, 0),
])
def test_encode_accepts_symbolic_names_choice_values_and_yaml_off(raw, expected):
    from pyplugins.hyper.igloo_settings import SETTINGS
    assert SETTINGS["random.mode"].encode(raw) == expected


def test_encode_rejects_an_unknown_symbolic_name():
    from pyplugins.hyper.igloo_settings import SETTINGS
    with pytest.raises(ValueError) as exc:
        SETTINGS["random.mode"].encode("determinstic")   # typo
    # The message has to list the alternatives; that is the whole point of
    # failing at startup rather than ignoring the value.
    assert "deterministic" in str(exc.value)


@pytest.mark.parametrize("raw", [
    -1,         # used to load, then crash write_long on the first query
    3, 7,       # used to load and mean deterministic (kernel tests >= 2)
    2 ** 64,
    True,       # YAML on/yes/true: no obvious mode
])
def test_encode_rejects_values_outside_the_choices(raw):
    from pyplugins.hyper.igloo_settings import SETTINGS
    with pytest.raises(ValueError) as exc:
        SETTINGS["random.mode"].encode(raw)
    assert "deterministic" in str(exc.value)


@pytest.mark.parametrize("text,ok", [
    ("mode: off", True), ("mode: 'off'", True), ("mode: unblock", True),
    ("mode: on", False), ("mode: yes", False), ("mode: -1", False),
])
def test_encode_of_yaml_spellings(text, ok):
    from pyplugins.hyper.igloo_settings import SETTINGS
    raw = yaml.safe_load(text)["mode"]
    if ok:
        SETTINGS["random.mode"].encode(raw)
    else:
        with pytest.raises(ValueError):
            SETTINGS["random.mode"].encode(raw)


@pytest.mark.parametrize("raw", [-1, 2 ** 64])
def test_encode_without_choices_must_fit_a_u64(raw):
    from pyplugins.hyper.igloo_settings import Setting
    with pytest.raises(ValueError):
        Setting(default=0, doc="x").encode(raw)


@pytest.mark.parametrize("raw", [1.5, None, ["off"], {"mode": "off"}])
def test_encode_rejects_unsupported_types(raw):
    from pyplugins.hyper.igloo_settings import SETTINGS
    with pytest.raises(ValueError):
        SETTINGS["random.mode"].encode(raw)


def test_bool_is_checked_before_int():
    """bool is a subclass of int, so the order of the isinstance checks matters
    for any future setting whose choices map 0/1 to something other than
    False/True."""
    from pyplugins.hyper.igloo_settings import Setting
    s = Setting(default=0, doc="x")
    assert s.encode(True) == 1 and s.encode(False) == 0


# --- YAML flattening -------------------------------------------------------- #

def test_flatten_nests_into_dotted_keys():
    from pyplugins.hyper.igloo_settings import _flatten
    assert _flatten({"random": {"mode": "off"}}) == {"random.mode": "off"}


def test_flatten_handles_depth_and_siblings():
    from pyplugins.hyper.igloo_settings import _flatten
    assert _flatten({"a": {"b": {"c": 1}, "d": 2}, "e": 3}) == {
        "a.b.c": 1, "a.d": 2, "e": 3}


@pytest.mark.parametrize("tree", [None, [], "off", 3])
def test_flatten_ignores_non_dicts(tree):
    from pyplugins.hyper.igloo_settings import _flatten
    assert _flatten(tree) == {}


def test_flatten_of_empty_is_empty():
    from pyplugins.hyper.igloo_settings import _flatten
    assert _flatten({}) == {}


# --- construction / config validation --------------------------------------- #

def test_no_settings_block_resolves_nothing(tmp_path):
    lp = _load(tmp_path)
    assert lp.plugin.resolved == {}


def test_symbolic_value_resolves(tmp_path):
    lp = _load(tmp_path, {"random": {"mode": "deterministic"}})
    assert lp.plugin.resolved == {"random.mode": 2}


def test_integer_value_resolves(tmp_path):
    lp = _load(tmp_path, {"random": {"mode": 1}})
    assert lp.plugin.resolved == {"random.mode": 1}


@pytest.mark.parametrize("bad", [-1, 7, True])
def test_out_of_range_value_is_a_startup_error(tmp_path, bad):
    with pytest.raises(ValueError) as exc:
        _load(tmp_path, {"random": {"mode": bad}})
    assert "random.mode" in str(exc.value)


def test_unknown_key_is_a_startup_error(tmp_path):
    with pytest.raises(ValueError) as exc:
        _load(tmp_path, {"random": {"mode": "off"}, "raandom": {"mode": "off"}})
    msg = str(exc.value)
    assert "raandom.mode" in msg
    # And it must say what *is* valid, or the error is a dead end.
    assert "random.mode" in msg


def test_all_unknown_keys_are_reported_at_once(tmp_path):
    with pytest.raises(ValueError) as exc:
        _load(tmp_path, {"zzz": {"a": 1}, "aaa": {"b": 2}})
    msg = str(exc.value)
    assert "aaa.b" in msg and "zzz.a" in msg
    # Sorted, so the message is stable across dict orderings.
    assert msg.index("aaa.b") < msg.index("zzz.a")


def test_bad_value_error_names_the_key(tmp_path):
    with pytest.raises(ValueError) as exc:
        _load(tmp_path, {"random": {"mode": "nonsense"}})
    assert "random.mode" in str(exc.value)


def test_hypercall_registered_at_the_agreed_number(tmp_path):
    """With no kernel ISF carrying the enumerator, the literal from
    igloobasehypercalls.h is the fallback."""
    from pyplugins.hyper.igloo_settings import IGLOO_HYP_GET_SETTING_FALLBACK
    hc = _Hypercall()
    lp = _load(tmp_path, hypercall=hc)
    assert IGLOO_HYP_GET_SETTING_FALLBACK == 0x5337
    assert [nr for nr, _ in hc.registered] == [0x5337]
    assert hc.registered[0][1] == lp.plugin._get_setting


# --- serving a query -------------------------------------------------------- #

def test_configured_key_returns_ok_and_the_value(tmp_path):
    mem = _Mem()
    lp = _load(tmp_path, {"random": {"mode": "deterministic"}}, mem=mem)
    value, status = _query(lp, "random.mode", mem)
    assert value == 2
    assert status == 0x100          # OK | CACHEABLE
    assert lp.plugin.queries == {"random.mode": "ok"}


def test_registered_but_unconfigured_key_returns_unset(tmp_path):
    """The normal case: the kernel asks, the project said nothing, the kernel
    keeps its own default."""
    mem = _Mem()
    lp = _load(tmp_path, mem=mem)
    value, status = _query(lp, "random.mode", mem)
    assert (value, status) == (0, 0x101)   # UNSET | CACHEABLE
    assert lp.plugin.queries == {"random.mode": "unset"}


def test_unknown_key_returns_unknown_and_is_logged(tmp_path):
    """A key the kernel consults but Penguin has never heard of is version
    skew, so it is an error-level log rather than a silent default.

    Records through _Log: the plugin's logger does not propagate to the root
    handler, so caplog only sees it when no earlier test configured logging.
    """
    mem = _Mem()
    lp = _load(tmp_path, mem=mem)
    lp.plugin.logger = log = _Log()
    value, status = _query(lp, "future.knob", mem)
    assert (value, status) == (0, 0x102)   # UNKNOWN | CACHEABLE
    assert lp.plugin.queries == {"future.knob": "unknown"}
    errors = [m for lvl, m in log.records if lvl == "error"]
    assert any("future.knob" in m for m in errors)


def test_value_is_written_before_status(tmp_path):
    """Status releases the kernel from its ABSENT sentinel, so the value has to
    already be in place when the kernel reads it."""
    mem = _Mem()
    lp = _load(tmp_path, {"random": {"mode": "unblock"}}, mem=mem)
    _query(lp, "random.mode", mem)
    addrs = [a for _, a, _ in mem.writes]
    assert addrs.index(VALUE_PTR) < addrs.index(STATUS_PTR)


def test_value_slot_is_64_bit_and_status_slot_32_bit(tmp_path):
    """The kernel's slots are u64 and u32. Writing the wrong width would run
    over whatever follows in the kernel image."""
    mem = _Mem()
    lp = _load(tmp_path, {"random": {"mode": "unblock"}}, mem=mem)
    _query(lp, "random.mode", mem)
    assert mem.written(VALUE_PTR) == [("long", 1)]
    assert mem.written(STATUS_PTR) == [("int", 0x100)]


@pytest.mark.parametrize("key,settings", [
    ("random.mode", {"random": {"mode": "off"}}),   # OK
    ("random.mode", None),                          # UNSET
    ("future.knob", None),                          # UNKNOWN
])
def test_no_outcome_ever_writes_the_absent_sentinel(tmp_path, key, settings):
    """If the plugin ever wrote 0xffffffff the kernel would conclude the host
    does not implement the op and stop asking — permanently, and silently."""
    mem = _Mem()
    lp = _load(tmp_path, settings, mem=mem)
    _, status = _query(lp, key, mem)
    assert status != ABSENT


def test_repeated_query_is_stable(tmp_path):
    """The kernel memoises, so a second query only happens on a non-cacheable
    setting — but the answer must not drift if it does."""
    mem = _Mem()
    lp = _load(tmp_path, {"random": {"mode": "deterministic"}}, mem=mem)
    first = _query(lp, "random.mode", mem)
    second = _query(lp, "random.mode", mem)
    assert first == second
    assert lp.plugin.queries == {"random.mode": "ok"}


def test_non_cacheable_setting_clears_the_cache_bit(tmp_path):
    """Nothing declares cacheable=False today; the bit still has to follow the
    declaration or the first such setting will be quietly memoised.

    Patched through the handler's own globals rather than
    ``import pyplugins.hyper.igloo_settings``: the harness execs the plugin from
    its path, so that import is a second, unrelated copy of the module.
    """
    mem = _Mem()
    lp = _load(tmp_path, mem=mem)
    g = lp.plugin._get_setting.__globals__
    original = g["SETTINGS"]["random.mode"]
    g["SETTINGS"]["random.mode"] = g["Setting"](
        default=0, doc=original.doc, cacheable=False, choices=original.choices)
    try:
        _, status = _query(lp, "random.mode", mem)
    finally:
        g["SETTINGS"]["random.mode"] = original
    assert status & 0x100 == 0
    assert status & 0xFF == 1      # still UNSET


def test_query_reads_the_key_from_the_guest_pointer(tmp_path):
    """arg1 is a pointer, not an index: a wrong convention would read garbage."""
    mem = _Mem()
    lp = _load(tmp_path, mem=mem)
    lp.plugin.panda = _Panda({1: 0xDEAD0000, 2: VALUE_PTR, 4: STATUS_PTR})
    mem.strings[0xDEAD0000] = "random.mode"
    drive(lp.plugin._get_setting(cpu=None))
    assert "random.mode" in lp.plugin.queries


# --- the report ------------------------------------------------------------- #

def test_report_records_configured_queried_and_known(tmp_path):
    mem = _Mem()
    lp = _load(tmp_path, {"random": {"mode": "deterministic"}}, mem=mem)
    _query(lp, "random.mode", mem)
    _query(lp, "future.knob", mem)
    lp.plugin.uninit()

    report = yaml.safe_load((tmp_path / "igloo_settings.yaml").read_text())
    assert report["schema_version"] == 1
    assert report["configured"] == {"random.mode": 2}
    assert report["queried"] == {"future.knob": "unknown", "random.mode": "ok"}
    assert "random.mode" in report["known"]


def test_report_is_written_even_with_no_settings(tmp_path):
    """An empty report still answers "which settings did this kernel consult?",
    which is the question the file exists for."""
    lp = _load(tmp_path)
    lp.plugin.uninit()
    report = yaml.safe_load((tmp_path / "igloo_settings.yaml").read_text())
    assert report["configured"] == {} and report["queried"] == {}


def test_report_keys_are_sorted(tmp_path):
    mem = _Mem()
    lp = _load(tmp_path, mem=mem)
    for key in ("zzz.b", "aaa.a", "random.mode"):
        _query(lp, key, mem)
    lp.plugin.uninit()
    queried = yaml.safe_load((tmp_path / "igloo_settings.yaml").read_text())["queried"]
    assert list(queried) == sorted(queried)


def test_no_outdir_writes_nothing(tmp_path):
    lp = _load(tmp_path, outdir=False)
    lp.plugin.uninit()
    assert not list(tmp_path.iterdir())


def test_unwritable_outdir_warns_rather_than_raising(tmp_path):
    """Teardown must not turn a completed run into a crash."""
    lp = _load(tmp_path)
    lp.plugin.outdir = str(tmp_path / "does" / "not" / "exist")
    lp.plugin.uninit()          # must not raise


# --- configured but never queried --------------------------------------------- #

class _Log:
    def __init__(self):
        self.records = []

    def __getattr__(self, level):
        return lambda msg, *a, **k: self.records.append((level, msg))


def test_configured_setting_never_queried_warns(tmp_path):
    """A kernel without the settings op never asks; the user must hear that
    their random.mode did nothing."""
    lp = _load(tmp_path, {"random": {"mode": "unblock"}})
    lp.plugin.logger = log = _Log()
    lp.plugin.uninit()
    warnings = [m for lvl, m in log.records if lvl == "warning"]
    assert len(warnings) == 1
    assert "random.mode" in warnings[0] and "predates" in warnings[0]


def test_queried_setting_does_not_warn(tmp_path):
    mem = _Mem()
    lp = _load(tmp_path, {"random": {"mode": "unblock"}}, mem=mem)
    _query(lp, "random.mode", mem)
    lp.plugin.logger = log = _Log()
    lp.plugin.uninit()
    assert not [m for lvl, m in log.records if lvl == "warning"]


def test_nothing_configured_does_not_warn(tmp_path):
    lp = _load(tmp_path)
    lp.plugin.logger = log = _Log()
    lp.plugin.uninit()
    assert not [m for lvl, m in log.records if lvl == "warning"]
