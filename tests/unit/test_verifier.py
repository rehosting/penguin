"""Host-side tests for the Verifier plugin (pyplugins/testing/verifier.py).

The verifier writes the JUnit `verifier.xml` that CI reads to decide whether a
run passed, so its pass/fail verdict is load-bearing. These tests pin the
verdict down at the boundaries: `all({}.values())` is `True` in Python, so a
verifier with nothing to check must be made to report a failure explicitly --
otherwise a misconfigured target reports the strongest possible false green.

Driven through `load_pyplugin`; no PANDA and no guest.
"""
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFIER = REPO_ROOT / "pyplugins" / "testing" / "verifier.py"


def _load(tmp_path, **args):
    return load_pyplugin(str(VERIFIER), outdir=tmp_path, args=args)


def _suite(tmp_path):
    """Parse the written verifier.xml into (tests, failures, {name: failed})."""
    root = ET.parse(tmp_path / "verifier.xml").getroot()
    tests = sum(int(s.get("tests", 0)) for s in root.iter("testsuite"))
    failures = sum(int(s.get("failures", 0)) for s in root.iter("testsuite"))
    cases = {
        tc.get("name"): tc.find("failure") is not None
        for tc in root.iter("testcase")
    }
    return tests, failures, cases


def _condition_file(tmp_path, name, text):
    (tmp_path / name).write_text(text)


# ---------------------------------------------------------------- empty sets

def test_zero_conditions_is_a_failure(tmp_path):
    """No conditions means nothing was verified -- never a pass."""
    lp = _load(tmp_path)
    lp.plugin.uninit()

    tests, failures, cases = _suite(tmp_path)
    # The suite must not be empty: tests="0" failures="0" passes every JUnit
    # consumer, including penguin's own integration check.
    assert tests == 1
    assert failures == 1
    assert cases == {"verifier.no_conditions": True}


def test_zero_conditions_does_not_claim_all_passed(tmp_path):
    lp = _load(tmp_path)
    lp.plugin.uninit()
    assert not lp.plugin._all_passed({})


def test_all_passed_gate(tmp_path):
    """The gate both call sites share: empty is not success."""
    gate = _load(tmp_path).plugin._all_passed
    assert gate({}) is False            # nothing checked
    assert gate({"a": True}) is True
    assert gate({"a": False}) is False
    assert gate({"a": True, "b": False}) is False


# ------------------------------------------------------- real conditions still work

def test_passing_condition_still_passes(tmp_path):
    _condition_file(tmp_path, "console.log", "hello world\n")
    lp = _load(tmp_path, conditions={
        "greets": {"type": "file_contains", "file": "console.log", "string": "hello"},
    })
    lp.plugin.uninit()

    tests, failures, cases = _suite(tmp_path)
    assert (tests, failures) == (1, 0)
    assert cases == {"greets": False}
    assert lp.plugin._all_passed({"greets": True})


def test_failing_condition_fails(tmp_path):
    _condition_file(tmp_path, "console.log", "hello world\n")
    lp = _load(tmp_path, conditions={
        "absent": {"type": "file_contains", "file": "console.log", "string": "nope"},
    })
    lp.plugin.uninit()

    tests, failures, cases = _suite(tmp_path)
    assert (tests, failures) == (1, 1)
    assert cases == {"absent": True}


# -------------------------------------------------------------- unknown types

def test_unknown_condition_type_is_a_failure(tmp_path):
    """A misspelled `type:` used to be skipped, leaving `results` empty."""
    lp = _load(tmp_path, conditions={
        "typo": {"type": "file_contians", "file": "console.log", "string": "x"},
    })
    _, results = lp.plugin.check_test_cases()
    assert results == {"typo": False}

    lp.plugin.uninit()
    tests, failures, cases = _suite(tmp_path)
    assert (tests, failures) == (1, 1)
    assert cases == {"typo": True}


def test_all_unknown_types_do_not_yield_a_vacuous_pass(tmp_path):
    """Every condition misspelled must still be red, not an empty green."""
    lp = _load(tmp_path, conditions={
        "a": {"type": "nope_one"},
        "b": {"type": "nope_two"},
    })
    lp.plugin.uninit()

    tests, failures, _ = _suite(tmp_path)
    assert (tests, failures) == (2, 2)


def test_mixed_known_and_unknown(tmp_path):
    _condition_file(tmp_path, "console.log", "hello\n")
    lp = _load(tmp_path, conditions={
        "good": {"type": "file_contains", "file": "console.log", "string": "hello"},
        "bogus": {"type": "not_a_test"},
    })
    lp.plugin.uninit()

    tests, failures, cases = _suite(tmp_path)
    assert (tests, failures) == (2, 1)
    assert cases == {"good": False, "bogus": True}


# ------------------------------------------- evaluated after every other uninit

def _writer_and_verifier(tmp_path):
    """A manager holding a plugin that writes its final file in uninit() (as
    health, pseudofiles, netbinds and the db logger do) and the real verifier
    with a condition on that file."""
    import datetime

    from penguin.plugin_manager import IGLOOPluginManager, Plugin

    class Writer(Plugin):
        def uninit(self):
            _condition_file(tmp_path, "health_final.yaml", "ok: true\n")

    lp = _load(tmp_path, conditions={
        "health": {"type": "file_contains", "file": "health_final.yaml", "string": "ok: true"},
    })
    writer = Writer.__new__(Writer)
    verifier = lp.plugin
    early, late = datetime.datetime(2026, 1, 1, 0, 0, 1), datetime.datetime(2026, 1, 1, 0, 0, 2)
    writer.load_time, verifier.load_time = early, late

    mgr = IGLOOPluginManager()
    mgr.initialize(None, {})
    mgr.plugins = {"Writer": writer, "Verifier": verifier}
    return mgr


def test_verifier_reads_files_written_by_later_unloading_plugins(tmp_path):
    # unload_all() runs in reverse load order, so a verifier loaded after a
    # writer (e.g. added by a patch) used to run first and freeze a failure
    # before the writer's final file existed. The shutdown paths call
    # unload_all() up to three times; the verdict must be the informed one.
    mgr = _writer_and_verifier(tmp_path)
    mgr.unload_all()
    mgr.unload_all()
    mgr.unload_all()

    tests, failures, cases = _suite(tmp_path)
    assert (tests, failures) == (1, 0)
    assert cases == {"health": False}


def test_verifier_loaded_between_writers_still_runs_last(tmp_path):
    # Loaded first, reverse load order alone would already put the verifier
    # last; loaded between two writers it would run before the earlier one.
    import datetime

    from penguin.plugin_manager import IGLOOPluginManager, Plugin

    class Writer(Plugin):
        def uninit(self):
            _condition_file(tmp_path, self.out, "ok: true\n")

    lp = _load(tmp_path, conditions={
        name: {"type": "file_contains", "file": f"{name}.yaml", "string": "ok: true"}
        for name in ("early", "late")
    })
    plugins = {}
    for i, (name, plugin) in enumerate([("early", Writer.__new__(Writer)),
                                        ("verifier", lp.plugin),
                                        ("late", Writer.__new__(Writer))]):
        plugin.out = f"{name}.yaml"
        plugin.load_time = datetime.datetime(2026, 1, 1, 0, 0, i)
        plugins[name] = plugin
    mgr = IGLOOPluginManager()
    mgr.initialize(None, {})
    mgr.plugins = plugins
    mgr.unload_all()

    tests, failures, cases = _suite(tmp_path)
    assert (tests, failures) == (2, 0)


def test_verifier_evaluates_once(tmp_path):
    # The verifier's own guard, apart from the manager's once-only unload: a
    # direct second uninit() does not rewrite the verdict.
    lp = _load(tmp_path, conditions={
        "health": {"type": "file_contains", "file": "health_final.yaml", "string": "ok: true"},
    })
    lp.plugin.uninit()
    assert _suite(tmp_path)[1] == 1
    _condition_file(tmp_path, "health_final.yaml", "ok: true\n")
    (tmp_path / "verifier.xml").unlink()
    lp.plugin.uninit()
    assert not (tmp_path / "verifier.xml").exists()


def test_concurrent_unload_all_still_gives_the_informed_verdict(tmp_path):
    # Review found: with two concurrent unload_all() callers (the core signal
    # watcher or timeout thread, and PANDA's pre-shutdown on the main thread),
    # the second skipped a writer whose uninit() the first was still running,
    # reached the verifier, and froze a failure before the file existed.
    import datetime
    import threading
    import time

    from penguin.plugin_manager import IGLOOPluginManager, Plugin

    started = threading.Event()

    class SlowWriter(Plugin):
        def uninit(self):
            started.set()
            time.sleep(0.5)
            _condition_file(tmp_path, "health_final.yaml", "ok: true\n")

    lp = _load(tmp_path, conditions={
        "health": {"type": "file_contains", "file": "health_final.yaml", "string": "ok: true"},
    })
    writer = SlowWriter.__new__(SlowWriter)
    writer.load_time = datetime.datetime(2026, 1, 1, 0, 0, 1)
    lp.plugin.load_time = datetime.datetime(2026, 1, 1, 0, 0, 2)
    mgr = IGLOOPluginManager()
    mgr.initialize(None, {})
    mgr.plugins = {"Writer": writer, "Verifier": lp.plugin}

    a = threading.Thread(target=mgr.unload_all)
    a.start()
    assert started.wait(5)
    mgr.unload_all()
    a.join(5)
    mgr.unload_all()

    tests, failures, cases = _suite(tmp_path)
    assert (tests, failures) == (1, 0)
    assert cases == {"health": False}


@pytest.mark.parametrize(('status', 'console', 'passed'), [
    ('PASS\n', '/tests/example.sh PASS', True),
    ('PASS\n', '/tests/example.[] Kernel panic\nsh PASS', True),
    ('FAIL\n', '/tests/example.sh FAIL', False),
    ('FAIL\n', '/tests/example.sh PASS', False),
    ('PASS\n', '/tests/example.sh FAIL', False),
    ('PASS\nFAIL\n', '/tests/example.sh PASS', False),
    ('', '/tests/example.sh PASS', False),
    (None, '/tests/example.sh PASS', True),
    (None, '/tests/example.[] Kernel panic\nsh PASS', False),
    (None, 'exitcode=0x00000000', False),
])
def test_runner_completion(tmp_path, status, console, passed):
    _condition_file(tmp_path, 'console.log', console)
    if status is not None:
        directory = tmp_path / 'shared/tests/example.sh'
        directory.mkdir(parents=True)
        (directory / 'status').write_text(status)
    # Condition names need not match script names.
    lp = _load(tmp_path, conditions={
        'example+console': {'type': 'file_contains', 'file': 'console.log',
                            'string': '/tests/example.sh PASS'},
    })
    lp.plugin.uninit()
    assert _suite(tmp_path) == (1, int(not passed), {'example+console': not passed})
