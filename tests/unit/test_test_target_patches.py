"""Schema/wiring guard for the tests/integration/test_target fixture set.

`tests/integration/` is the slow lane: a broken test patch there costs a full
per-arch guest boot to discover, and some breakages don't fail at all — a patch
listed under a name that doesn't exist on disk is *logged and ignored*, so the
fixture silently never runs and the suite still goes green.

These checks are cheap, host-side, and catch that whole class:

* every patch `base_config.yaml` lists actually exists,
* every patch under `patches/tests/` validates against the config schema,
* every verifier condition names a check the verifier implements.
"""
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TARGET = REPO_ROOT / "tests" / "integration" / "test_target"
BASE_CONFIG = TARGET / "base_config.yaml"
TEST_PATCHES = sorted((TARGET / "patches" / "tests").glob("*.yaml"))
VERIFIER = REPO_ROOT / "pyplugins" / "testing" / "verifier.py"


def _load(path):
    from penguin.common import yaml, CoreLoader
    with open(path) as handle:
        return yaml.load(handle, Loader=CoreLoader)


def test_there_are_test_patches_to_check():
    """Guards the empty-glob trap: an empty parametrize list would make every
    check below vacuously pass."""
    assert len(TEST_PATCHES) > 20


def test_every_patch_listed_in_base_config_exists():
    """A missing patch file is only an ERROR log in load_config, so the fixture
    silently never runs. That is how netbinds-announce.yaml stayed dead."""
    cfg = _load(BASE_CONFIG)
    missing = [p for p in cfg.get("patches") or []
               if not (TARGET / p).exists()]
    assert not missing, f"listed but absent: {missing}"


@pytest.mark.parametrize("path", TEST_PATCHES, ids=lambda p: p.name)
def test_test_patch_matches_the_config_schema(path):
    from penguin.penguin_config import structure
    structure.Patch(**_load(path))


def _implemented_condition_types():
    """The verifier dispatches `type: foo` to `test_foo`; read the method names
    straight off the source so this cannot drift from the plugin."""
    return set(re.findall(r"def test_([a-z_0-9]+)\(self", VERIFIER.read_text()))


def test_verifier_exposes_condition_checks():
    impl = _implemented_condition_types()
    assert {"file_contains", "yaml_contains"} <= impl


@pytest.mark.parametrize("path", TEST_PATCHES, ids=lambda p: p.name)
def test_verifier_conditions_name_an_implemented_check(path):
    impl = _implemented_condition_types()
    conditions = ((_load(path).get("plugins") or {}).get("verifier") or {}).get(
        "conditions") or {}
    for name, case in conditions.items():
        assert isinstance(case, dict), f"{name}: condition is not a mapping"
        kind = case.get("type")
        assert kind, f"{name}: no type"
        assert kind in impl, f"{name}: verifier has no test_{kind}"


@pytest.mark.parametrize("path", TEST_PATCHES, ids=lambda p: p.name)
def test_file_conditions_name_a_file(path):
    """`file_contains` with no `file` silently checks nothing."""
    conditions = ((_load(path).get("plugins") or {}).get("verifier") or {}).get(
        "conditions") or {}
    for name, case in conditions.items():
        if case.get("type") in ("file_contains", "file_not_contains",
                                "csv_contains", "yaml_contains"):
            assert case.get("file"), f"{name}: no file"
        if case.get("type") in ("file_contains", "file_not_contains",
                                "csv_contains"):
            assert case.get("string") or case.get("strings"), \
                f"{name}: no string(s) to look for"


# --- the entropy fixture specifically (penguin#918) ------------------------- #

ENTROPY = TARGET / "patches" / "tests" / "entropy.yaml"


def test_entropy_fixture_is_wired_into_base_config():
    cfg = _load(BASE_CONFIG)
    assert "./patches/tests/entropy.yaml" in (cfg.get("patches") or [])
    # Without the plugin in the run's plugin set, the guest kernel's query goes
    # unanswered, random.mode silently stays at its compiled-in default, and the
    # fixture would pass on 6.13 while testing nothing.
    assert "igloo_settings" in (cfg.get("plugins") or {})


def test_entropy_fixture_requests_deterministic_mode():
    """deterministic is chosen over unblock because it exercises the
    output-substitution call sites as well as the unblocking ones."""
    cfg = _load(ENTROPY)
    assert cfg["plugins"]["igloo_settings"]["settings"]["random"]["mode"] == \
        "deterministic"


def test_entropy_mode_is_a_value_the_plugin_accepts():
    """Cross-check the fixture against the plugin's own registry, so a renamed
    mode cannot pass schema validation and then fail in the guest."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "_igloo_settings_reg",
        REPO_ROOT / "pyplugins" / "hyper" / "igloo_settings.py")
    # The module imports `penguin`, which is installed; no plugin manager needed
    # to read SETTINGS.
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mode = _load(ENTROPY)["plugins"]["igloo_settings"]["settings"]["random"]["mode"]
    assert mode in mod.SETTINGS["random.mode"].choices


def test_entropy_fixture_checks_the_setting_was_actually_served():
    """The load-bearing assertion: if the hypercall number or the argument
    convention were wrong the kernel would fall back to its default, and every
    timing check would still pass on 6.13 where the CRNG seeds by itself."""
    conds = _load(ENTROPY)["plugins"]["verifier"]["conditions"]
    served = conds["entropy+setting_served"]
    assert served["type"] == "yaml_contains"
    assert served["file"] == "igloo_settings.yaml"
    assert served["subkeys"]["queried"]["random.mode"] == "ok"
    assert served["subkeys"]["configured"]["random.mode"] == 2


def test_entropy_fixture_probes_before_firmware_init():
    """The bug reproduces before the CRNG seeds; a probe that only runs from
    /tests/ would pass on 6.13 regardless of the patch."""
    sf = _load(ENTROPY)["static_files"]
    early = [k for k in sf if k.startswith("/igloo/source.d/")]
    assert early, "no early probe"
    body = sf[early[0]]["contents"]
    assert "/getrandom_probe" in body
    # Sourced by init.sh, so an `exit` here would take init down with it.
    assert not re.search(r"^\s*exit\b", body, re.M)


def test_getrandom_probe_is_pulled_into_the_fixture_image():
    """The fixture execs /getrandom_probe, which only exists in the guest fs if
    test.py copies it out of the image."""
    assert "getrandom_probe" in (TARGET / "test.py").read_text()


def test_getrandom_probe_has_a_makefile_rule():
    """guest-utils/native/Makefile has no generic pattern rule: a .c with no
    explicit rule is listed in `all` and then fails to build."""
    mk = (REPO_ROOT / "guest-utils" / "native" / "Makefile").read_text()
    assert re.search(r"^out/%/getrandom_probe:", mk, re.M)


def test_getrandom_probe_is_built_static():
    """Static so lib_inject is not in the picture when the thing under test is a
    syscall's blocking behaviour. The nix path (nix/mk-native-helpers.nix) puts
    unlisted sources in its static default case; the Makefile needs the -static
    flags, which come from CFLAGS_$* rather than CFLAGS_DYNAMIC_$*."""
    mk = (REPO_ROOT / "guest-utils" / "native" / "Makefile").read_text()
    rule = mk.split("out/%/getrandom_probe:")[1].split("\n\n")[0]
    assert "CFLAGS_$*" in rule and "CFLAGS_DYNAMIC" not in rule
    nix = (REPO_ROOT / "nix" / "mk-native-helpers.nix").read_text()
    assert "getrandom_probe" not in nix, \
        "the nix builder's default case is static; an explicit case would mean " \
        "someone changed the linkage"


def test_probe_covers_the_readiness_paths():
    """random_poll() is a patched call site with no other test.

    It computes its own mask -- on 4.10 from the input pool directly, not from
    anything proc_do_entropy() reports -- so unblocking the read paths leaves
    poll() waiting forever, and the only wakeup is entropy being credited. The
    read-side probes cannot see that. poll(), select() and epoll_wait() reach
    the same ->poll through three different kernel implementations and real
    daemons use all three, so require all three by name.
    """
    src = (REPO_ROOT / "guest-utils" / "native" / "getrandom_probe.c").read_text()
    for call in ("poll(", "select(", "epoll_wait("):
        assert call in src, f"probe does not exercise {call}"
    for name in ("dev_random_poll", "dev_random_select", "dev_random_epoll"):
        assert name in src, f"probe reports no {name} check"


def test_probe_bulk_read_exceeds_one_fill_block():
    """Both trees fill userspace from a 64-byte on-stack block, so a 32-byte
    read runs the loop exactly once -- a short-read or -EFAULT bug in the
    multi-block path is invisible until the request exceeds one block."""
    src = (REPO_ROOT / "guest-utils" / "native" / "getrandom_probe.c").read_text()
    m = re.search(r"^#define BULK_BYTES\s+(\d+)", src, re.M)
    assert m, "no BULK_BYTES"
    assert int(m.group(1)) > 64, "bulk read does not exceed one fill block"


def test_probe_checks_grnd_random_separately():
    """On 4.10 the syscall routes GRND_RANDOM straight into _random_read(),
    skipping crng_wait_ready() -- so a fix that unblocks getrandom(0) can leave
    getrandom(GRND_RANDOM) wedged. Different function, own check."""
    src = (REPO_ROOT / "guest-utils" / "native" / "getrandom_probe.c").read_text()
    assert "GRND_RANDOM" in src and "getrandom_random" in src


# --- fixtures nothing runs -------------------------------------------------- #

# Fixtures that are deliberately, or historically, not run anywhere. Each entry
# is debt: the file exists, nothing executes it, and CI is green regardless.
# Listed explicitly so the debt is visible and so a NEWLY orphaned fixture
# fails this test instead of joining them silently.
#
# All of these predate the check. Two are commented out in base_config.yaml
# (syscall, uboot_env_cmp); the rest are simply unreferenced. Tracked as
# rehosting/penguin#940, which is also where the netbinds_announce history is.
KNOWN_UNRUN = {
    # Open/close storm meant for a KASAN or slab-debug kernel and core.smp > 1,
    # run by hand with test.py -t anonfs_storm.yaml.
    "anonfs_storm.yaml",
    # Stress run of portal_mem_pressure.yaml (minutes per cell), run by hand
    # with test.py -t portal_stress.yaml.
    "portal_stress.yaml",
    "proc_mtd_missing.yaml",
    "syscall.yaml",
    "sysctl_verify.yaml",
    "uboot_env_cmp.yaml",
}

CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "build.yaml"
# Workflows that run fixtures standalone with `test.py -t`: the per-PR one and
# the nightly stress run (portal_mem_pressure, osi_churn).
CI_WORKFLOWS = [CI_WORKFLOW,
                REPO_ROOT / ".github" / "workflows" / "nightly-stress.yaml"]


def _standalone_ci_fixtures():
    return set(re.findall(r"-t\s+(\S+\.yaml)",
                          "\n".join(w.read_text() for w in CI_WORKFLOWS)))


def _fixtures_run_somewhere():
    """Fixture names reachable either from base_config's patch list or from a
    `test.py -t <name>` invocation in CI (per PR or nightly)."""
    cfg = _load(BASE_CONFIG)
    listed = {p.split("/")[-1] for p in (cfg.get("patches") or [])
              if "patches/tests" in p}
    return listed | _standalone_ci_fixtures()


def test_every_fixture_is_run_by_something():
    """A fixture nothing executes is invisible: it neither passes nor fails.

    That is how netbinds_announce.yaml spent its whole life -- its origin commit
    said it was "wired into CI on one combo", the job was never added, and a
    later commit put it in base_config.yaml misspelled, which load_config only
    ERROR-logs.
    """
    run = _fixtures_run_somewhere()
    orphans = sorted(
        p.name for p in TEST_PATCHES
        # <test>.state.yaml is an nvram state preset consumed by test.py
        # alongside its fixture, not a patch in its own right.
        if not p.name.endswith(".state.yaml")
        and p.name not in run
        and p.name not in KNOWN_UNRUN
    )
    assert not orphans, (
        "these fixtures are not in base_config.yaml's patch list and are not "
        f"run standalone in CI, so nothing executes them: {orphans}. Either "
        "wire them up or add them to KNOWN_UNRUN with a reason.")


def test_known_unrun_list_has_no_stale_entries():
    """Keeps the debt list honest: once a fixture is wired up, it must come off
    the list, or the list stops meaning anything."""
    run = _fixtures_run_somewhere()
    stale = sorted(KNOWN_UNRUN & run)
    assert not stale, f"now run, remove from KNOWN_UNRUN: {stale}"


def test_known_unrun_entries_all_exist():
    names = {p.name for p in TEST_PATCHES}
    missing = sorted(KNOWN_UNRUN - names)
    assert not missing, f"KNOWN_UNRUN names a file that is gone: {missing}"


def test_netbinds_announce_runs_standalone_in_ci():
    """It cannot go in the merged suite: it needs announce_debounce_s 5 while
    netbinds.yaml and netbinds_lifecycle.yaml both pin 0, and there is one
    scalar per run. `test.py -t` strips the other patches/tests entries, so the
    standalone job gets a config where its value actually applies."""
    ci = CI_WORKFLOW.read_text()
    assert "-t netbinds_announce.yaml" in ci
    # And it must NOT be back in the merged list, or it would break lifecycle.
    listed = {p.split("/")[-1] for p in (_load(BASE_CONFIG).get("patches") or [])}
    assert "netbinds_announce.yaml" not in listed
    announce = _load(TARGET / "patches" / "tests" / "netbinds_announce.yaml")
    assert announce["plugins"]["netbinds"]["announce_debounce_s"] != 0
    for merged in ("netbinds.yaml", "netbinds_lifecycle.yaml"):
        other = _load(TARGET / "patches" / "tests" / merged)
        assert other["plugins"]["netbinds"]["announce_debounce_s"] == 0, \
            f"{merged} no longer pins 0; re-check whether the conflict still holds"


def test_entropy_unblock_runs_standalone_in_ci():
    """`unblock` is a distinct branch from `deterministic` on 4.10
    (extract_crng_user vs igloo_random_read_user) and random.mode is one scalar
    per boot, so it cannot ride along in the merged suite -- which pins
    `deterministic`. Without a standalone job the branch a user is most likely
    to select would be the untested one."""
    ci = CI_WORKFLOW.read_text()
    assert "-t entropy_unblock.yaml" in ci
    listed = {p.split("/")[-1] for p in (_load(BASE_CONFIG).get("patches") or [])}
    assert "entropy_unblock.yaml" not in listed, \
        "in the merged suite it would fight entropy.yaml over random.mode"

    tests = TARGET / "patches" / "tests"
    unblock = _load(tests / "entropy_unblock.yaml")
    merged = _load(tests / "entropy.yaml")

    def mode(cfg):
        return cfg["plugins"]["igloo_settings"]["settings"]["random"]["mode"]

    assert mode(unblock) == "unblock"
    assert mode(merged) == "deterministic"
    assert mode(unblock) != mode(merged), \
        "the whole point is that the two fixtures select different branches"

    # And it must assert the value actually served, or a run that silently fell
    # back to the compiled-in default would still pass every other check.
    served = unblock["plugins"]["verifier"]["conditions"]["entropy_unblock+setting_served"]
    assert served["subkeys"]["configured"]["random.mode"] == 1


# --- the merged suite must be satisfiable ----------------------------------- #

def _merged_fixtures():
    cfg = _load(BASE_CONFIG)
    return [TARGET / p for p in (cfg.get("patches") or []) if "patches/tests" in p]


def _scalar_settings(obj, path=()):
    """Yield (path, value) for every non-container leaf. Lists are skipped:
    patch_config appends them, so two fixtures cannot disagree about one."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from _scalar_settings(value, path + (str(key),))
    elif not isinstance(obj, list):
        yield path, obj


def test_merged_suite_has_no_conflicting_settings():
    """The merged suite is one config: when two fixtures set the same key to
    different values, patch_config keeps the later one and only mentions it in a
    verbose log, so the earlier fixture runs against a config it was not
    written for.

    netbinds_announce.yaml is the case that motivated this: it needs
    announce_debounce_s 5, netbinds.yaml and netbinds_lifecycle.yaml need 0, and
    only a misspelt patch path kept it from silently breaking one side. A fixture
    that needs a different value belongs in a standalone `test.py -t` job.
    """
    base = {k: v for k, v in _load(BASE_CONFIG).items() if k != "patches"}
    owner = {path: (value, "base_config.yaml")
             for path, value in _scalar_settings(base)}
    conflicts = []
    for fixture in _merged_fixtures():
        for path, value in _scalar_settings(_load(fixture) or {}):
            if path in owner and owner[path][0] != value:
                prev_value, prev_file = owner[path]
                conflicts.append(
                    f"{'.'.join(path)}: {prev_file}={prev_value!r} vs "
                    f"{fixture.name}={value!r}")
            owner[path] = (value, fixture.name)
    assert not conflicts, (
        "fixtures in base_config.yaml's patch list disagree, so one of them "
        "cannot be getting the config it expects; run one standalone with "
        f"`test.py -t` instead: {conflicts}")


def test_the_conflict_check_catches_netbinds_announce():
    """The check above would have flagged the original bug: put
    netbinds_announce.yaml in the merged list and it conflicts."""
    tests = TARGET / "patches" / "tests"
    seen = {}
    for name in ("netbinds.yaml", "netbinds_lifecycle.yaml",
                 "netbinds_announce.yaml"):
        for path, value in _scalar_settings(_load(tests / name)):
            if path == ("plugins", "netbinds", "announce_debounce_s"):
                seen[name] = value
    assert len(set(seen.values())) > 1, seen


def test_every_standalone_ci_fixture_exists():
    """The other direction of test_every_fixture_is_run_by_something: a `-t`
    in CI naming a file that is not there."""
    names = {p.name for p in TEST_PATCHES}
    named = _standalone_ci_fixtures()
    assert named, "no standalone fixture jobs found in CI; did the -t form change?"
    missing = sorted(named - names)
    assert not missing, f"CI runs fixtures that do not exist: {missing}"


def test_test_py_rejects_a_fixture_that_does_not_exist(monkeypatch):
    """load_config only logs a patch it cannot find, so `test.py -t <typo>`
    would boot base_config with no fixture in it. It must refuse up front,
    before it touches docker."""
    import importlib.util
    from click.testing import CliRunner
    # test.py imports its sibling console_scan.py, as it does when run as a script.
    monkeypatch.syspath_prepend(str(TARGET))
    spec = importlib.util.spec_from_file_location("_test_target_cli",
                                                  TARGET / "test.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    result = CliRunner().invoke(
        mod.test, ["-a", "armel", "-k", "6.13", "-t", "netbinds-announce.yaml"])
    assert result.exit_code != 0
    assert "no such fixture" in result.output


def _test_py(monkeypatch):
    import importlib.util
    monkeypatch.syspath_prepend(str(TARGET))
    spec = importlib.util.spec_from_file_location("_test_target_py", TARGET / "test.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_a_guest_script_that_fails_is_a_failure_of_the_run(monkeypatch, tmp_path):
    """run_tests.sh prints "/tests/x.sh FAIL" for a script that exits with an
    error. About 20 scripts have no verifier condition on their own exit, so
    test.py has to read that line itself."""
    tt = _test_py(monkeypatch)
    run = tmp_path / "3"
    run.mkdir()
    monkeypatch.setattr(tt, "latest_results", lambda: run)
    assert tt.failed_guest_scripts(None) == []  # no console: other checks report that
    (run / "console.log").write_text(
        "Running test a.sh\n/tests/a.sh PASS\n"
        "Running test b_2.py\n[ 12.3] eth0: link up/tests/b_2.py FAIL\n")
    assert tt.failed_guest_scripts(None) == ["b_2.py"]
    assert tt.failed_guest_scripts(run) == []  # an older run's results, not this one's

    monkeypatch.setattr(tt, "assert_penguin_run_succeeded", lambda: None)  # every condition passed
    monkeypatch.setattr(tt, "penguin_run", lambda *a, **kw: (True, None))
    monkeypatch.setattr(tt, "create_tar_gz_with_binaries", lambda *a: None)
    monkeypatch.setattr(tt.subprocess, "run", lambda *a, **kw: type("R", (), {"stdout": b""}))
    monkeypatch.setattr(tt, "TEST_DIR", tmp_path)
    (tmp_path / "base_config.yaml").write_text(BASE_CONFIG.read_text())
    seen = iter([None])  # the results directory before the run, then this run's
    monkeypatch.setattr(tt, "latest_results", lambda: next(seen, run))
    with pytest.raises(AssertionError, match="b_2.py"):
        tt.run_test("6.13", "armel", "img", scan_console=False, wedge_quiet=0, stall_quiet=0)
