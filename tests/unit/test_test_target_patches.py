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
