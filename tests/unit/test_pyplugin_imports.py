"""Every module under ``pyplugins/`` imports in the image's interpreter.

A plugin that no default config enables is never imported by the integration
tests, so a dependency that is missing, or installed but broken at import time,
goes unnoticed until someone turns the plugin on. That is how the old
``interventions/symex.py`` sat unloadable for a long time: ``import angr`` raised
inside angr itself because the image pinned an older pycparser than angr needed
(rehosting/penguin#919).

The flake runs this suite (``checks.<system>.unit-tests``) in ``testPythonEnv``,
which is the image's ``pythonEnv`` dependency set plus pytest. So importing each
module here exercises the same third-party packages the image ships, and a
plugin whose imports cannot be satisfied fails this test instead of failing at
the first run that enables it. Elsewhere, a package that is not installed skips
the test and is named, so that any failure here is a real one.

Modules are imported with :func:`penguin.testing.load_module`: the real
``plugins`` manager is replaced by the null backend, and ``hyper.consts`` is
built against the real ``igloo.ko`` ISF, so module-level code that needs those
runs as it would in a live run.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

from penguin.testing import RealKffi, load_module

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPLUGINS = REPO_ROOT / "pyplugins"

# Scripting plugins: top-level code that reads the injected ``args``/``plugins``
# and asserts on its configured arguments. They are exercised by the
# integration test_target run with those arguments; importing them bare here
# would only test the missing injection.
SCRIPTING_PLUGINS = {
    "testing/scripting_test.py",
    "testing/scripting2_test.py",
}

# Modules whose dependency ships in a different image than the runtime one.
# The import may fail only with ModuleNotFoundError for exactly this top-level
# package; any other failure (including another missing package) still fails.
OTHER_IMAGE_DEPS = {
    # sphinx is in the docs image (flake.nix: docs toolchain), not the runtime one.
    "docgen/doc_generator.py": "sphinx",
}

# Modules that catch the ImportError of this package, then fail at import all
# the same, on a name they expected from it.
FAIL_LATER_WITHOUT = {
    "apis/unwind.py": "capstone",
}

MODULES = sorted(
    p.relative_to(PYPLUGINS).as_posix()
    for p in PYPLUGINS.rglob("*.py")
    if "__pycache__" not in p.parts
)


def test_found_plugin_modules():
    # Guard against the glob silently matching nothing (e.g. a moved tree).
    assert len(MODULES) > 50, MODULES


@pytest.mark.parametrize("rel", sorted(SCRIPTING_PLUGINS) + sorted(OTHER_IMAGE_DEPS)
                         + sorted(FAIL_LATER_WITHOUT))
def test_exemptions_still_exist(rel):
    # An exemption for a file that is gone would hide nothing but should not linger.
    assert (PYPLUGINS / rel).is_file(), f"stale exemption: {rel}"


@pytest.fixture(scope="module")
def real_kffi(igloo_ko_isf):
    # Parsing the ISF dominates the per-module cost; parse it once and hand the
    # same dwarffi-backed kffi to every import.
    return RealKffi([igloo_ko_isf])


@pytest.fixture
def isolated_imports():
    """Undo the imports a module pulls in, so one module's import (with its
    ``plugins`` bound to a null manager) cannot leak into later tests."""
    saved_modules = dict(sys.modules)
    saved_path = list(sys.path)
    # Drop cached hyper.*/apis.* too, so each module rebuilds hyper.consts
    # against the kffi double bound for its own import.
    for name in [n for n in sys.modules if n.split(".")[0] in ("hyper", "apis")]:
        del sys.modules[name]
    yield
    for name in set(sys.modules) - set(saved_modules):
        del sys.modules[name]
    sys.modules.update(saved_modules)
    sys.path[:] = saved_path


@pytest.mark.parametrize("rel", MODULES)
def test_pyplugin_module_imports(rel, real_kffi, isolated_imports, missing_package):
    if rel in SCRIPTING_PLUGINS:
        pytest.skip("scripting plugin: needs its configured args injected")
    path = PYPLUGINS / rel
    expected_missing = OTHER_IMAGE_DEPS.get(rel)
    needed = FAIL_LATER_WITHOUT.get(rel)
    if needed and importlib.util.find_spec(needed) is None:
        missing_package(needed)
    try:
        load_module(str(path), pyplugins_dir=str(PYPLUGINS),
                    doubles={"kffi": real_kffi})
    except ModuleNotFoundError as e:
        package = (e.name or "").split(".")[0]
        if expected_missing and package == expected_missing:
            pytest.skip(f"{expected_missing} ships in another image")
        # Ours, or a submodule missing from an installed package: a broken import.
        if not package or (PYPLUGINS / package).exists() or (PYPLUGINS / f"{package}.py").exists() \
                or importlib.util.find_spec(package) is not None:
            raise
        missing_package(package)
