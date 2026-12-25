"""
Unit tests for the pyplugin side of the pseudofile model expansion.

These cover behavior that the schema tests (test_config.py) can't reach:

  * the @register_model registry — the low-friction "expand models in Python"
    path that backs `model: custom` in YAML;
  * the init-time provenance tagging in PseudofilesTailored, which marks every
    synthesized stub `provenance: default` so it self-reports at runtime.

Both run on the host: registry.py is dependency-free, and pseudofile_patches.py
imports only `penguin.*` (resolved via the conftest version.txt shim). The
*runtime* halves — custom models served in a live guest, and default hits
landing in pseudofiles_failures.yaml — are emulator-only and live in the
test_target fixture, not here.
"""

import importlib.util
import logging
import os
import sys
import tarfile

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
PYPLUGINS = os.path.join(REPO_ROOT, "pyplugins")
if PYPLUGINS not in sys.path:
    sys.path.insert(0, PYPLUGINS)


def _load(mod_name, rel_path):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(REPO_ROOT, rel_path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# @register_model registry (Workstream 3: easy Python extension)
# --------------------------------------------------------------------------- #
@pytest.fixture
def registry():
    # Fresh module per test so registrations don't leak between cases.
    sys.modules.pop("hyperfile.models.registry", None)
    return _load("hyperfile.models.registry", "pyplugins/hyperfile/models/registry.py")


def test_register_and_get_model_roundtrip(registry):
    @registry.register_model("read", "my_sensor")
    class MySensorRead:
        pass

    assert registry.get_model("read", "my_sensor") is MySensorRead


def test_register_model_decorator_returns_class_unchanged(registry):
    # must behave as a transparent decorator (class still usable directly)
    class Base:
        pass

    decorated = registry.register_model("write", "w1")(Base)
    assert decorated is Base


def test_get_model_unknown_name_returns_none(registry):
    assert registry.get_model("read", "does_not_exist") is None


def test_get_model_unknown_domain_returns_none(registry):
    # lookups on an unknown domain are a quiet None, not a raise
    assert registry.get_model("nope", "x") is None


def test_register_model_unknown_domain_raises(registry):
    with pytest.raises(ValueError):
        registry.register_model("bogus_domain", "x")


def test_registry_covers_all_mixin_domains(registry):
    # every domain the docs promise must accept a registration
    for domain in ("read", "write", "poll", "lseek", "mmap", "open", "release", "ioctl"):
        @registry.register_model(domain, f"probe_{domain}")
        class _Probe:
            pass

        assert registry.get_model(domain, f"probe_{domain}") is _Probe


# --------------------------------------------------------------------------- #
# Provenance tagging at init (Workstream 5: observability)
# --------------------------------------------------------------------------- #
class _FakeFinder:
    nested: dict = {}

    def __init__(self, pseudofiles):
        self.pseudofiles = pseudofiles


class _FakePlugins:
    def __init__(self, pseudofiles):
        self.PseudofileFinder = _FakeFinder(pseudofiles)


def _run_tailored_patch(pseudofiles):
    pfp = _load("init.pseudofile_patches", "pyplugins/init/pseudofile_patches.py")
    inst = pfp.PseudofilesTailored.__new__(pfp.PseudofilesTailored)
    inst.plugins = _FakePlugins(pseudofiles)
    return inst.patch(None)  # ctx is unused by patch()


def test_tailored_patch_tags_dev_node_default_on_all_domains():
    out = _run_tailored_patch({"dev": ["/dev/discovered"]})
    node = out["pseudofiles"]["/dev/discovered"]
    assert node["read"] == {"model": "zero", "provenance": "default"}
    assert node["write"] == {"model": "discard", "provenance": "default"}
    # /dev nodes also get a default ioctl, tagged on the wildcard handler
    assert node["ioctl"]["*"]["provenance"] == "default"
    assert node["ioctl"]["*"]["model"] == "return_const"


def test_tailored_patch_proc_node_has_no_ioctl():
    out = _run_tailored_patch({"proc": ["/proc/discovered"]})
    node = out["pseudofiles"]["/proc/discovered"]
    assert node["read"]["provenance"] == "default"
    assert node["write"]["provenance"] == "default"
    assert "ioctl" not in node  # ioctl default is /dev-only


def test_tailored_patch_skips_critical_dev_nodes():
    pfp = _load("init.pseudofile_patches", "pyplugins/init/pseudofile_patches.py")
    critical = pfp.CRITICAL_DEV_NODES[0]
    out = _run_tailored_patch({"dev": [critical, "/dev/ok"]})
    pf = out["pseudofiles"]
    assert critical not in pf          # refused
    assert "/dev/ok" in pf             # normal node still modeled


def test_tailored_patch_empty_returns_none():
    # nothing discovered -> no patch emitted (don't write an empty section)
    assert _run_tailored_patch({}) is None


def test_tailored_patch_output_counts_as_auto_default():
    # penguin#931: conflict precedence relies on recognising these entries.
    from penguin.testing import load_pyplugin
    pf = load_pyplugin(os.path.join(REPO_ROOT, "pyplugins/hyperfile/pseudofiles.py"),
                       call_init=False, class_name="Pseudofiles").plugin
    out = _run_tailored_patch({"dev": ["/dev/x/y"], "proc": ["/proc/z"]})
    for node in out["pseudofiles"].values():
        assert pf._is_auto_default(node)


class _Archive:
    """An InitContext with the parts that PseudofileFinder.nested reads."""

    def __init__(self, root, *members):
        self.extracted_fs, self.archive_files = root, []
        for name, kind in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            self.archive_files.append(info)


def _run_pseudofile_patches(found, ctx):
    """What the expert and the tailored patch model, as two sets of paths."""
    pfp = _load("init.pseudofile_patches", "pyplugins/init/pseudofile_patches.py")
    pff = _load("init.pseudofile_finder", "pyplugins/init/pseudofile_finder.py")

    class Finder(pff.PseudofileFinder):
        pseudofiles = found
        logger = logging.getLogger("test")
    plugins = _FakePlugins(found)
    plugins.PseudofileFinder = Finder.__new__(Finder)
    plugins.PseudofileFinder.ctx = ctx
    out = []
    for cls in (pfp.PseudofilesExpert, pfp.PseudofilesTailored):
        inst = cls.__new__(cls)
        inst.plugins = plugins
        out.append(set((inst.patch(ctx) or {"pseudofiles": {}})["pseudofiles"]))
    return out


GPIO = {"dev": ["/dev/gpio/in", "/dev/gpio/out"]}


def test_built_in_device_is_not_suggested_beside_paths_under_it(tmp_path):
    from penguin.defaults import expert_knowledge_pseudofiles
    # The bare path in a program is no sign of a device: it can be for a mkdir()
    (tmp_path / "prog").write_bytes(b"\0/dev/gpio\0/dev/gpio/in\0/dev/gpio/out\0")
    ctx = _Archive(tmp_path, ("./dev/gpio", tarfile.DIRTYPE), ("./dev/gpio/in", tarfile.CHRTYPE))
    expert, tailored = _run_pseudofile_patches(GPIO, ctx)
    assert expert == set(expert_knowledge_pseudofiles) - {"/dev/gpio"}
    assert tailored == set(GPIO["dev"])


@pytest.mark.parametrize("members,script", [
    ([("./dev/gpio", tarfile.CHRTYPE)], ""),
    ([("dev/gpio", tarfile.REGTYPE)], ""),
    ([], "mknod /dev/gpio c 252 0"),
    ([], "[ -e /dev/gpio ] || mknod -m 666 /dev/gpio c 252 0"),
])
def test_paths_under_a_known_device_node_are_not_suggested(tmp_path, members, script):
    from penguin.defaults import expert_knowledge_pseudofiles
    (tmp_path / "rcS").write_text(script)
    expert, tailored = _run_pseudofile_patches(
        {"dev": [*GPIO["dev"], "/dev/other"]}, _Archive(tmp_path, *members))
    assert expert == set(expert_knowledge_pseudofiles)
    assert tailored == {"/dev/other"}


def test_mknod_of_a_path_under_it_does_not_make_it_a_device(tmp_path):
    (tmp_path / "rcS").write_text("mkdir /dev/gpio; mknod /dev/gpio/in c 127 0")
    expert, tailored = _run_pseudofile_patches(GPIO, _Archive(tmp_path))
    assert "/dev/gpio" not in expert and tailored == set(GPIO["dev"])


def test_found_directory_of_a_built_in_path_is_not_suggested(tmp_path):
    # The other way round: the built-in list has the path under the one found.
    expert, tailored = _run_pseudofile_patches(
        {"proc": ["/proc/simple_config"]}, _Archive(tmp_path))
    assert "/proc/simple_config/reset_button_s" in expert
    assert tailored == set()


def test_built_in_devices_do_not_need_the_analysis():
    from penguin.defaults import expert_knowledge_pseudofiles
    pfp = _load("init.pseudofile_patches", "pyplugins/init/pseudofile_patches.py")
    inst = pfp.PseudofilesExpert.__new__(pfp.PseudofilesExpert)
    inst.plugins = object()     # the analysis is disabled
    assert inst.patch(None) == {"pseudofiles": expert_knowledge_pseudofiles}


def test_board_gpio_patch_disables_the_gpio_device(tmp_path):
    # penguin#931: the board-specific default patch adds /dev/gpio/in, which
    # needs /dev/gpio to be a directory, but the expert-knowledge patch models
    # /dev/gpio as a device. The board patch must switch that device off.
    from penguin.defaults import expert_knowledge_pseudofiles
    assert "/dev/gpio" in expert_knowledge_pseudofiles
    for rel in ("bin/gpio", "usr/lib/libcm.so", "usr/lib/libshared.so"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("")
    pfp = _load("init.pseudofile_patches", "pyplugins/init/pseudofile_patches.py")

    class _Ctx:
        extracted_fs = tmp_path
    outs = []
    for cls in vars(pfp).values():
        if (isinstance(cls, type) and issubclass(cls, pfp.InitPlugin)
                and cls is not pfp.InitPlugin and cls.__module__ == pfp.__name__):
            out = cls.__new__(cls).patch(_Ctx()) if cls.__name__ != "PseudofilesTailored" else None
            if out and "/dev/gpio/in" in (out.get("pseudofiles") or {}):
                outs.append(out)
    assert len(outs) == 1
    assert outs[0]["pseudofiles"]["/dev/gpio"] == {"disabled": True}


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
