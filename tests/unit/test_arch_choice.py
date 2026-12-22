"""
Switching between armel and aarch64 when a firmware can run as either
(penguin.arch_choice): the comment in config.yaml and the loader's
stale-arch warning.
"""

import tarfile

import pytest
import yaml

from penguin import arch_choice, gen_config
from penguin import penguin_config as pc
from penguin.init_plugin import InitContext
from penguin.init_runner import InitPluginRunner
from pyplugins.init import base_patch as base_patch_mod
from pyplugins.init.arch_id import ArchId
from pyplugins.init.base_patch import BasePatch
from test_arch_override import InitFinder, KernelVersionFinder, _fresh_manager, _load

CONFIG = """\
core:
  arch: armel
  kernel: '6.13'
static_files: {}
"""
REPORT = {"arch": "armel", "alternative": "aarch64", "reason": "only modules are 64-bit"}


@pytest.fixture
def warnings(monkeypatch):
    got = []
    monkeypatch.setattr(pc.logger, "warning", got.append)
    pc._warned_overrides.clear()
    return got


@pytest.fixture
def proj(tmp_path):
    p = tmp_path / "proj"
    (p / "static").mkdir(parents=True)
    (p / "config.yaml").write_text(CONFIG)
    (p / "static" / "ArchId.yaml").write_text("armel\n")
    (p / "static" / "ArchIdReport.yaml").write_text(yaml.safe_dump(REPORT))
    (p / "results").mkdir()
    return p


def _edit_arch(proj, arch):
    text = (proj / "config.yaml").read_text()
    (proj / "config.yaml").write_text(text.replace("\n  arch: armel\n", f"\n  arch: {arch}\n"))


def test_comment_names_the_alternative(proj):
    gen_config.comment_arch_choice(proj)
    text = (proj / "config.yaml").read_text()
    above = text.split("  arch: armel\n")[0]
    assert "# ARCH CHOICE: armel and aarch64 are both possible" in above
    assert "`arch: aarch64`" in above
    assert yaml.safe_load(text) == yaml.safe_load(CONFIG)


def test_no_comment_without_an_alternative(proj):
    (proj / "static" / "ArchIdReport.yaml").write_text("arch: armel\n")
    gen_config.comment_arch_choice(proj)
    assert (proj / "config.yaml").read_text() == CONFIG


def test_switching_to_the_alternative_needs_no_refresh(proj, warnings):
    _edit_arch(proj, "aarch64")
    assert _load(proj)["core"]["arch"] == "aarch64"
    assert not [w for w in warnings if "refresh" in w]


def test_switching_to_another_arch_still_asks_for_refresh(proj, warnings):
    _edit_arch(proj, "mipsel")
    _load(proj)
    assert [w for w in warnings if "refresh" in w]


def test_generated_base_patch_is_the_same_for_both(tmp_path, monkeypatch):
    # What makes the one-line switch enough.
    static = tmp_path / "igloo_static"
    (static / "guest-utils" / "scripts").mkdir(parents=True)
    monkeypatch.setattr(base_patch_mod, "STATIC_DIR", str(static))
    base = {}
    for arch in ("armel", "aarch64"):
        out = tmp_path / arch
        (out / "fs").mkdir(parents=True)
        with tarfile.open(out / "fs.tar.gz", "w:gz") as t:
            t.add(out / "fs", arcname=".")
        ctx = InitContext(out / "fs.tar.gz", out / "fs", out, out / "static",
                          out / "static_patches", options={"arch": arch})
        patches = InitPluginRunner([ArchId, BasePatch, KernelVersionFinder, InitFinder],
                                   ctx, manager=_fresh_manager(), jobs=1).run()
        assert gen_config.lift_config_values(patches)["core.arch"] == arch
        base[arch] = patches["base"][0]
    assert base["armel"] == base["aarch64"]


def test_refresh_keeps_the_recorded_alternative(proj):
    # Refresh always runs with config.yaml's arch, so it does not detect again.
    archive = proj / "fs.tar.gz"
    (proj / "fs").mkdir()
    with tarfile.open(archive, "w:gz") as t:
        t.add(proj / "fs", arcname=".")
    ctx = InitContext(archive, proj / "fs", proj, proj / "static",
                      proj / "static_patches", options={"arch": "aarch64"})
    InitPluginRunner([ArchId], ctx, manager=_fresh_manager(), jobs=1).run()
    assert arch_choice.arch_alternative(proj / "static", "aarch64") == ("armel", REPORT["reason"])
