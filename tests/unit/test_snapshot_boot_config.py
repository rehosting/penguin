"""
Unit tests for how a snapshot boot finds its config without load_config
(penguin_config.snapshot_boot_config / _snapshot_keys / restore_config).

Everything here runs without a rootfs, kernel, or container.
"""

import tarfile
import textwrap

import pytest

import penguin.penguin_config as pc
from penguin.common import yaml, CoreDumper

KERNEL = "/igloo_static/kernels/6.13/zImage.armel"


def _project(tmp_path, config, files=None):
    """A project dir with config.yaml (core/sections filled in) plus files."""
    proj = tmp_path / "proj"
    (proj / "base").mkdir(parents=True)
    with tarfile.open(proj / "base" / "fs.tar.gz", "w"):
        pass
    (proj / "qcows").mkdir()
    (proj / "config.yaml").write_text(textwrap.dedent(config))
    for name, text in (files or {}).items():
        path = proj / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    return proj


MAIN = textwrap.dedent("""
    core:
      arch: armel
      version: 2
    {core}
    env: {{}}
    pseudofiles: {{}}
    nvram: {{}}
    lib_inject: {{}}
    static_files: {{}}
    plugins: {{}}
    patches:
    {patches}
""")


def _main(core="", patches=()):
    return MAIN.format(
        core=textwrap.indent(textwrap.dedent(core), "  "),
        patches="\n".join(f"- {p}" for p in patches) or "  []")


def _saved(proj, tag="boot", **core):
    """Write a saved snapshot config, as penguin_run does at save time."""
    conf = {"core": {"arch": "armel", "kernel": KERNEL, **core},
            "env": {"igloo_init": "/sbin/init"}, "plugins": {}}
    with open(pc.saved_snapshot_config_path(str(proj), tag), "w") as f:
        yaml.dump(conf, f, Dumper=CoreDumper)


def _as_used(boot_from, tag, rr_record):
    """The keys as a snapshot boot uses them (tag defaults to boot)."""
    return (boot_from, (tag or "boot") if boot_from else None, bool(rr_record))


def _loaded_keys(proj):
    """boot_from/tag/rr_record as load_config resolves them."""
    conf = pc.load_config(str(proj), str(proj / "config.yaml"), resolved_kernel=KERNEL)
    snap = conf["core"].get("snapshot") or {}
    return _as_used(snap.get("boot_from"), snap.get("tag"), conf["core"].get("rr_record"))


# --------------------------------------------------------------------------- #
# _snapshot_keys agrees with load_config
# --------------------------------------------------------------------------- #
LAYERS = {
    "only the main config": (
        _main(core="snapshot: {tag: t1, boot_from: t1}"), {}),
    "a listed patch": (
        _main(patches=["snap.yaml"]),
        {"snap.yaml": "core:\n  snapshot:\n    tag: t2\n    boot_from: t2\n"}),
    "a later patch overrides": (
        _main(core="snapshot: {tag: a, boot_from: a}", patches=["p1.yaml", "p2.yaml"]),
        {"p1.yaml": "core:\n  snapshot:\n    boot_from: b\n",
         "p2.yaml": "core:\n  snapshot:\n    tag: c\n    boot_from: c\n  rr_record: true\n"}),
    "null in a patch is ignored": (
        _main(core="snapshot: {tag: a, boot_from: a}", patches=["p1.yaml"]),
        {"p1.yaml": "core:\n  snapshot:\n    boot_from: null\n"}),
    "patch_*.yaml after listed patches": (
        _main(patches=["listed.yaml"]),
        {"listed.yaml": "core:\n  snapshot:\n    boot_from: listed\n",
         "patch_zz.yaml": "core:\n  snapshot:\n    boot_from: auto\n    tag: auto\n"}),
    "patches/ dir": (
        _main(),
        {"patches/a.yaml": "core:\n  snapshot:\n    boot_from: d\n    tag: d\n"}),
    "auto_patching off": (
        _main(core="auto_patching: false\nsnapshot: {tag: m, boot_from: m}"),
        {"patch_x.yaml": "core:\n  snapshot:\n    boot_from: ignored\n"}),
    "a missing listed patch": (
        _main(core="snapshot: {tag: m, boot_from: m}", patches=["gone.yaml"]), {}),
    "no snapshot": (_main(), {}),
}


@pytest.mark.parametrize("name", LAYERS)
def test_snapshot_keys_match_load_config(tmp_path, name):
    config, files = LAYERS[name]
    proj = _project(tmp_path, config, files)
    keys = pc._snapshot_keys(str(proj), str(proj / "config.yaml"))
    assert _as_used(keys.get("boot_from"), keys.get("tag"), keys.get("rr_record")) \
        == _loaded_keys(proj)


@pytest.mark.parametrize("config,files", [
    # a templated value: only load_config can render it
    (_main(core="snapshot: {tag: '{{ arch }}', boot_from: x}"), {}),
    # a patch that lists patches
    (_main(patches=["p.yaml"]), {"p.yaml": "patches:\n- q.yaml\n"}),
    # a layer that isn't a mapping
    (_main(patches=["p.yaml"]), {"p.yaml": "- a\n- b\n"}),
    (_main(patches=["p.yaml"]), {"p.yaml": "core:\n  snapshot: boot\n"}),
])
def test_snapshot_keys_defer_to_load_config(tmp_path, config, files):
    proj = _project(tmp_path, config, files)
    assert pc._snapshot_keys(str(proj), str(proj / "config.yaml")) is None


# --------------------------------------------------------------------------- #
# snapshot_boot_config / restore_config
# --------------------------------------------------------------------------- #
def test_snapshot_boot_config_uses_the_saved_config(tmp_path):
    proj = _project(tmp_path, _main(patches=["snap.yaml"]),
                    {"snap.yaml": "core:\n  snapshot:\n    tag: web\n    boot_from: web\n"})
    _saved(proj, "web", mem="2G")
    conf = pc.snapshot_boot_config(str(proj), str(proj / "config.yaml"))
    assert conf["core"]["mem"] == "2G"
    assert conf["core"]["kernel"] == KERNEL
    assert conf["core"]["snapshot"] == {"boot_from": "web", "tag": "web"}
    assert "rr_record" not in conf["core"]


def test_snapshot_boot_config_from_snapshot_argument(tmp_path):
    # run --from-snapshot: the provided config doesn't name the snapshot
    proj = _project(tmp_path, _main())
    _saved(proj, "boot")
    conf = pc.snapshot_boot_config(str(proj), str(proj / "config.yaml"), "boot")
    assert conf["core"]["snapshot"] == {"boot_from": "boot", "tag": "boot"}


def test_snapshot_boot_config_none_without_a_restore_or_saved_config(tmp_path):
    proj = _project(tmp_path, _main())
    _saved(proj, "boot")
    assert pc.snapshot_boot_config(str(proj), str(proj / "config.yaml")) is None
    proj2 = _project(tmp_path / "2", _main(core="snapshot: {tag: boot, boot_from: boot}"))
    assert pc.snapshot_boot_config(str(proj2), str(proj2 / "config.yaml")) is None


def test_restore_config_carries_rr_record(tmp_path):
    proj = _project(tmp_path, _main(core="rr_record: true\nsnapshot: {tag: boot, boot_from: boot}"))
    _saved(proj, "boot", rr_prepare=True)
    conf = pc.snapshot_boot_config(str(proj), str(proj / "config.yaml"))
    assert conf["core"]["rr_record"] is True


def test_restore_config_refuses_rr_record_without_rr_prepare(tmp_path):
    proj = _project(tmp_path, _main(core="rr_record: true\nsnapshot: {tag: boot, boot_from: boot}"))
    _saved(proj, "boot")
    with pytest.raises(ValueError, match="rr_prepare"):
        pc.snapshot_boot_config(str(proj), str(proj / "config.yaml"))
