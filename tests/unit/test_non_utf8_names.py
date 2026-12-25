"""File names need not be UTF-8. The same tree under plain and under such names
must give the same config, apart from the names themselves."""
import os
import sys
import tarfile
from pathlib import Path

import pytest

from penguin.common import CoreLoader, yaml
from penguin.init_plugin import InitContext
from penguin.init_runner import InitPluginRunner, load_manifest
from penguin.plugin_manager import IGLOOPluginManager, _import_plugin_classes

REPO = Path(__file__).resolve().parents[2]
PLUGINS = {
    "cluster_collector": ["ClusterCollector"],
    "interface_finder": ["InterfaceFinder"],
    "netdevs": ["NetdevsTailored"],
    "pseudofile_finder": ["PseudofileFinder"],
    "pseudofile_patches": ["PseudofilesTailored"],
    "shims": ["ShimStopBins", "ShimNoModules"],
    "static_files": ["GenerateMissingDirs", "GenerateMissingFiles", "GenerateShellMounts"],
}
ODD = b"\xe9"

# CI has no ripgrep, and the fallback without it never decodes a list of names.
RG = f"""#!{sys.executable}
import os, re, sys
args = sys.argv[1:]
root, pattern = args[-1], args[-2].encode()
end = b"\\0" if "--null" in args else b"\\n"
for d, _, files in os.walk(os.fsencode(root)):
    for name in files:
        path = os.path.join(d, name)
        if not os.path.islink(path) and re.search(pattern, open(path, "rb").read()):
            sys.stdout.buffer.write(path + end)
"""


def make_tree(root: Path, mark: bytes) -> None:
    def put(rel: bytes, data: bytes = b"") -> None:
        path = os.path.join(os.fsencode(root), rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, 0o755)

    def link(rel: bytes, target: bytes) -> None:
        path = os.path.join(os.fsencode(root), rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(target, path)

    put(b"etc/init.d/s" + mark,
        b"#!/bin/sh\nifconfig eth7 up\ncat /proc/invented_a /dev/invented0\n")
    put(b"usr/bin/prog" + mark, b"\x7fELF\0/sys/class/net/wan9\0/dev/invented1\0")
    put(b"opt/d" + mark + b"/insmod")
    put(b"opt/d" + mark + b"/reboot")
    put(b"opt/d" + mark + b"/m.sh", b"#!/bin/sh\nls /mnt/invented/x\n")
    put(b"opt/d" + mark + b"/hosts", b"10.0.0.1 x\n")
    link(b"etc/hosts", b"/opt/d" + mark + b"/hosts")
    link(b"var", b"/tmp/v" + mark)


def init(tmp: Path, mark: bytes):
    """Run the plugins on the tree; return (manifest, {patch: loaded yaml})."""
    root = tmp / "fs"
    root.mkdir(parents=True)
    make_tree(root, mark)
    with tarfile.open(tmp / "fs.tar.gz", "w:gz") as tar:
        tar.add(root, ".")
    ctx = InitContext(tmp / "fs.tar.gz", root, tmp, tmp / "static", tmp / "static_patches")
    classes = []
    for file, names in PLUGINS.items():
        found = dict(_import_plugin_classes(f"{REPO}/pyplugins/init/{file}.py"))
        classes += [found[n] for n in names]
    if hasattr(IGLOOPluginManager, "instance"):
        del IGLOOPluginManager.instance
    runner = InitPluginRunner(classes, ctx, manager=IGLOOPluginManager(), jobs=4)
    runner.render_patches(runner.run())
    patches = {}
    for path in ctx.patch_dir.glob("*.yaml"):
        with open(path) as f:
            patches[path.stem] = yaml.load(f, Loader=CoreLoader)
    return load_manifest(ctx.static_dir), patches


def renamed(value):
    """`value` with the odd byte in every string and key replaced by an X."""
    if isinstance(value, dict):
        return {renamed(k): renamed(v) for k, v in value.items()}
    if isinstance(value, list):
        return [renamed(v) for v in value]
    return value.replace(os.fsdecode(ODD), "X") if isinstance(value, str) else value


@pytest.mark.parametrize("have_rg", [True, False])
def test_same_config_under_odd_names(tmp_path, monkeypatch, have_rg):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    rg = bin_dir / "rg"
    rg.write_text(RG if have_rg else "#!/bin/sh\nexit 2\n")
    rg.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")

    _, plain = init(tmp_path / "plain", b"X")
    manifest, odd = init(tmp_path / "odd", ODD)

    assert {n: e.get("error") for n, e in manifest.items() if e["status"] != "ok"} == {}
    assert plain["netdevs.dynamic"]["netdevs"] == ["eth7", "wan9"]
    assert odd["netdevs.dynamic"] == plain["netdevs.dynamic"]
    assert set(plain["pseudofiles.dynamic"]["pseudofiles"]) == {
        "/dev/invented0", "/dev/invented1", "/proc/invented_a"}
    assert odd["pseudofiles.dynamic"] == plain["pseudofiles.dynamic"]

    # Paths keep their exact bytes, through the YAML file and back
    shims = odd["static.shims.no_modules"]["static_files"]
    assert [os.fsencode(p) for p in shims] == [b"/opt/d" + ODD + b"/insmod"]
    assert renamed(odd) == plain
