"""Host-side tests of how live_image stages ``static_files`` and tool wrappers,
and of the boot script that copies the NVRAM values it stages."""
import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

import penguin
from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
LIVE_IMAGE = REPO_ROOT / "pyplugins" / "core" / "live_image.py"

not_root = pytest.mark.skipif(
    os.geteuid() == 0, reason="root ignores file permissions")


@pytest.fixture
def readonly_tree(tmp_path):
    """A read-only source, like a Nix store path."""
    tree = tmp_path / "src"
    (tree / "sub").mkdir(parents=True)
    (tree / "sub" / "old").write_text("old")
    (tree / "tool").write_text("tool")
    (tree / "sub" / "old").chmod(0o444)
    (tree / "tool").chmod(0o555)
    (tree / "sub").chmod(0o555)
    tree.chmod(0o555)
    yield tree
    for d in (tree, tree / "sub"):
        d.chmod(0o755)


def _load(tmp_path, static_files):
    conf = {"core": {"arch": "armel"}, "static_files": static_files}
    return load_pyplugin(str(LIVE_IMAGE), outdir=tmp_path,
                         args={"proj_dir": str(tmp_path), "conf": conf})


def _tar(lp):
    with tarfile.open(Path(lp.plugin.staged_dir) / "filesystem.tar") as tar:
        return {m.name.removeprefix("./"): (
            m.mode, tar.extractfile(m).read().decode() if m.isfile() else None)
            for m in tar.getmembers()}


@not_root
def test_write_into_a_readonly_directory(tmp_path, readonly_tree):
    lp = _load(tmp_path, {
        "/opt/x": {"type": "host_file", "host_path": str(readonly_tree)},
        "/opt/x/sub/new": {"type": "inline_file", "contents": "new"},
        "/opt/x/sub/old": {"type": "inline_file", "contents": "replaced"},
    })
    lp.plugin._get_gen_live_image_script_bytes()
    files = _tar(lp)
    assert files["opt/x/sub/new"][1] == "new"
    assert files["opt/x/sub/old"][1] == "replaced"
    # The guest still sees the source's modes.
    assert files["opt/x"][0] == 0o555
    assert files["opt/x/sub"][0] == 0o555
    assert files["opt/x/tool"] == (0o555, "tool")


@not_root
@pytest.mark.parametrize("dest,src", [("/opt/x", "src/*"), ("/opt/x/*", "src/*")])
def test_write_over_a_readonly_glob_match(tmp_path, readonly_tree, dest, src):
    lp = _load(tmp_path, {
        dest: {"type": "host_file", "host_path": src},
        "/opt/x/tool": {"type": "inline_file", "contents": "replaced"},
        "/opt/x/sub/new": {"type": "inline_file", "contents": "new"},
    })
    lp.plugin._get_gen_live_image_script_bytes()
    files = _tar(lp)
    assert files["opt/x/tool"][1] == "replaced"
    assert files["opt/x/sub/new"][1] == "new"


def test_staging_error_names_the_entry_and_stops_the_run(tmp_path, caplog):
    lp = _load(tmp_path, {
        "/etc/a": {"type": "inline_file", "contents": "x"},
        "/etc/missing": {"type": "host_file", "host_path": "nope"},
    })
    messages = []
    lp.plugin.logger.error = messages.append
    for _ in range(2):  # the guest asks for the size, then for the contents
        with pytest.raises(FileNotFoundError):
            lp.plugin._get_gen_live_image_script_bytes()
    stops = [m for m in messages if "Halting system" in m]
    assert len(stops) == 1
    assert "static_files entry /etc/missing (host_file)" in stops[0]
    assert [c for c in lp.calls if c[0] == "panda.end_analysis"]


def _wrapper(tmp_path, monkeypatch, tool):
    static = tmp_path / "static"
    closure = static / "closures" / "armel"
    closure.mkdir(parents=True)
    (closure / "manifest.json").write_text(json.dumps({tool: f"/nix/{tool}"}))
    (closure / "closure.tar.gz").write_bytes(b"")
    lp = _load(tmp_path, {})
    fn = type(lp.plugin)._stage_tool_closure
    monkeypatch.setitem(fn.__globals__, "STATIC_DIR", str(static))
    monkeypatch.setitem(fn.__globals__, "get_arch_subdir", lambda conf: "armel")
    staged = tmp_path / "staged"
    lp.plugin._stage_tool_closure(staged)
    text = (staged / "igloo" / "utils" / tool).read_text()
    # Print the environment the tool would get, instead of running it.
    return text.replace("exec /igloo/utils/busybox unshare", "exec env #")


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")
@pytest.mark.parametrize("tool,kept", [
    ("python3", False), ("iptables", False),
    ("strace", True), ("gdbserver", True), ("ltrace", True), ("gdb", True),
])
def test_wrapper_library_variables(tmp_path, monkeypatch, tool, kept):
    script = _wrapper(tmp_path, monkeypatch, tool)
    env = {"PATH": os.environ["PATH"], "LD_LIBRARY_PATH": "/firmware/lib",
           "LD_PRELOAD": "", "PYTHONPATH": "/mine"}
    out = subprocess.run(["sh", "-c", script], env=env, capture_output=True,
                         text=True, check=True).stdout.splitlines()
    assert ("LD_LIBRARY_PATH=/firmware/lib" in out) == kept
    assert any(line.startswith("LD_PRELOAD=") for line in out) == kept
    if tool == "python3":
        assert "PYTHONPATH=/igloo/pylib:/mine" in out


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")
@pytest.mark.parametrize("values", [{}, {"lan_ip": "192.168.0.1"}])
def test_nvram_values_are_copied_without_noise(tmp_path, values):
    lines = (Path(penguin.__file__).parent.parent / "resources" / "source.d"
             / "20_populate_nvram.sh")
    if not lines.is_file():
        lines = REPO_ROOT / "src" / "resources" / "source.d" / "20_populate_nvram.sh"
    if not lines.is_file():
        pytest.skip("boot scripts are not part of this test tree")
    root = tmp_path / "igloo"
    for d in ("libnvram", "libnvram_tmpfs", "utils"):
        (root / d).mkdir(parents=True)
    for k, v in values.items():
        (root / "libnvram" / k).write_text(v)
    busybox = root / "utils" / "busybox"
    busybox.write_text('#!/bin/sh\nexec "$@"\n')
    busybox.chmod(0o755)
    # Only the copy: the mounts above it need a guest.
    script = lines.read_text().split("# Populate tmpfs", 1)[1].split("\n", 1)[1]
    proc = subprocess.run(["sh", "-c", script.replace("/igloo/", f"{root}/")],
                          capture_output=True, text=True)
    assert (proc.returncode, proc.stderr) == (0, "")
    copied = {p.name: p.read_text() for p in (root / "libnvram_tmpfs").iterdir()}
    assert copied == values


def test_static_files_are_applied_in_a_working_order(tmp_path):
    """Whatever the order in the config: deletions first, the deepest path
    first; then a directory before what goes into it; links last."""
    lp = _load(tmp_path, {
        "/a/link": {"type": "symlink", "target": "/a/b/f"},
        "/a/b/f": {"type": "inline_file", "contents": ""},
        "/a/b/c": {"type": "dir"},
        "/a/b": {"type": "dir"},
        "/old": {"type": "delete"},
        "/old/sub/file": {"type": "delete"},
        "/a/moved": {"type": "move", "from": "/b"},
    })
    assert [path for path, _ in lp.plugin._plan_actions()] == [
        "/old/sub/file", "/old", "/a/moved", "/a/b", "/a/b/c", "/a/b/f", "/a/link"]
