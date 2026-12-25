"""What the generated setup script (gen_live_image.sh) does to the guest's files.

The commands run on the host, on a small file tree in a temporary directory:
static_files paths point into it. Files that the script would unpack from the
tarball are made by the test.
"""
import os
import re
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
LIVE_IMAGE = REPO_ROOT / "pyplugins" / "core" / "live_image.py"
HOST_ONLY = ("hyp_file_op", "tar x", "ensure_dir", "send_portalcall")


@pytest.fixture
def guest(tmp_path):
    root = tmp_path / "root"
    root.mkdir()

    def run(entries):
        """Apply static_files (paths relative to root); gives plugin, result, portal calls."""
        def full(path):
            return str(root / path) if path else path
        conf = {full(k): {**v, **({"from": full(v["from"])} if "from" in v else {})}
                for k, v in entries.items()}
        lp = load_pyplugin(str(LIVE_IMAGE), outdir=tmp_path, args={
            "proj_dir": str(tmp_path), "conf": {"core": {"arch": "armel"}, "static_files": conf}})
        script = lp.plugin._get_gen_live_image_script_bytes().decode()
        # Keep the line numbers; drop what needs a guest.
        lines = ["" if line.startswith(("exec ", "export ", "for util")) or (
                     line.startswith("run_or_report ") and any(w in line for w in HOST_ONLY))
                 else line for line in script.splitlines()]
        calls = tmp_path / "calls"
        if run.unpack:   # only what is below root
            tar = Path(lp.plugin.staged_dir) / "filesystem.tar"
            n, = (i for i, line in enumerate(script.splitlines()) if " tar x " in line)
            with tarfile.open(tar) as t:
                if f".{root}" in t.getnames():
                    lines[n] = f"run_or_report {n + 1} tar x -om -f {tar} -C / .{root}"
        text = "\n".join(lines).replace("/igloo/boot/send_portalcall", f"echo >>{calls}")
        text = text.replace("/igloo/boot/hyp_file_op", ":").replace("/igloo/boot/busybox ", "")
        proc = subprocess.run(["sh", "-c", text], capture_output=True, text=True)
        return lp.plugin, proc, calls.read_text().split() if calls.exists() else []

    run.root = root
    run.unpack = False
    return run


def _file(path, mode=0o644, text="x\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_dir_entry_leaves_files_below_it_alone(guest):
    _file(guest.root / "etc/shadow", 0o600)
    _file(guest.root / "etc/init.d/rcS", 0o755)
    (guest.root / "etc/init.d").chmod(0o700)
    _, proc, _ = guest({"etc": {"type": "dir", "mode": 0o711}})
    assert proc.returncode == 0, proc.stderr
    assert _mode(guest.root / "etc") == 0o711
    assert _mode(guest.root / "etc/shadow") == 0o600
    assert _mode(guest.root / "etc/init.d") == 0o700


def test_igloo_folder_with_several_modes(tmp_path):
    """Every file under /igloo gets its own mode; the folder and files that
    are not listed are not touched."""
    entries = {f"/igloo/x/bin{i}": 0o755 for i in range(12)}
    entries.update({f"/igloo/x/conf{i}": 0o644 for i in range(12)})
    entries.update({f"/igloo/y/f{i}": 0o444 for i in range(450)})
    lp = load_pyplugin(str(LIVE_IMAGE), outdir=tmp_path, args={
        "proj_dir": str(tmp_path), "conf": {"core": {"arch": "armel"}, "static_files": {
            p: {"type": "inline_file", "contents": "", "mode": m} for p, m in entries.items()}}})
    script = lp.plugin._get_gen_live_image_script_bytes().decode()
    found = {}
    for mode, paths in re.findall(r"^run_or_report \d+ chmod (\S+) (.*)$", script, re.M):
        found.update({p: int(mode, 8) for p in paths.split()})
    assert found == entries


def test_mode_of_a_copied_directory_applies_to_its_files(guest, tmp_path):
    """host_file with a directory: what is copied gets the mode, what the
    firmware has there does not."""
    _file(tmp_path / "overlay/sub/run.sh", 0o644)
    (tmp_path / "overlay/link").symlink_to("/nonexistent")
    _file(guest.root / "etc/sub/run.sh")
    _file(guest.root / "etc/shadow", 0o600)
    _, proc, _ = guest({"etc": {"type": "host_file", "host_path": "overlay", "mode": 0o755}})
    assert proc.returncode == 0, proc.stderr
    assert _mode(guest.root / "etc/sub/run.sh") == 0o755
    assert _mode(guest.root / "etc/shadow") == 0o600


def test_symlink_replaces_a_link_to_a_directory(guest):
    (guest.root / "old").mkdir()
    (guest.root / "conf").symlink_to("old")
    _, proc, calls = guest({"conf": {"type": "symlink", "target": "/tmp/new"}})
    assert proc.returncode == 0 and not calls
    assert os.readlink(guest.root / "conf") == "/tmp/new"
    assert not list((guest.root / "old").iterdir())


def test_symlink_replaces_an_empty_directory(guest):
    (guest.root / "conf").mkdir()
    _, proc, calls = guest({"conf": {"type": "symlink", "target": "/tmp/new"}})
    assert proc.returncode == 0 and not calls
    assert os.readlink(guest.root / "conf") == "/tmp/new"


def test_symlink_does_not_replace_a_directory_with_files(guest, caplog):
    _file(guest.root / "conf/network")
    plugin, proc, calls = guest({"conf": {"type": "symlink", "target": "/tmp/new"}})
    assert proc.returncode == 0  # the run goes on
    assert [p.name for p in (guest.root / "conf").iterdir()] == ["network"]
    magic, line = (int(c, 16) for c in calls)
    messages = []
    plugin.logger.error = messages.append
    assert plugin._on_symlink_not_made(line) == 0
    assert str(guest.root / "conf") in messages[0] and "/tmp/new" in messages[0]
    plugin.fs_generated = True  # setup is over: not from the setup script
    assert plugin._on_symlink_not_made(line) == -1 and len(messages) == 1


def test_move_a_directory_and_link_its_old_path(guest):
    _file(guest.root / "conf/sub/run.sh", 0o750)
    _, proc, calls = guest({"conf.orig": {"type": "move", "from": "conf"},
                            "conf": {"type": "symlink", "target": "/tmp/new"}})
    assert proc.returncode == 0 and not calls, proc.stderr
    assert _mode(guest.root / "conf.orig/sub/run.sh") == 0o750
    assert os.readlink(guest.root / "conf") == "/tmp/new"


def test_move_a_directory(guest):
    _file(guest.root / "old/a")
    _, proc, _ = guest({"new": {"type": "move", "from": "old"}})
    assert proc.returncode == 0, proc.stderr
    assert (guest.root / "new/a").exists() and not (guest.root / "old").exists()


@pytest.mark.parametrize("mode", [0o1751, 0o4755])
def test_move_keeps_owner_and_mode(guest, mode):
    """The owner needs root to check; preserving times shows the same option works."""
    try:
        _file(guest.root / "su", mode)
    except PermissionError:
        if not mode & stat.S_ISUID:
            raise
        pytest.skip("a Nix build may not make setuid files")
    os.utime(guest.root / "su", (1000, 1000))
    _, proc, _ = guest({"su2": {"type": "move", "from": "su"}, "su3": {"type": "move", "from": "su"}})
    assert proc.returncode == 0, proc.stderr
    for name in ("su2", "su3"):
        assert _mode(guest.root / name) == mode
        assert (guest.root / name).stat().st_mtime == 1000
    assert not (guest.root / "su").exists()


def test_move_a_directory_onto_an_existing_one_stops(guest):
    _file(guest.root / "old/a")
    _file(guest.root / "new/b")
    _, proc, _ = guest({"new": {"type": "move", "from": "old"}})
    assert proc.returncode != 0 and "already exists" in proc.stderr
    assert (guest.root / "old/a").exists()


def test_move_into_itself_is_refused(guest):
    with pytest.raises(ValueError, match="into itself"):
        guest({"old/new": {"type": "move", "from": "old"}})


@pytest.mark.parametrize("entry,left", [
    ({"type": "move", "from": "new"}, "new\n"),
    ({"type": "inline_file", "contents": "inline\n"}, None),   # the tarball puts it there
    ({"type": "dir"}, None),
])
def test_moving_a_file_away_that_another_entry_replaces(guest, entry, left):
    """The move must take the firmware's file, and leave the other entry's alone."""
    _file(guest.root / "app", text="firmware\n")
    _file(guest.root / "new", text="new\n")
    plugin, proc, _ = guest({"app.orig": {"type": "move", "from": "app"}, "app": entry})
    assert proc.returncode == 0, proc.stderr
    assert (guest.root / "app.orig").read_text() == "firmware\n"
    assert ((guest.root / "app").read_text() if (guest.root / "app").exists() else None) == left
    script = plugin._get_gen_live_image_script_bytes().decode()
    assert script.index(f"{guest.root}/app.orig") < script.index("tar x")


def test_moving_a_copy_of_a_shimmed_program_away(guest):
    """The shim needs the program, and its symlink must not be removed again."""
    _file(guest.root / "app")
    plugin, _, _ = guest({"app.orig": {"type": "move", "from": "app"}, "app": {"type": "shim", "target": "/igloo/x"}})
    script = plugin._get_gen_live_image_script_bytes().decode()
    assert script.index(f"move_first {guest.root}/app ") < script.index(f"mv {guest.root}/app ")
    assert f"remove_first {guest.root}/app" not in script


def test_chain_and_circle_of_moves(guest):
    for name in "abc":
        _file(guest.root / name, text=name)
    _, proc, _ = guest({"b": {"type": "move", "from": "a"}, "c": {"type": "move", "from": "b"},
                        "long": {"type": "move", "from": "c"}})
    assert proc.returncode == 0, proc.stderr
    assert {p.name: p.read_text() for p in guest.root.iterdir()} == {"b": "a", "c": "b", "long": "c"}
    with pytest.raises(ValueError, match="in a circle"):
        guest({"a": {"type": "move", "from": "b"}, "b": {"type": "move", "from": "a"}})


def _tree(root):
    return {str(p.relative_to(root)): p.read_text() for p in root.rglob("*") if p.is_file()}


def _new(text, **more):
    return {"type": "inline_file", "contents": text, **more}


def _move(source, **more):
    return {"type": "move", "from": source, **more}


@pytest.mark.parametrize("firmware,entries,result", [
    # The moves of tests/integration/test_target/patches/tests/live_image.yaml
    ({}, {"nested": {"type": "dir", "mode": 0o700},
          "file_to_move": _new("one", mode=0o644), "to_dir": _move("file_to_move", mode=0o644),
          "nested/multi": _move("file_to_move", mode=0o600),
          "deep_file": _new("two", mode=0o644), "nested/move": _move("deep_file", mode=0o600)},
     {"to_dir": "one", "nested/multi": "one", "nested/move": "two"}),
    # Chains: which links the firmware has differs
    ({"b": "fw b"}, {"a": _new("new a"), "b": _move("a"), "c": _move("b")}, {"b": "new a", "c": "fw b"}),
    ({"a": "fw a"}, {"a": _new("new a"), "b": _move("a"), "c": _move("b")}, {"a": "new a", "c": "fw a"}),
    ({"a": "fw a"}, {"c": _move("b"), "b": _move("a")}, {"c": "fw a"}),
    ({"a": "fw a", "b": "fw b"}, {"c": _move("b"), "b": _move("a"), "a": _new("new a")},
     {"a": "new a", "b": "fw a", "c": "fw b"}),
    ({}, {"c": _move("b"), "b": _move("a"), "a": _new("new a")}, {"c": "new a"}),
    # Two moves of one file, one of them to a directory that only the config has
    ({"a": "fw a"}, {"a": _new("new a"), "b": _move("a"), "keep": {"type": "dir"}, "keep/a": _move("a")},
     {"a": "new a", "b": "fw a", "keep/a": "fw a"}),
    # A file goes into a directory that is itself moved
    ({"old/x": "x", "y": "y"}, {"new": _move("old"), "new/y": _move("y")}, {"new/x": "x", "new/y": "y"}),
    # A quote and a space in the names
    ({"it's a": "fw"}, {"it's a": _new("new"), "it's b": _move("it's a")}, {"it's a": "new", "it's b": "fw"}),
])
def test_moves_of_the_firmwares_and_the_configs_files(guest, firmware, entries, result):
    guest.unpack = True
    for name, text in firmware.items():
        _file(guest.root / name, text=text)
    _, proc, _ = guest(entries)
    assert proc.returncode == 0, proc.stderr
    assert _tree(guest.root) == result
    for name, entry in entries.items():
        if "mode" in entry and (guest.root / name).exists():
            assert _mode(guest.root / name) == entry["mode"]


@pytest.mark.parametrize("entries", [
    {"b": _move("a")},
    {"b": _move("a"), "a": {"type": "symlink", "target": "x"}},
    {"b": _move("a"), "a": {"type": "shim", "target": "/igloo/x"}},
    {"c": _move("b"), "b": _move("a")},
])
def test_a_source_that_nothing_provides_stops(guest, entries):
    guest.unpack = True
    _, proc, _ = guest(entries)
    assert proc.returncode != 0 and "move source missing" in proc.stderr
    assert not _tree(guest.root)


def test_moving_a_dangling_symlink_of_the_firmware_away(guest):
    guest.unpack = True
    (guest.root / "conf").symlink_to("/tmp/made/at/run/time")
    _, proc, _ = guest({"conf": _new("new"), "conf.orig": _move("conf")})
    assert proc.returncode == 0, proc.stderr
    assert os.readlink(guest.root / "conf.orig") == "/tmp/made/at/run/time"
    assert not (guest.root / "conf").is_symlink() and (guest.root / "conf").read_text() == "new"
