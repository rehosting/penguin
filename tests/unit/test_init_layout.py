"""`penguin init` on firmware with more than one filesystem, with a stand-in for fw2tar."""
import json
import os
import pty
import subprocess
import sys

import click
import pytest
from click.testing import CliRunner

from penguin import __main__ as cli
from penguin import firmware as fw
from penguin import layout as fs_layout


def filesystem(id, kind, at=None, confident=True, **more):
    fs = {"id": id, "type": kind, "path": f"fw.bin/{id}", "files": 7, "bytes": 2048,
          "top_level": ["bin"], "root_signs": [], "sha256": f"digest of {id}", **more}
    if at:
        fs["suggestions"] = [{"root": "fs1", "at": at, "confident": confident,
                              "evidence": [f"/etc/rc mounts it at {at}"]}]
    return fs


INDEX = {
    "version": 1, "extractor": "unblob", "root": "fs1", "filesystems": [
        filesystem("fs1", "squashfs", root_signs=["/bin"], offset=512),
        filesystem("fs2", "squashfs", "/opt"),
        filesystem("fs3", "jffs2", "/data", confident=False),
        filesystem("fs4", "squashfs", same_as="fs1"),
    ],
}

# Stands in for fw2tar: a build writes the layout itself as the root filesystem.
FW2TAR = """#!/bin/sh
if [ "$1" = --help ]; then echo "  --force $CAN"; exit; fi
if [ "$1" = --layout ]; then
  if grep -q '"/bad"' "$2"; then echo "a file is in the way" >&2; exit 1; fi
  if [ "$3" = --check ]; then
    echo '{"root": "fs1", "files": 14, "mounts": [{"filesystem": "fs2", "at": "/opt",
      "resolved": "/mnt/opt", "files": 7, "hides": 2, "hidden_examples": ["/mnt/opt/x"]}]}'
    exit
  fi
  cp "$2" "$5.rootfs.tar.gz"
  echo "built from $6"
  exit
fi
echo "args: $*"
all="$*"
while [ "$1" != --output ]; do shift; done
echo rootfs > "$2.rootfs.tar.gz"
echo '{"input_hash": "abc", "extractor": "unblob", "file": "/tmp/x"}' > "$2.rootfs.tar.gz.manifest.json"
case "$all" in *--filesystems*) mkdir "$2.filesystems"; cp "$INDEX" "$2.filesystems/filesystems.json";; esac
"""


@pytest.fixture
def image(tmp_path, monkeypatch):
    programs = tmp_path / "programs"
    programs.mkdir()
    (programs / "fakeroot_fw2tar").write_text(FW2TAR)
    (programs / "fakeroot_fw2tar").chmod(0o755)
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")
    monkeypatch.setenv("CAN", "--filesystems")
    (tmp_path / "index.json").write_text(json.dumps(INDEX))
    monkeypatch.setenv("INDEX", str(tmp_path / "index.json"))
    (tmp_path / "fw.bin").write_bytes(b"firmware")
    return tmp_path / "fw.bin"


@pytest.fixture
def init(tmp_path, monkeypatch):
    def gen_config(rootfs, out, output, *args, **kwargs):
        with open(rootfs) as f:
            run.content = f.read()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("config")
        return str(out)

    def run(*args):
        run.content = None
        return CliRunner().invoke(
            cli.cli, ["init", str(tmp_path / "fw.bin"), "--output", str(tmp_path / "proj"), *map(str, args)])

    run.record = tmp_path / "proj" / fw.EXTRACTION_DIR
    monkeypatch.setattr(cli, "fakeroot_gen_config", gen_config)
    monkeypatch.setattr(cli, "_startup_checks", lambda verbose: None)
    return run


@pytest.fixture
def log(caplog, monkeypatch):
    """What `penguin init` logs. Penguin's loggers don't propagate, so caplog
    must listen on them itself."""
    for logger in (cli.logger, fw.logger):
        monkeypatch.setattr(logger, "handlers", [caplog.handler])
    return caplog


def id_of(wanted):
    return next(fs["id"] for fs in INDEX["filesystems"] if fs["sha256"] == wanted["sha256"])


def places(layout):
    return {id_of(m["filesystem"]): m["at"] for m in layout["mounts"]}


def test_without_options_the_rest_is_named_and_left_out(image, init, log):
    result = init()
    assert result.exit_code == 0, result.output
    assert init.content == "rootfs\n"
    # Only the one whose place is known: a hint that may be wrong is not worth a warning.
    assert "/opt (7 files)" in log.text
    assert "--layout suggested" in log.text and "/data" not in log.text
    assert json.loads((init.record / fs_layout.INDEX).read_text()) == INDEX
    assert not (init.record / fs_layout.LAYOUT).exists()


def test_nothing_is_said_if_nothing_is_missing(image, init, tmp_path, log):
    alone = {**INDEX, "filesystems": INDEX["filesystems"][:1]}
    (tmp_path / "index.json").write_text(json.dumps(alone))
    assert init().exit_code == 0
    assert "Left out" not in log.text
    assert not (init.record / fs_layout.SUGGESTED).exists()


def test_the_suggested_layout_can_be_used_and_replayed(image, init, tmp_path):
    assert init("--layout", "suggested").exit_code == 0
    layout = json.loads(init.content)
    # By content, with what a person needs to recognize it. The id is only a position.
    assert layout["root"] == {
        "sha256": "digest of fs1", "type": "squashfs", "offset": 512, "path": "fw.bin/fs1"}
    assert places(layout) == {"fs2": "/opt"}
    assert '"fs2"' not in init.content
    assert "built from" in (init.record / fw.LOG).read_text()

    # From the project that --force is about to delete.
    first = init.content
    assert init("--force", "--layout", init.record / fs_layout.LAYOUT).exit_code == 0
    assert init.content == first
    # Another extractor may see other content.
    assert "--extractors unblob" in (init.record / fw.LOG).read_text()


@pytest.mark.parametrize("content", ["{", "[]", '{"mounts": []}', '{"root": "fs1", "mounts": "/bad"}'])
def test_a_bad_layout_changes_nothing(image, init, tmp_path, content):
    assert init().exit_code == 0
    (init.record.parent.parent / "config.yaml").write_text("mine")
    (tmp_path / "layout.json").write_text(content)
    assert init("--force", "--layout", tmp_path / "layout.json").exit_code == 1
    assert (init.record.parent.parent / "config.yaml").read_text() == "mine"


@pytest.mark.parametrize("args, message", [
    (["--interactive"], "needs a terminal"),
    (["--interactive", "--layout", "x"], "exclude each other"),
])
def test_options_that_cannot_work(image, init, args, message):
    result = init(*args)
    assert result.exit_code == 2
    assert message in result.output
    assert init.content is None


def test_a_rootfs_archive_has_no_layout(tmp_path):
    (tmp_path / "fw.tar.gz").write_text("x")
    result = CliRunner().invoke(cli.cli, ["init", str(tmp_path / "fw.tar.gz"), "--layout", "suggested"])
    assert result.exit_code == 2 and "need the firmware image" in result.output


def test_an_older_fw2tar(image, init, monkeypatch, log):
    monkeypatch.setenv("CAN", "")
    assert init().exit_code == 0
    assert init.content == "rootfs\n"
    assert init("--force", "--layout", "suggested").exit_code == 1
    assert "cannot list the filesystems" in log.text


def ask(answers, index=INDEX, plan=None):
    plans = iter(plan or [])

    def try_out(layout):
        ask.tried.append(layout)
        answer = next(plans, {"root": id_of(layout["root"]), "files": 9, "mounts": []})
        if isinstance(answer, Exception):
            raise answer
        return answer

    @click.command()
    def command():
        ask.layout = fs_layout.ask(index, try_out)

    ask.tried, ask.layout = [], None
    ask.output = CliRunner().invoke(command, input=answers).output
    return ask.layout


def test_enter_takes_what_fw2tar_is_confident_of():
    layout = ask("\n" * 5)
    assert places(layout) == {"fs2": "/opt"}
    assert "maybe goes at /data" in ask.output
    assert "/etc/rc mounts it at /opt" in ask.output
    assert "the same content as fs1" in ask.output
    assert "left out: fs3, fs4" in ask.output


def test_answers_can_be_changed():
    #            root  fs2       fs3 (no, then yes)  fs4  use it?
    layout = ask("\n/usr/local\ndata\n/data\n-\nn\n" + "\n-\n\n\ny\n")
    assert places(ask.tried[0]) == {"fs2": "/usr/local", "fs3": "/data"}
    # The second round starts from the first answers.
    assert places(layout) == {"fs3": "/data"}
    assert "A mount point starts with /" in ask.output


def test_another_root_has_its_own_suggestions():
    layout = ask("fs4\n\n\n\n\n")
    assert (id_of(layout["root"]), places(layout)) == ("fs4", {})


def test_a_refused_layout_is_asked_again_and_hidden_files_are_named():
    hides = {"root": "fs1", "files": 9, "mounts": [{
        "filesystem": "fs2", "at": "/opt", "resolved": "/mnt/opt", "files": 7,
        "hides": 2, "hidden_examples": ["/mnt/opt/x"]}]}
    layout = ask("\n" * 9, plan=[fs_layout.LayoutError("a file is in the way"), hides])
    assert places(layout) == {"fs2": "/opt"}
    assert "That does not work: a file is in the way" in ask.output
    assert "really /mnt/opt" in ask.output
    assert "WARNING: that hides 2 files, such as /mnt/opt/x" in ask.output


def test_other_systems_and_left_out_ones_are_shown():
    index = json.loads(json.dumps(INDEX))
    index["filesystems"][1]["other_system"] = {
        "copy_of_root": True, "same": 90, "changed": 3, "only_here": 1, "only_in_root": 0}
    index["left_out"] = [{"type": "ext", "path": "fw.bin/x", "files": 5, "bytes": 1,
                          "reason": "there are more than 32"}]
    ask("\n" * 5, index)
    assert "another copy of the root, not to be mounted in it: 3 entries differ" in ask.output
    assert "not listed: fw.bin/x, ext, 5 files, because there are more than 32" in ask.output


def test_names_from_firmware_cannot_control_the_terminal():
    index = json.loads(json.dumps(INDEX))
    index["filesystems"][1]["top_level"] = ["\x1b[2J"]
    index["filesystems"][1]["suggestions"][0]["evidence"] = ["\x1b]0;title\x07"]
    ask("\n" * 5, index)
    assert "\x1b" not in ask.output and "\x07" not in ask.output


def test_on_a_real_terminal(image, tmp_path):
    """The whole way through `extract`, with a person's answers on a pseudo terminal."""
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    code = ("import sys; from penguin import firmware; assert sys.stdin.isatty(); "
            f"print(open(firmware.extract({str(image)!r}, {str(scratch)!r}, interactive=True)).read())")
    ours, theirs = pty.openpty()
    process = subprocess.Popen(
        [sys.executable, "-c", code], stdin=theirs, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, sys.path))})
    os.close(theirs)
    try:
        os.write(ours, b"\n/usr/local\n\n\ny\n")
        output, _ = process.communicate(timeout=60)
    finally:
        os.close(ours)
        process.kill()
    assert process.returncode == 0, output
    assert '"at": "/usr/local"' in output
    assert not (scratch / fs_layout.SUGGESTED).exists()
