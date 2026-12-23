"""Shell coverage attribution (#920).

Covers the host side of busybox shell coverage:

* ``pyplugins/hyper/shell.py`` (BBCov): rows name the script and line, the
  trace carries the line's text, placeholders are never looked up, and the last
  line of a run reaches the trace.
* ``gen_image.scope_preinit_script``: Penguin's own preinit must not report
  coverage. An ``export`` in preinit could not do that (busybox reads the marker
  with ``getenv()``), so preinit re-executes itself with the marker set.
* ``apis/static_fs.py``: a relative ``host_path`` resolves against the project
  directory, so the trace can show lines of scripts added that way.
"""
import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from penguin.testing import drive, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
SHELL = REPO_ROOT / "pyplugins" / "hyper" / "shell.py"
STATIC_FS = REPO_ROOT / "pyplugins" / "apis" / "static_fs.py"

HC_CMD_LOG_LINENO = 0
HC_CMD_LOG_ENV_ARGS = 1


class _GuestMem:
    """A tiny guest address space: ints, strings and pointer lists at made-up
    addresses, read back through the generator API BBCov uses."""

    ptr_size = 4

    def __init__(self):
        self.objs = {0: None}
        self.next = 0x1000

    def put(self, value):
        addr = self.next
        self.next += 0x100
        self.objs[addr] = value
        return addr

    def read_ptrlist(self, addr, length):
        yield from ()
        return list(self.objs[addr])[:length]

    def read_ptr(self, addr):
        yield from ()
        base = addr & ~0xff
        return self.objs[base][(addr - base) // self.ptr_size]

    def read_str(self, addr):
        yield from ()
        return self.objs[addr]

    def read_int(self, addr):
        yield from ()
        return self.objs[addr]


class _StaticFs:
    def __init__(self, files):
        self.files = files
        self.opened = []

    def open(self, path):
        self.opened.append(path)
        data = self.files.get(path)
        return io.BytesIO(data) if data is not None else None


SCRIPT = b"""#!/igloo/utils/sh
greet() {
  echo "hi $1"
}
WORD=penguin
greet "$WORD"
exit 0
"""


def _load(tmp_path, files=None):
    mem = _GuestMem()
    fs = _StaticFs(files if files is not None else {"/tests/t.sh": SCRIPT})
    lp = load_pyplugin(str(SHELL), outdir=tmp_path,
                       doubles={"mem": mem, "static_fs": fs})
    return lp, mem, fs


def _line(lp, mem, filename, lineno, pid=42):
    argv = mem.put([mem.put(filename), mem.put(lineno), mem.put(pid)])
    for gen in lp.dispatch("igloo_shell", None, HC_CMD_LOG_LINENO, argv, 3):
        drive(gen)


def _env(lp, mem, filename, lineno, envs, pid=42):
    names = mem.put([mem.put(k) for k, _ in envs])
    vals = mem.put([0 if v is None else mem.put(v) for _, v in envs])
    argv = mem.put([mem.put(filename), mem.put(lineno), mem.put(pid),
                    names, vals, mem.put(len(envs))])
    for gen in lp.dispatch("igloo_shell", None, HC_CMD_LOG_ENV_ARGS, argv, 6):
        drive(gen)


def _rows(tmp_path, name):
    return (tmp_path / name).read_text().splitlines()


def test_rows_name_the_script_and_trace_has_its_lines(tmp_path):
    lp, mem, _ = _load(tmp_path)
    _line(lp, mem, "/tests/t.sh", 5)
    _line(lp, mem, "/tests/t.sh", 6)
    _env(lp, mem, "/tests/t.sh", 6, [("WORD", "penguin")])
    _line(lp, mem, "/tests/t.sh", 3)
    _env(lp, mem, "/tests/t.sh", 3, [("1", "penguin")])
    _line(lp, mem, "/tests/t.sh", 7)
    lp.finalize()

    assert _rows(tmp_path, "shell_cov.csv") == [
        "filename,lineno,pid",
        "/tests/t.sh,5,42",
        "/tests/t.sh,6,42",
        "/tests/t.sh,3,42",
        "/tests/t.sh,7,42",
    ]
    assert _rows(tmp_path, "shell_cov_trace.csv") == [
        "filename:lineno,contents",
        "/tests/t.sh:5,WORD=penguin",
        '/tests/t.sh:6,greet "$(WORD=>penguin)"',
        '/tests/t.sh:3,  echo "hi $(1=>penguin)"',
        # The last line of the run: written by uninit, not by a later event.
        "/tests/t.sh:7,exit 0",
    ]


def test_unset_variable_does_not_hide_the_next_ones(tmp_path):
    lp, mem, _ = _load(tmp_path, {"/t.sh": b'echo "$A" "${B}" "$C"\n'})
    _line(lp, mem, "/t.sh", 1)
    _env(lp, mem, "/t.sh", 1, [("A", "one"), ("B", None), ("C", "three")])
    assert _rows(tmp_path, "shell_cov_trace.csv")[1:] == [
        '/t.sh:1,echo "$(A=>one)" "${B=>UNSET}" "$(C=>three)"']
    assert _rows(tmp_path, "shell_env.csv")[1:] == [
        "/t.sh,1,42,[('A', 'one'), ('B', None), ('C', 'three')]"]


@pytest.mark.parametrize("line, envs, shown", [
    ("$A $AB ${A} ${AB}", [("A", "1"), ("AB", "2")], "$(A=>1) $(AB=>2) ${A=>1} ${AB=>2}"),
    ("$A $AB", [("A", "1")], "$(A=>1) $AB"),
    # A value that looks like a variable is not looked up.
    ("$A $B", [("A", "$B"), ("B", "2")], "$(A=>$B) $(B=>2)"),
    ("$10 $? ${A:-x}", [("1", "a"), ("?", "0"), ("A", "1")], "$(1=>a)0 $(?=>0) ${A:-x}"),
])
def test_only_whole_names_are_annotated(tmp_path, line, envs, shown):
    lp, mem, _ = _load(tmp_path, {"/t.sh": line.encode() + b"\n"})
    _line(lp, mem, "/t.sh", 1)
    _env(lp, mem, "/t.sh", 1, envs)
    assert _rows(tmp_path, "shell_cov_trace.csv")[1:] == ["/t.sh:1," + shown]


def test_last_line_is_flushed_once(tmp_path):
    lp, mem, _ = _load(tmp_path)
    _line(lp, mem, "/tests/t.sh", 7)
    lp.finalize()
    lp.finalize()
    assert _rows(tmp_path, "shell_cov_trace.csv")[1:] == ["/tests/t.sh:7,exit 0"]


@pytest.mark.parametrize("placeholder", [
    "[broken /proc/self/fd symlink]",
    "[in-memory string]",
    "[virtual mem read fail]",
])
def test_placeholders_are_recorded_but_never_looked_up(tmp_path, placeholder):
    lp, mem, fs = _load(tmp_path)
    _line(lp, mem, placeholder, 3)
    lp.finalize()
    assert fs.opened == []
    assert _rows(tmp_path, "shell_cov.csv")[1:] == [f"{placeholder},3,42"]
    assert _rows(tmp_path, "shell_cov_trace.csv")[1:] == []


def test_missing_script_is_looked_up_once(tmp_path):
    lp, mem, fs = _load(tmp_path, files={})
    _line(lp, mem, "/etc/init.d/rcS", 1)
    _line(lp, mem, "/etc/init.d/rcS", 2)
    lp.finalize()
    assert fs.opened == ["/etc/init.d/rcS"]
    assert len(_rows(tmp_path, "shell_cov.csv")) == 3
    assert _rows(tmp_path, "shell_cov_trace.csv")[1:] == []


@pytest.mark.parametrize("lineno", [0, 99])
def test_out_of_range_line_has_no_trace(tmp_path, lineno):
    lp, mem, _ = _load(tmp_path)
    _line(lp, mem, "/tests/t.sh", lineno)
    lp.finalize()
    assert _rows(tmp_path, "shell_cov_trace.csv")[1:] == []


# --- preinit scoping ------------------------------------------------------- #

PREINIT = "#!/igloo/boot/sh\n# comment\n/igloo/boot/busybox insmod /igloo/boot/igloo.ko\n"


def test_preinit_unchanged_when_scoping_is_off():
    from penguin.gen_image import scope_preinit_script
    assert scope_preinit_script(PREINIT, False) == PREINIT


def test_preinit_reexecs_with_marker_before_loading_the_driver():
    from penguin.gen_image import scope_preinit_script
    out = scope_preinit_script(PREINIT, True).splitlines()
    assert out[0] == "#!/igloo/boot/sh"
    # First command, ahead of the insmod, so its own coverage hypercall has no
    # driver to reach.
    assert out[1] == ('if [ -z "$IGLOO_NO_SHELL_COV" ]; then export IGLOO_NO_SHELL_COV=1; '
                      'exec /igloo/boot/sh /igloo/boot/preinit; fi')
    assert out[2:] == PREINIT.splitlines()[1:]


def test_default_preinit_has_driver_load_after_the_marker():
    from penguin.defaults import default_preinit_script
    from penguin.gen_image import scope_preinit_script
    lines = scope_preinit_script(default_preinit_script, True).splitlines()
    marker = next(i for i, ln in enumerate(lines) if "IGLOO_NO_SHELL_COV=1" in ln)
    insmod = next(i for i, ln in enumerate(lines) if "insmod" in ln and not ln.startswith("#"))
    assert marker == 1 and marker < insmod


@pytest.mark.skipif(not sys.platform.startswith("linux") or not os.path.exists("/bin/sh"),
                    reason="needs /proc/<pid>/environ and /bin/sh")
def test_scoped_preinit_has_marker_in_its_own_environment(tmp_path, monkeypatch):
    """What busybox checks is getenv() in the preinit process itself. After the
    re-exec the marker is in that process's real environment, which an
    ``export`` alone never achieves."""
    import penguin.gen_image as gi
    script = tmp_path / "preinit"
    monkeypatch.setattr(gi, "PREINIT_PATH", str(script))
    body = ("#!/bin/sh\n"
            "tr '\\0' '\\n' < /proc/$$/environ | grep '^IGLOO_NO_SHELL_COV=' || echo none\n")
    script.write_text(gi.scope_preinit_script(body, True))
    env = {k: v for k, v in os.environ.items() if k != "IGLOO_NO_SHELL_COV"}
    out = subprocess.run(["/bin/sh", str(script)], env=env, capture_output=True,
                         text=True, check=True).stdout
    assert out.strip() == "IGLOO_NO_SHELL_COV=1"

    # The export-only form this replaces leaves the shell's own environment bare.
    script.write_text("#!/bin/sh\nexport IGLOO_NO_SHELL_COV=1\n" + body.split("\n", 1)[1])
    out = subprocess.run(["/bin/sh", str(script)], env=env, capture_output=True,
                         text=True, check=True).stdout
    assert out.strip() == "none"


# --- static_fs: relative host_path ----------------------------------------- #

def _static_fs(tmp_path, static_files, proj_dir):
    pytest.importorskip("ratarmountcore")
    tar_path = tmp_path / "fs.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        data = b"in the archive\n"
        ti = tarfile.TarInfo("etc/x")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    return load_pyplugin(str(STATIC_FS), args={
        "fs": str(tar_path),
        "conf": {"static_files": static_files},
        "proj_dir": proj_dir,
    }).plugin


def test_static_fs_relative_host_path_is_relative_to_project(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    (proj / "scripts").mkdir(parents=True)
    (proj / "scripts" / "run.sh").write_bytes(b"#!/bin/sh\nexit 0\n")
    monkeypatch.chdir(tmp_path)  # not the project dir
    sfs = _static_fs(tmp_path, {"/run.sh": {"type": "host_file",
                                            "host_path": "./scripts/run.sh"}}, str(proj))
    f = sfs.open("/run.sh")
    assert f is not None and f.read() == b"#!/bin/sh\nexit 0\n"
    f.close()
    assert sfs.get_size("/run.sh") == 17
    assert sfs.read("/run.sh", 4, 2) == b"/bin"


def test_static_fs_absolute_host_path_unchanged(tmp_path):
    host = tmp_path / "abs.sh"
    host.write_bytes(b"abs\n")
    sfs = _static_fs(tmp_path, {"/abs.sh": {"type": "host_file",
                                            "host_path": str(host)}}, str(tmp_path / "elsewhere"))
    f = sfs.open("/abs.sh")
    assert f.read() == b"abs\n"
    f.close()
