"""StaticFS (pyplugins/apis/static_fs.py): the guest's files as the host sees
them, static_files on top of the image archive. Driven with a real archive."""
import io
import tarfile
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

pytest.importorskip("ratarmountcore", reason="static_fs reads the image with ratarmountcore")

STATIC_FS = Path(__file__).resolve().parents[2] / "pyplugins" / "apis" / "static_fs.py"

CONF = b"server=1\n"
NEXT = b"the file that follows in the archive"


@pytest.fixture
def static_fs(tmp_path):
    def add(tar, name, data=None, link=None, mode=0o644):
        info = tarfile.TarInfo(name)
        info.mode = mode
        if link is not None:
            info.type, info.linkname = tarfile.SYMTYPE, link
        elif data is None:
            info.type, info.mode = tarfile.DIRTYPE, 0o755
        else:
            info.size = len(data)
        tar.addfile(info, io.BytesIO(data or b""))

    with tarfile.open(tmp_path / "fs.tar.gz", "w:gz") as tar:
        for directory in ("./tmp", "./tmp/var", "./tmp/var/etc", "./etc", "./usr", "./usr/lib"):
            add(tar, directory)
        add(tar, "./var", link="/tmp/var")          # absolute, as firmware likes it
        add(tar, "./lib", link="usr/lib")           # relative
        add(tar, "./usr/lib64", link="lib")         # relative, not in the root
        add(tar, "./loop", link="loop/x")
        add(tar, "./tmp/var/etc/a.conf", CONF)
        add(tar, "./tmp/var/etc/b.conf", NEXT)
        add(tar, "./etc/a.conf", link="../var/etc/a.conf")
        add(tar, "./usr/lib/libc.so", b"ELF", mode=0o755)
    (tmp_path / "from_host").write_bytes(b"host")
    lp = load_pyplugin(str(STATIC_FS), outdir=tmp_path, args={
        "fs": str(tmp_path / "fs.tar.gz"), "proj_dir": str(tmp_path),
        "conf": {"static_files": {
            "/etc/inline": {"type": "inline_file", "contents": "inline", "mode": 0o600},
            "/etc/host": {"type": "host_file", "host_path": "from_host"},
            "/etc/link": {"type": "symlink", "target": "/lib/libc.so"},
            "/opt": {"type": "symlink", "target": "/usr"},
            "/var/etc/added": {"type": "inline_file", "contents": "x", "mode": 0o644},
        }}})
    yield lp.plugin
    lp.plugin.uninit()


@pytest.mark.parametrize("path, data", [
    ("/tmp/var/etc/a.conf", CONF),
    ("/var/etc/a.conf", CONF),          # through an absolute directory link
    ("/etc/a.conf", CONF),              # a file link whose target goes through one
    ("/lib/libc.so", b"ELF"),
    ("/usr/lib64/libc.so", b"ELF"),
    ("/opt/lib64/libc.so", b"ELF"),     # a static_files link, then one in the image
    ("/etc/link", b"ELF"),
    ("/etc/inline", b"inline"),
    ("/etc/host", b"host"),
    ("/var/etc/added", b"x"),
])
def test_files_are_found_through_links(static_fs, path, data):
    assert static_fs.exists(path)
    assert static_fs.get_size(path) == len(data)
    assert static_fs.read(path, 4096) == data
    with static_fs.open(path) as f:
        assert f.read() == data


@pytest.mark.parametrize("path", ["/var/etc/none", "/none/etc/a.conf", "/loop", "/loop/y",
                                  "/etc/inline/x"])
def test_what_is_not_there(static_fs, path):
    assert not static_fs.exists(path)
    assert static_fs.get_size(path) is None
    assert static_fs.read(path, 16) is None
    assert static_fs.open(path) is None


def test_read_stays_inside_the_file(static_fs):
    path = "/tmp/var/etc/a.conf"
    assert static_fs.read(path, 3, 2) == CONF[2:5]
    assert static_fs.read(path, 2000, 2) == CONF[2:]
    assert static_fs.read(path, 16, len(CONF)) == b""
    assert static_fs.read(path, 16, 600) == b""


def test_directories_list_the_image_and_static_files(static_fs):
    assert static_fs.list("/etc") == ["a.conf", "host", "inline", "link"]
    for path in ("/var/etc", "/var/etc/"):
        assert static_fs.list(path) == ["a.conf", "added", "b.conf"]
    modes = static_fs.list_mode("/var/etc")
    assert sorted(modes) == ["a.conf", "added", "b.conf"]
    assert modes["added"] & 0o777 == 0o644
