"""`penguin pack` of a project that uses files outside its directory."""
import shutil
import tarfile

import pytest
from click.testing import CliRunner

import penguin.__main__ as main
import penguin.penguin_config as pc
from penguin.gen_config import load_unpatched_config

pytestmark = pytest.mark.skipif(not shutil.which("pigz"), reason="needs pigz")

CONFIG = """\
# my notes
core: {{arch: armel, kernel: "4.10", fs: base/fs.tar.gz, version: 2}}
env: {{igloo_init: /init}}
static_files: {{}}
pseudofiles: {{}}
lib_inject: {{}}
nvram: {{}}
plugins: {{}}
patches:  # in this order
{patches}
"""


@pytest.fixture
def pack(tmp_path, monkeypatch):
    """pack(patches): pack work/fw, unpack it elsewhere, return (new dir, result)."""
    monkeypatch.setattr(main, "_startup_checks", lambda *a: None)
    monkeypatch.setattr(pc, "get_kernel", lambda *a: "/kernels/4.10/zImage")
    fw = tmp_path / "work" / "fw"
    (fw / "base").mkdir(parents=True)
    (fw / "base" / "fs.tar.gz").touch()

    def pack(*patches):
        (fw / "config.yaml").write_text(
            CONFIG.format(patches="\n".join(f"  - {p}" for p in patches)))
        archive = tmp_path / "fw.tar.gz"
        result = CliRunner().invoke(main.cli, ["pack", str(fw), "-o", str(archive)])
        if result.exit_code:
            assert not archive.exists()
            return None, result
        out = tmp_path / "unpacked"
        with tarfile.open(archive) as tar:
            tar.extractall(out)
        shutil.move(tmp_path / "work", tmp_path / "gone")
        return out, result

    pack.work = tmp_path / "work"
    return pack


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _nvram(project):
    return pc.load_config(str(project), str(project / "config.yaml"))["nvram"]


def test_patches_outside_the_project_apply_after_unpack(pack):
    _write(pack.work / "shared" / "net.yaml", "nvram: {shared: 'yes'}\n")
    _write(pack.work / "fw2" / "net.yaml", "nvram: {sibling: 'yes'}\n")  # same name, fw is its prefix
    _write(pack.work / "abs" / "x.yaml", "nvram: {absolute: 'yes'}\n")
    _write(pack.work / "fw" / "mine.yaml", "nvram: {inside: 'yes'}\n")
    out, _ = pack("../shared/net.yaml", "../fw2/net.yaml", pack.work / "abs" / "x.yaml",
                  "mine.yaml", pack.work / "fw" / "mine.yaml")
    assert _nvram(out) == {"shared": "yes", "sibling": "yes", "absolute": "yes", "inside": "yes"}
    text = (out / "config.yaml").read_text()
    assert "# my notes" in text and "# in this order" in text
    assert load_unpatched_config(out / "config.yaml")["patches"] == [
        "external_files/net.yaml", "external_files/net_1.yaml", "external_files/x.yaml",
        "mine.yaml", "mine.yaml"]


def test_host_file_named_by_a_patch(pack):
    _write(pack.work / "bin" / "tool", "tool")
    _write(pack.work / "fw" / "patches" / "a.yaml",
           "static_files:\n  /bin/tool: {type: host_file, host_path: ../bin/tool, mode: 0o755}\n")
    out, _ = pack("patches/a.yaml")
    conf = pc.load_config(str(out), str(out / "config.yaml"))
    host_path = conf["static_files"]["/bin/tool"]["host_path"]
    assert (out / host_path).read_text() == "tool"


@pytest.mark.parametrize("host_path", ['"../{{ arch }}/tool"', '"../bin/*"', "&anchor ../bin/tool"])
def test_file_that_cannot_be_moved_is_refused(pack, host_path):
    _write(pack.work / "bin" / "tool", "tool")
    _write(pack.work / "armel" / "tool", "tool")
    _write(pack.work / "fw" / "a.yaml", "static_files:\n  /bin/tool:\n    type: host_file\n"
           f"    host_path: {host_path}\n    mode: 0o755\n")
    out, result = pack("a.yaml")
    assert out is None and result.exit_code == 1
    assert "Cannot pack" in result.output
    assert ("../bin/*" if "*" in host_path else "/tool") in result.output


def test_project_without_external_files_is_packed_as_it_is(pack):
    _write(pack.work / "fw" / "mine.yaml", "nvram: {inside: 'yes'}\n")
    before = CONFIG.format(patches="  - mine.yaml")
    out, _ = pack("mine.yaml")
    assert (out / "config.yaml").read_text() == before
    assert not (out / "external_files").exists()
