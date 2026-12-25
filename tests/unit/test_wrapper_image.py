"""Which image the host wrapper runs, what it tells the run about it, and what the
install scripts do to the user's shell config and images. All against a fake engine."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
WRAPPER = REPO_ROOT / "penguin"
RESOURCES = REPO_ROOT / "src" / "resources"

pytestmark = pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                                reason="needs the penguin wrapper and bash")


def _executable(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)
    return path


@pytest.fixture
def penguin(tmp_path):
    """penguin(cwd, *args, **env) -> (args of the engine's `run`, stderr)"""
    log = tmp_path / "engine.log"
    engine = _executable(tmp_path / "bin" / "fake-engine", f"""#!/bin/sh
[ "$1" = run ] && for a in "$@"; do echo "$a" >> "{log}"; done
case "$1 $2" in
  "image inspect") [ -z "$FAKE_ID" ] && exit 1; echo "$FAKE_ID" ;;
  "inspect "*) exit 1 ;;
esac
exit 0
""")

    def run(cwd, *args, wrapper=WRAPPER, **env):
        log.unlink(missing_ok=True)
        base = {k: v for k, v in os.environ.items() if k != "PENGUIN_IMAGE"}
        proc = subprocess.run(
            ["bash", str(wrapper), "--subnet", "none", *map(str, args)], cwd=cwd,
            env=dict(base, PENGUIN_CONTAINER_ENGINE=str(engine),
                     PATH=f"{engine.parent}:{os.environ['PATH']}", **env),
            capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        assert proc.returncode == 0, proc.stderr
        return log.read_text().splitlines(), proc.stderr
    return run


@pytest.fixture
def tree(tmp_path):
    """A project pinned by its parent directory, and an unrelated pinned cwd."""
    proj = tmp_path / "work tree" / "projects" / "dev"
    proj.mkdir(parents=True)
    (proj / "config.yaml").write_text("core: {}\n")
    (tmp_path / "work tree" / ".penguin-image").write_text("pin:project\n")
    cwd = tmp_path / "elsewhere"
    cwd.mkdir()
    (cwd / ".penguin-image").write_text("pin:cwd\n")
    return proj, cwd


def _image(run_args):
    return run_args[run_args.index("penguin") - 1]


@pytest.mark.parametrize("target", [".", "config.yaml"])
def test_the_projects_pin_wins_over_the_cwds(penguin, tree, target):
    proj, cwd = tree
    args, stderr = penguin(cwd, "run", proj / target)
    assert _image(args) == "pin:project"
    assert f"Using image pin:project from {proj.parents[1]}/.penguin-image" in stderr


def test_the_cwds_pin_is_used_when_the_project_has_none(penguin, tree, tmp_path):
    proj, cwd = tree
    (tmp_path / "work tree" / ".penguin-image").unlink()
    assert _image(penguin(cwd, "run", proj)[0]) == "pin:cwd"


def test_a_firmware_archive_is_not_a_project(penguin, tree, tmp_path):
    _, cwd = tree
    fw = tmp_path / "work tree" / "fw.tar.gz"
    fw.write_text("")
    assert _image(penguin(cwd, "init", fw)[0]) == "pin:cwd"


def test_flag_and_environment_override_the_pin(penguin, tree):
    proj, cwd = tree
    assert _image(penguin(cwd, "run", proj, PENGUIN_IMAGE="env:1")[0]) == "env:1"
    assert _image(penguin(cwd, "--image", "flag:1", "run", proj)[0]) == "flag:1"


def _refused(penguin, cwd, *args):
    with pytest.raises(AssertionError) as e:
        penguin(cwd, *args)
    return str(e.value)


@pytest.mark.parametrize("pin, image", [
    ("a/b:v1\r\n", "a/b:v1"),
    ("  a/b:v1  \nsecond line", "a/b:v1"),
    ("a/b@sha256:0123abcd", "a/b@sha256:0123abcd"),
    ("a/b:v1@sha256:0123abcd\n", "a/b:v1@sha256:0123abcd"),
    ("host.example:5000/a/b_c:v1", "host.example:5000/a/b_c:v1"),
    ("[::1]:5000/a", "[::1]:5000/a"),
])
def test_what_a_pin_may_hold(penguin, tree, pin, image):
    proj, cwd = tree
    (proj / ".penguin-image").write_text(pin)
    assert _image(penguin(cwd, "run", proj)[0]) == image


@pytest.mark.parametrize("pin", ["", "\na/b:v1\n", "# our image\na/b:v1\n", "a/b:v1 # why\n", "--privileged\n", "$(id)\n"])
def test_a_pin_that_is_not_an_image_is_an_error(penguin, tree, pin):
    # Review: an empty one ran `docker run "" penguin`, and one starting with
    # a dash was an option of `docker run`.
    proj, cwd = tree
    (proj / ".penguin-image").write_text(pin)
    err = _refused(penguin, cwd, "run", proj)
    assert f"{proj}/.penguin-image" in err and "first line" in err
    penguin(cwd, "--image", "flag:1", "run", proj)


def test_a_bad_pin_does_not_matter_to_down(penguin, tree):
    proj, cwd = tree
    (proj / ".penguin-image").write_text("")
    with pytest.raises(FileNotFoundError):   # it ran, and started nothing
        penguin(cwd, "down", proj)


@pytest.mark.parametrize("args, built", [
    ((), "localhost/penguin:dev"),
    (("--image", "my:tag"), "my:tag"),
])
def test_a_local_build_does_not_take_the_pinned_name(penguin, tree, tmp_path, args, built):
    # Review: `--build` in a project pinned to a release tagged the local
    # build as that release, so later runs of the pin silently used it.
    proj, cwd = tree
    checkout = tmp_path / "checkout"
    _executable(checkout / "penguin", WRAPPER.read_text())
    (checkout / "flake.nix").write_text("")
    _executable(tmp_path / "bin" / "nix", "#!/bin/sh\necho image > result\n")
    run_args, stderr = penguin(cwd, *args, "--build", "run", proj, wrapper=checkout / "penguin")
    assert _image(run_args) == built and f"CONTAINER_IMAGE={built}" in run_args
    assert "pin:project" not in stderr


def test_the_image_id_is_the_same_on_podman(penguin, tree):
    # podman prints the ID without docker's "sha256:".
    args, _ = penguin(tree[1], "run", tree[0], FAKE_ID="0123abcd")
    assert "CONTAINER_IMAGE_ID=sha256:0123abcd" in args


def test_the_run_is_told_its_image(penguin, tree):
    proj, cwd = tree
    args, _ = penguin(cwd, "run", proj, FAKE_ID="sha256:abc")
    assert "CONTAINER_IMAGE=pin:project" in args and "CONTAINER_IMAGE_ID=sha256:abc" in args
    # Not pulled yet: the ID is unknown, and that is not an error.
    args, _ = penguin(cwd, "run", proj)
    assert "CONTAINER_IMAGE=pin:project" in args
    assert not any(a.startswith("CONTAINER_IMAGE_ID") for a in args)


# --- install scripts ---------------------------------------------------------

OLD_LINE = "export PATH=$HOME/.local/bin:$PATH\n"  # what older installers appended
FW2TAR = """echo "echo 'export PATH="\\$HOME/.local/bin:\\$PATH"' >> \\$HOME/.bashrc"\n"""


@pytest.fixture
def install(tmp_path):
    """install(script, fw2tar_image=..., path=..., shell=...) -> (stdout, docker calls).
    The script runs as in the image, and its output as the user pipes it to sh."""
    home = tmp_path / "home"
    home.mkdir()
    log = tmp_path / "docker.log"
    (tmp_path / "wrapper").write_text("#!/bin/bash\necho wrapper\n")
    bindir = tmp_path / "bin"
    for name in ("fw2tar_install", "fw2tar_install.local"):
        _executable(bindir / name, "#!/bin/sh\n" + FW2TAR)
    # `docker image inspect` prints $FW2TAR_IMAGE, or fails if it is empty.
    _executable(bindir / "docker", f"""#!/bin/sh
[ "$2" = inspect ] || {{ echo "$*" >> "{log}"; exit 0; }}
[ -n "$FW2TAR_IMAGE" ] || exit 1
echo "$FW2TAR_IMAGE"
""")

    def run(script="penguin_install.local", fw2tar_image="", path="", shell="/bin/bash", system="Linux", docker=True):
        text = (RESOURCES / script).read_text()
        text = text.replace("/usr/local/src/penguin_wrapper", str(tmp_path / "wrapper"))
        text = text.replace("/usr/local/bin/fw2tar_install", str(bindir / "fw2tar_install"))
        generated = subprocess.run(["bash", "-c", text], capture_output=True, text=True,
                                   check=True, timeout=60).stdout
        if script == "penguin_install":  # writes to /usr/local/bin with sudo
            generated = generated[generated.index("\nEOF\n") + 5:]
            _executable(bindir / "sudo", "#!/bin/sh\n")
        log.unlink(missing_ok=True)
        _executable(bindir / "uname", f"#!/bin/sh\necho {system}\n")
        if not docker:
            _executable(bindir / "docker", "#!/bin/sh\nexit 1\n")
        proc = subprocess.run(
            ["sh"], input=generated, capture_output=True, text=True, check=True, timeout=60,
            env={"HOME": str(run.home), "SHELL": shell, "FW2TAR_IMAGE": fw2tar_image,
                 "PATH": f"{bindir}:{os.environ['PATH']}:{path}"})
        return proc.stdout, log.read_text().splitlines() if log.exists() else []
    run.home = home
    return run


def _path_lines(rc):
    return [ln for ln in rc.read_text().splitlines() if ".local/bin" in ln] if rc.exists() else []


def test_reinstalling_adds_the_path_line_once(install):
    out, _ = install()
    assert "Added ~/.local/bin to your PATH" in out
    out, _ = install()
    assert "Added" not in out
    assert _path_lines(install.home / ".bashrc") == ['export PATH="$HOME/.local/bin:$PATH"']
    assert os.access(install.home / ".local/bin/penguin", os.X_OK)


def test_the_line_an_older_installer_added_counts(install):
    (install.home / ".bashrc").write_text(OLD_LINE)
    install()
    assert (install.home / ".bashrc").read_text() == OLD_LINE


def test_nothing_is_added_when_already_on_path(install):
    install(path=f"{install.home}/.local/bin")
    assert not (install.home / ".bashrc").exists()


@pytest.mark.parametrize("shell, rc", [
    ("/bin/zsh", ".zshrc"), ("/bin/dash", ".profile"), ("/usr/bin/fish", ".config/fish/config.fish")])
def test_other_shells_use_their_own_file(install, shell, rc):
    install(shell=shell)
    assert len(_path_lines(install.home / rc)) == 1 and not (install.home / ".bashrc").exists()
    install(shell=shell)
    assert len(_path_lines(install.home / rc)) == 1


@pytest.mark.parametrize("existing, rc", [
    ([], ".bash_profile"), ([".profile"], ".profile"), ([".profile", ".bash_profile"], ".bash_profile")])
def test_bash_on_macos_uses_the_login_file(install, existing, rc):
    # Its Terminal opens login shells, which do not read .bashrc. They read
    # the first of these files only, so a new one must not hide an old one.
    for f in existing:
        (install.home / f).write_text("# mine\n")
    install(system="Darwin")
    assert [f.name for f in install.home.iterdir() if f.is_file() and _path_lines(f)] == [rc]


def test_a_commented_line_does_not_count(install):
    (install.home / ".bashrc").write_text('# export PATH="$HOME/.local/bin:$PATH"\n')
    install()
    assert len(_path_lines(install.home / ".bashrc")) == 2


def test_a_home_with_a_space(install, tmp_path):
    install.home = tmp_path / "my home"
    install.home.mkdir()
    install()
    assert os.access(install.home / ".local/bin/penguin", os.X_OK)


def test_no_success_message_when_the_tag_fails(install):
    # e.g. only podman is installed
    assert "Tagged" not in install(docker=False)[0]


TAG = "image tag rehosting/penguin rehosting/fw2tar"


@pytest.mark.parametrize("script", ["penguin_install", "penguin_install.local"])
@pytest.mark.parametrize("existing, tags", [
    ("", [TAG]),                                         # none yet
    ('"Env": ["PENGUIN_RESOURCES=/pkg/resources"]', [TAG]),  # from an older Penguin
    ('"RepoTags": ["rehosting/fw2tar:latest"]', []),     # the user's own
])
def test_only_penguins_own_fw2tar_tag_is_replaced(install, script, existing, tags):
    out, calls = install(script, fw2tar_image=existing)
    assert calls == tags
    assert ("Tagged" in out) == bool(tags) and ("Keeping" in out) != bool(tags)
