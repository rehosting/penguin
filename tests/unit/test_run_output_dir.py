"""Where `penguin run` puts its results, and what it may delete there."""
import pytest
from click.testing import CliRunner

import penguin.__main__ as main
import test_kvm_runner_final as runner
from penguin.penguin_run import run_config


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A project; ``penguin run`` on it stops where the config would be loaded."""
    monkeypatch.setattr(main, "_startup_checks", lambda *a: None)
    monkeypatch.setattr(main.GRACEFUL_STOP, "install", lambda: True)
    monkeypatch.setattr(main, "run_from_config", lambda *a, **k: "guest_exit")
    proj = tmp_path / "proj"
    (proj / "base").mkdir(parents=True)
    (proj / "config.yaml").write_text("core: {}\n")
    return proj


def _run(project, *args):
    return CliRunner().invoke(main.cli, ["run", str(project), *map(str, args)])


def test_output_with_files_is_refused_without_force(project, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "notes.txt").write_text("mine")
    result = _run(project, "--output", out)
    assert result.exit_code == 1 and "--force" in result.output
    assert (out / "notes.txt").read_text() == "mine"

    assert _run(project, "--output", out, "--force").exit_code == 0
    assert not (out / "notes.txt").exists()


def test_empty_or_missing_output_needs_no_force(project, tmp_path):
    (tmp_path / "empty").mkdir()  # as the host wrapper creates it
    for name in ("empty", "missing"):
        assert _run(project, "--output", tmp_path / name).exit_code == 0


def test_force_deletes_nothing_if_the_project_is_wrong(tmp_path, project):
    (project / "base").rmdir()
    out = tmp_path / "out"
    out.mkdir()
    (out / "notes.txt").write_text("mine")
    assert _run(project, "--output", out, "--force").exit_code != 0
    assert (out / "notes.txt").exists()


def test_run_config_deletes_nothing(tmp_path):
    """The emulation process gets a directory that is empty already."""
    case = runner.TestKVMRunnerSelection()
    case.setUp()
    try:
        case._configure("qemu")
        case.mock_scandir.return_value = ["notes.txt"]
        with pytest.raises(ValueError, match="not empty"):
            run_config("/fake/proj", "/fake/config.yaml", "/fake/out")
        case.mock_rmtree.assert_not_called()
    finally:
        case.doCleanups()
