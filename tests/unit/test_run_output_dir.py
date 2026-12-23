"""Where `penguin run` puts its results, and what it may delete there."""
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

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
    monkeypatch.setattr(main, "_validate_project", lambda *a: {})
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


@pytest.fixture
def out(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "notes.txt").write_text("mine")
    return out


def test_force_deletes_nothing_if_the_config_is_wrong(project, out, monkeypatch):
    def invalid(*args):
        raise SystemExit(1)
    monkeypatch.setattr(main, "_validate_project", invalid)
    assert _run(project, "--output", out, "--force").exit_code == 1
    assert (out / "notes.txt").exists()


def test_force_never_deletes_the_project(project, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(project)
    for output in (project, tmp_path, link):
        result = _run(project, "--output", output, "--force")
        assert result.exit_code == 1 and "delete the project" in result.output
        assert (project / "config.yaml").exists()


def test_force_says_what_it_could_not_delete(project, out, monkeypatch):
    def fails(path):
        raise PermissionError(13, "Permission denied", "notes.txt")
    monkeypatch.setattr(main.shutil, "rmtree", fails)
    result = _run(project, "--output", out, "--force")
    assert result.exit_code == 1
    assert result.output.startswith("Error: Could not delete") and "notes.txt" in result.output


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


def test_runs_started_together_get_their_own_results(project, monkeypatch):
    (project / "results" / "7").mkdir(parents=True)
    # Every run lists the directory before any of them creates its own.
    listdir, together = os.listdir, Barrier(8)

    def slow_listdir(path):
        names = listdir(path)
        if Path(path) == project / "results":
            together.wait(20)
        return names

    outputs = []

    def record(proj, config, output, **kwargs):
        Path(output).mkdir(exist_ok=True)
        (Path(output) / "console.log").touch()
        outputs.append(int(Path(output).name))

    monkeypatch.setattr(os, "listdir", slow_listdir)
    monkeypatch.setattr(main, "run_from_config", record)

    class Ctx:
        obj = {"VERBOSE": False}

    with ThreadPoolExecutor(8) as pool:
        runs = [pool.submit(main._run, Ctx, str(project), None, None, False, None, None, False)
                for _ in range(8)]
        for run in runs:
            run.result()
    assert sorted(outputs) == list(range(8, 16))
    latest = project / "results" / "latest"
    assert latest.is_symlink() and int(latest.resolve().name) in outputs
    assert sorted(p.name for p in (project / "results").iterdir()) == sorted(
        [str(n) for n in range(7, 16)] + ["latest"])


def test_run_that_wrote_nothing_leaves_no_results_directory(project, monkeypatch):
    def invalid(*args, **kwargs):
        raise SystemExit(1)
    monkeypatch.setattr(main, "run_from_config", invalid)
    assert _run(project).exit_code == 1
    assert not (project / "results" / "0").exists()
    assert not os.path.lexists(project / "results" / "latest")

    # latest goes back to the newest run that has results
    (project / "results" / "3").mkdir()
    assert _run(project).exit_code == 1
    assert os.readlink(project / "results" / "latest") == "./3"


@pytest.mark.parametrize("crash", [False, True])
def test_run_whose_snapshot_failed_fails_and_keeps_its_results(project, monkeypatch, crash):
    def emulate(proj, config, output, **kwargs):
        (Path(output) / main.snapshots.FAILED_FILE).write_text("snapshot 'warm' was not saved\n")
        if crash:
            raise RuntimeError("the emulation process exited")
        return "guest_exit"
    monkeypatch.setattr(main, "run_from_config", emulate)
    errors = []
    monkeypatch.setattr(main.logger, "error", lambda msg, *a, **k: errors.append(str(msg)))
    result = _run(project)
    assert result.exit_code == 1
    assert "snapshot 'warm' was not saved" in (errors[0] if crash else result.output)
    # The directory holds the reason, so it is not dropped as empty.
    assert (project / "results" / "0" / main.snapshots.FAILED_FILE).exists()
    assert os.readlink(project / "results" / "latest") == "./0"
