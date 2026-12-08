"""
Tests for penguin.manager.calculate_score, focused on the crashes category
(crashes.yaml written by the crashes plugin).
"""

import pytest
import yaml

from penguin.manager import COVERAGE_CATEGORIES, SCORE_CATEGORIES, calculate_score


@pytest.fixture
def result_dir(tmp_path):
    """A minimal valid result dir: just the .ran marker."""
    (tmp_path / ".ran").touch()
    return tmp_path


def test_score_has_all_measured_categories(result_dir):
    # Without coverage.csv the coverage categories were not measured, so they
    # are left out rather than reported as 0.
    score = calculate_score(str(result_dir), have_console=False)
    assert set(score.keys()) == set(SCORE_CATEGORIES) - set(COVERAGE_CATEGORIES) - {"crashes"}


def test_coverage_categories_reported_when_measured(result_dir):
    (result_dir / "crashes.yaml").write_text("crashes: []\n")
    (result_dir / "coverage.csv").write_text(
        "httpd,libc.so,0x10\nhttpd,libc.so,0x20\ninit,busybox,0x10\n")
    score = calculate_score(str(result_dir), have_console=False)
    assert set(score.keys()) == set(SCORE_CATEGORIES)
    assert (score["processes_run"], score["modules_loaded"], score["blocks_covered"]) == (2, 2, 3)


def test_crashes_score_missing_file(result_dir):
    # No crashes.yaml: the reporter was off, so nothing measured crashes and
    # the category is left out rather than scored 0.
    score = calculate_score(str(result_dir), have_console=False)
    assert "crashes" not in score


def test_crashes_score_empty_report(result_dir):
    (result_dir / "crashes.yaml").write_text("crashes: []\n")
    score = calculate_score(str(result_dir), have_console=False)
    assert score["crashes"] == 0


def test_crashes_score_counts_deduped_records(result_dir):
    records = [
        {"proc": "httpd", "pid": 412, "signal": 11, "signame": "SIGSEGV",
         "pc": "0x004013a8", "time": 12.481, "count": 3},
        {"proc": "upnpd", "pid": 500, "signal": 6, "signame": "SIGABRT",
         "pc": "0x00021bcc", "time": 20.1, "count": 1},
    ]
    with open(result_dir / "crashes.yaml", "w") as f:
        yaml.safe_dump({"crashes": records}, f, sort_keys=False)

    score = calculate_score(str(result_dir), have_console=False)
    # Negative, and per unique record -- not per delivery (count is ignored).
    assert score["crashes"] == -2


@pytest.mark.parametrize("text", ["{not valid: yaml: [", "", "crashes:\n- proc: httpd\n  pc: [0x40"],
                         ids=["unparseable", "empty", "truncated"])
def test_crashes_score_left_out_when_report_unusable(result_dir, text):
    # Review found an unusable report scored 0 ("no crashes"). Like the
    # coverage categories, a category nothing could measure is left out.
    (result_dir / "crashes.yaml").write_text(text)
    score = calculate_score(str(result_dir), have_console=False)
    assert "crashes" not in score
    assert set(score) == set(SCORE_CATEGORIES) - set(COVERAGE_CATEGORIES) - {"crashes"}


INIT_EXIT_LINE = "Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000000\n"


def test_init_exit_scores_like_panic_but_logs_its_own_error(result_dir, monkeypatch):
    # The score is unchanged (init exiting stops the guest), but the error
    # names init exiting, not a kernel panic.
    import penguin.manager as manager

    errors = []
    monkeypatch.setattr(manager.logger, "error", errors.append)
    (result_dir / "console.log").write_text("boot\n" + INIT_EXIT_LINE)
    score = calculate_score(str(result_dir), have_console=True)
    assert score["nopanic"] == 0
    assert any("init (PID 1) exited with exitcode=0x00000000" in e for e in errors)
    assert not any(e.startswith("Kernel panic") for e in errors)


def test_kernel_panic_logs_panic_error(result_dir, monkeypatch):
    import penguin.manager as manager

    errors = []
    monkeypatch.setattr(manager.logger, "error", errors.append)
    (result_dir / "console.log").write_text("Kernel panic - not syncing: VFS: Unable to mount root fs\n")
    score = calculate_score(str(result_dir), have_console=True)
    assert score["nopanic"] == 0
    assert any(e.startswith("Kernel panic") for e in errors)
    assert not any("init (PID 1)" in e for e in errors)
