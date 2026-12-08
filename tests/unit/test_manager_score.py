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
    assert set(score.keys()) == set(SCORE_CATEGORIES) - set(COVERAGE_CATEGORIES)


def test_coverage_categories_reported_when_measured(result_dir):
    (result_dir / "coverage.csv").write_text(
        "httpd,libc.so,0x10\nhttpd,libc.so,0x20\ninit,busybox,0x10\n")
    score = calculate_score(str(result_dir), have_console=False)
    assert set(score.keys()) == set(SCORE_CATEGORIES)
    assert (score["processes_run"], score["modules_loaded"], score["blocks_covered"]) == (2, 2, 3)


def test_crashes_score_missing_file(result_dir):
    score = calculate_score(str(result_dir), have_console=False)
    assert score["crashes"] == 0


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
