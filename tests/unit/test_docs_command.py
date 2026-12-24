"""Host-side tests for the `penguin docs` subcommand.

Bare `penguin docs` offers an interactive chooser (`gum choose`), which needs a
controlling terminal and only exists inside the penguin image. Neither is
available to a script or a CI job, so both must fall back to printing the page
list rather than dead-ending -- which is what `--filename`'s help has always
promised.
"""
import os
import pty
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

import penguin.__main__ as m

PAGES = ["playbook.md", "plugins.md", "sub/nested.md"]


def _invoke(args=(), **kwargs):
    with patch.object(m, "_startup_checks"), \
            patch.object(m, "_render_markdown_file") as render, \
            patch("penguin.__main__.glob.glob", return_value=list(PAGES)), \
            patch("penguin.__main__.os.path.isfile", return_value=True):
        result = CliRunner().invoke(
            m.cli, ["docs", *args], obj={"VERBOSE": False},
            standalone_mode=False, **kwargs,
        )
    return result, render


def test_no_gum_lists_pages_instead_of_raising():
    """gum absent used to raise an uncaught FileNotFoundError."""
    with patch("penguin.__main__.subprocess.run", side_effect=FileNotFoundError("gum")):
        result, render = _invoke()
    assert result.exit_code == 0
    for page in PAGES:
        assert page in result.output
    render.assert_not_called()


def test_no_tty_lists_pages_instead_of_exiting_silently():
    """gum present but no controlling terminal: it exits nonzero.

    This used to `return` with nothing printed, so a script got success and no
    output -- worse than an error.
    """
    failed = type("R", (), {"returncode": 1, "stdout": "", "stderr": "could not open a new TTY"})
    with patch("penguin.__main__.subprocess.run", return_value=failed()):
        result, render = _invoke()
    assert result.exit_code == 0
    assert "playbook.md" in result.output
    assert "--filename" in result.output      # tells the user how to render one
    render.assert_not_called()


def test_interactive_choice_is_rendered():
    """When the chooser works, its selection is still rendered as before."""
    chosen = type("R", (), {"returncode": 0, "stdout": "plugins.md\n", "stderr": ""})
    with patch("penguin.__main__.subprocess.run", return_value=chosen()):
        result, render = _invoke()
    assert result.exit_code == 0
    render.assert_called_once()
    assert render.call_args[0][0].endswith("plugins.md")


def test_empty_chooser_output_falls_back_to_the_list():
    """A cancelled chooser (exit 0, no selection) must not render "".md."""
    empty = type("R", (), {"returncode": 0, "stdout": "\n", "stderr": ""})
    with patch("penguin.__main__.subprocess.run", return_value=empty()):
        result, render = _invoke()
    assert result.exit_code == 0
    render.assert_not_called()


def test_filename_still_bypasses_the_chooser():
    with patch("penguin.__main__.subprocess.run") as run:
        result, render = _invoke(["--filename", "playbook.md"])
    assert result.exit_code == 0
    run.assert_not_called()
    render.assert_called_once()


def test_missing_named_page_is_an_error():
    """`--filename typo.md` used to log at info level and exit 0."""
    with patch.object(m, "_startup_checks"), \
            patch.object(m, "_render_markdown_file") as render, \
            patch("penguin.__main__.os.path.isfile", return_value=False):
        result = CliRunner().invoke(m.cli, ["docs", "--filename", "typo.md"],
                                    obj={"VERBOSE": False}, standalone_mode=False)
    assert result.exit_code != 0
    render.assert_not_called()


def test_no_pages_at_all_is_an_error():
    with patch.object(m, "_startup_checks"), \
            patch("penguin.__main__.glob.glob", return_value=[]):
        result = CliRunner().invoke(m.cli, ["docs"], obj={"VERBOSE": False},
                                    standalone_mode=False)
    assert result.exit_code != 0


# --------------------------------------------------------------- pager sizing

@pytest.mark.parametrize("num_lines,expect_pager", [(10, False), (500, True)])
def test_pager_uses_terminal_lines_not_columns(tmp_path, num_lines, expect_pager):
    """`os.get_terminal_size()` is (columns, lines).

    Unpacking it as `rows, _` compared a line count against the terminal
    *width*, so a 100-line page in an 80x24 terminal skipped the pager.
    """
    page = tmp_path / "p.md"
    page.write_text("x\n" * num_lines)
    size = type("S", (), {"columns": 80, "lines": 24})

    with patch("penguin.__main__.shutil.which", return_value="/usr/bin/glow"), \
            patch("penguin.__main__.shutil.get_terminal_size", return_value=size()), \
            patch("penguin.__main__.sys.stdout") as stdout, \
            patch("penguin.__main__.subprocess.run") as run:
        stdout.isatty.return_value = True
        m._render_markdown_file(str(page), num_lines=num_lines)

    args = run.call_args[0][0]
    assert ("--pager" in args) is expect_pager


def test_plain_markdown_when_stdout_is_not_a_terminal(tmp_path, capsys):
    """glow pads every line to the terminal width, pipe or not."""
    page = tmp_path / "p.md"
    page.write_text("# Title\n\n" + "x\n" * 500)
    with patch("penguin.__main__.shutil.which", return_value="/usr/bin/glow"), \
            patch("penguin.__main__.subprocess.run") as run:
        m._render_markdown_file(str(page))
    run.assert_not_called()
    assert capsys.readouterr().out.rstrip("\n") == page.read_text().rstrip("\n")


# ------------------------------------------------------------------- --section

GUIDE = """# Guide
intro
## Flash
flash text
```sh
# not a heading
## nor this
```
### Flash sizes
sizes
## Other
other text
"""
SCHEMA = """# Config
## `core` Core options
### `core.mem` Guest memory
mem text
### `core.mem_extra` More memory
extra
## `env` Environment
"""


@pytest.fixture
def docs_dir(tmp_path):
    (tmp_path / "guide.md").write_text(GUIDE)
    (tmp_path / "schema_doc.md").write_text(SCHEMA)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "more.md").write_text("# More\n## Other\nelsewhere\n")
    return tmp_path


def _section(docs_dir, wanted, filename=None):
    out, code = [], 0
    with patch.object(m, "_render_markdown", out.append), \
            patch.object(m.click, "echo", lambda text, err: out.append(text)):
        try:
            m._show_doc_section(str(docs_dir), filename, wanted)
        except SystemExit as e:
            code = e.code
    return code, "\n".join(out)


@pytest.mark.parametrize("wanted", ["Flash", "flash", " FLASH "])
def test_section_has_its_subsections_and_code_blocks(docs_dir, wanted):
    code, out = _section(docs_dir, wanted)
    assert code == 0
    assert out == GUIDE[GUIDE.index("## Flash"):GUIDE.index("## Other")]


@pytest.mark.parametrize("wanted", ["core.mem", "`core.mem`", "Guest memory"])
def test_section_by_config_key(docs_dir, wanted):
    # core.mem is a whole key, so core.mem_extra is not a second match.
    assert _section(docs_dir, wanted) == (0, "### `core.mem` Guest memory\nmem text\n")


def test_ambiguous_section_lists_the_matches(docs_dir):
    code, out = _section(docs_dir, "other")
    assert code == 1
    assert "guide.md: Other" in out and "sub/more.md: Other" in out
    assert "elsewhere" not in out
    assert _section(docs_dir, "other", "sub/more") == (0, "## Other\nelsewhere\n")


def test_long_list_of_matches_is_cut(tmp_path):
    (tmp_path / "p.md").write_text("".join(f"## Thing {i}\n" for i in range(50)))
    code, out = _section(tmp_path, "thing")
    assert code == 1
    assert len(out.splitlines()) == 22 and "and 30 more" in out


def test_headings_in_code_blocks_are_not_sections(docs_dir):
    code, out = _section(docs_dir, "not a heading")
    assert code == 1 and out == ""


def test_section_option_reaches_the_command(docs_dir):
    with patch.object(m, "_startup_checks"), patch.object(m, "_show_doc_section") as show:
        result = CliRunner().invoke(m.cli, ["docs", "--section", "core.mem"],
                                    obj={"VERBOSE": False}, standalone_mode=False)
    assert result.exit_code == 0
    show.assert_called_once_with("/docs", None, "core.mem")


# --------------------------------------------------------------------- wrapper

WRAPPER = Path(__file__).resolve().parents[2] / "penguin"


@pytest.mark.skipif(not (WRAPPER.is_file() and shutil.which("bash")),
                    reason="needs the penguin wrapper and bash")
@pytest.mark.parametrize("command, stdout_tty, want_tty", [
    (["docs", "--section", "notes"], False, False),
    (["docs", "--section", "notes"], True, True),
    (["schema", "core"], False, False),
    (["run", "proj"], False, True),    # Ctrl+C must still reach a run piped to tee
])
def test_wrapper_gives_docs_a_terminal_only_if_it_writes_to_one(
        tmp_path, command, stdout_tty, want_tty):
    log = tmp_path / "engine.log"
    engine = tmp_path / "bin" / "docker"
    engine.parent.mkdir()
    engine.write_text(f'#!/bin/sh\necho "$@" >> {log}\n[ "$1" != inspect ]\n')
    engine.chmod(0o755)
    (tmp_path / "proj" / "base").mkdir(parents=True)
    (tmp_path / "notes").write_text("")   # a section name is not a path to map
    master, slave = pty.openpty()
    try:
        subprocess.run(["bash", str(WRAPPER), "--image", "fake:img", *command],
                       cwd=tmp_path, timeout=60, stdin=slave, stderr=subprocess.DEVNULL,
                       stdout=slave if stdout_tty else subprocess.DEVNULL,
                       env=dict(os.environ, PENGUIN_CONTAINER_ENGINE=str(engine),
                                PATH=f"{engine.parent}:{os.environ['PATH']}"))
    finally:
        os.close(slave)
        os.close(master)
    (run,) = [c for c in log.read_text().splitlines() if c.startswith("run ")]
    assert (" -it " in run) is want_tty
    if command[0] == "docs":
        assert run.endswith(" --section notes")
