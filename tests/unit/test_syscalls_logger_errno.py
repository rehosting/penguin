"""The errno tables the syscalls logger names error returns from."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
LOGGER = REPO_ROOT / "pyplugins" / "loggers" / "syscalls_logger.py"


@pytest.mark.parametrize("arch, code, name", [
    ("arm", 2, "ENOENT"),
    ("arm", 38, "ENOSYS"),
    ("x86_64", 111, "ECONNREFUSED"),
    ("aarch64", 133, "EHWPOISON"),
    ("mips", 89, "ENOSYS"),
    ("mipsel", 146, "ECONNREFUSED"),
    ("mips64", 146, "ECONNREFUSED"),
    ("mips64el", 1133, "EDQUOT"),
])
def test_errno_is_named(monkeypatch, tmp_path, arch, code, name):
    logger = load_pyplugin(str(LOGGER), outdir=tmp_path, call_init=False).plugin
    plugins = type(logger)._init_error_codes.__globals__["plugins"]
    monkeypatch.setattr(plugins, "resources", str(REPO_ROOT / "pyplugins" / "resources"), raising=False)
    logger._init_error_codes(SimpleNamespace(arch_name=arch))
    assert logger.retno_repr[-code].startswith(name + "(")
