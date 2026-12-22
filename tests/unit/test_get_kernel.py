"""get_kernel honours (or at least reports on) core.kernel when only one
kernel exists for the arch."""
import glob as glob_mod
import logging
import tarfile

import pytest

import penguin.q_config
from penguin import static_analyses, utils

ONLY = "/igloo_static/kernels/6.13/zImage.armel"


@pytest.fixture
def one_kernel(monkeypatch):
    monkeypatch.setattr(penguin.q_config, "load_q_config",
                        lambda conf: {"arch": "armel", "kernel_fmt": "zImage"})
    monkeypatch.setattr(glob_mod, "glob",
                        lambda pattern: [ONLY] if pattern.endswith("zImage.armel") else [])
    # penguin's loggers do not propagate by default; let caplog see this one.
    monkeypatch.setattr(utils.logger, "propagate", True)


def _conf(kernel):
    return {"core": {"arch": "armel", "kernel": kernel}}


def test_mismatched_core_kernel_is_reported(one_kernel, tmp_path, caplog):
    with caplog.at_level(logging.WARNING):
        assert utils.get_kernel(_conf("4.10"), str(tmp_path)) == ONLY
    msgs = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("'4.10'" in m and ONLY in m for m in msgs), msgs


def test_matching_core_kernel_is_quiet(one_kernel, tmp_path, caplog):
    with caplog.at_level(logging.WARNING):
        assert utils.get_kernel(_conf("6.13"), str(tmp_path)) == ONLY
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_unset_core_kernel_is_quiet(one_kernel, tmp_path, caplog):
    with caplog.at_level(logging.WARNING):
        assert utils.get_kernel(_conf(None), str(tmp_path)) == ONLY
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_old_project_kernel_comes_from_lib_modules_only(monkeypatch, tmp_path):
    """Without core.kernel the kernel is worked out at every boot. The wider
    module search `penguin init` does must not change it for such a project."""
    kernels = [f"/igloo_static/kernels/{v}/zImage.armel" for v in ("4.10", "6.13")]
    monkeypatch.setattr(penguin.q_config, "load_q_config",
                        lambda conf: {"arch": "armel", "kernel_fmt": "zImage"})
    monkeypatch.setattr(glob_mod, "glob", lambda pattern: kernels)
    monkeypatch.setattr(static_analyses, "get_available_kernel_versions",
                        lambda: [(4, 10), (6, 13)])
    module = tmp_path / "a.ko"
    module.write_bytes(b"\x7fELF\0vermagic=5.15.1 SMP \0")
    with tarfile.open(tmp_path / "fs.tar.gz", "w:gz") as tar:
        tar.add(module, "./usr/drivers/a.ko")
    conf = _conf(None)
    conf["core"]["fs"] = "fs.tar.gz"
    assert utils.get_kernel(conf, str(tmp_path)) == kernels[0]
