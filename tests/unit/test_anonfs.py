"""Host-side coverage of the ops table AnonFS (pyplugins/hyperfile/anonfs.py)
builds for a model: which file operation reaches which model method."""
from pathlib import Path

import pytest

from penguin.testing import RealKffi, drive, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
ANONFS = str(REPO_ROOT / "pyplugins" / "hyperfile" / "anonfs.py")


class _KFFI(RealKffi):
    """``callback`` and ``new`` hand their arguments back, so a test sees the
    model method behind each op."""

    def callback(self, fn, func_type=None):
        return fn
        yield

    def new(self, type_name, init_data):
        return init_data


def _ops(tmp_path, isf, bits, *methods):
    lp = load_pyplugin(ANONFS, outdir=tmp_path, real_isf=isf, doubles={"kffi": _KFFI(isf)})
    lp.plugin.panda.bits = bits
    from hyperfile.models.base import AnonFile
    model = type("Model", (AnonFile,), {m: lambda self, *a: None for m in methods})()
    ops = drive(lp.plugin._make_fops_struct(model))
    return {name: fn.__func__ for name, fn in ops.items()}, type(model)


@pytest.mark.parametrize("bits", [32, 64])
def test_only_modelled_ops_are_set(tmp_path, portal_isf, bits):
    ops, _ = _ops(tmp_path, portal_isf, bits, "read", "write")
    assert set(ops) == {"read", "write"}


def test_ioctl_answers_32_bit_programs_on_a_64_bit_kernel(tmp_path, portal_isf):
    ops, model = _ops(tmp_path, portal_isf, 64, "ioctl")
    assert ops == {"ioctl": model.ioctl, "compat_ioctl": model.ioctl}


def test_own_compat_ioctl_is_kept(tmp_path, portal_isf):
    ops, model = _ops(tmp_path, portal_isf, 64, "ioctl", "compat_ioctl")
    assert ops["compat_ioctl"] is model.compat_ioctl is not model.ioctl


def test_no_compat_ioctl_on_a_32_bit_kernel(tmp_path, portal_isf):
    ops, _ = _ops(tmp_path, portal_isf, 32, "ioctl")
    assert set(ops) == {"ioctl"}
