"""boot_fingerprint(): which config changes make a saved snapshot unusable."""
import pytest

from penguin import utils


@pytest.fixture
def fingerprint(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "get_arch_dir", lambda conf: str(tmp_path))
    monkeypatch.setattr(utils, "get_driver_kmod_path", lambda conf: "igloo.ko")

    def fp(**core):
        return utils.boot_fingerprint(str(tmp_path), {"core": {
            "arch": "armel", "kernel": "/igloo_static/kernels/6.13/zImage.armel", **core}})
    return fp


def test_kernel_cmdline_append_changes_it(fingerprint):
    assert len({fingerprint(), fingerprint(kernel_cmdline_append="nokaslr"),
                fingerprint(kernel_cmdline_append="nokaslr quiet")}) == 3


def test_same_tokens_give_the_same(fingerprint):
    assert (fingerprint(kernel_cmdline_append="nokaslr quiet")
            == fingerprint(kernel_cmdline_append=" nokaslr   quiet\n"))


@pytest.mark.parametrize("unset", [None, "", " "])
def test_snapshots_saved_before_it_counted_still_match(fingerprint, unset):
    # The digest from before kernel_cmdline_append was part of it.
    assert fingerprint(kernel_cmdline_append=unset) == fingerprint() == OLD


OLD = "905da85e29dc62c6303ae1154703ad58b841a39e6cd013ee6abb6dd322553a70"
