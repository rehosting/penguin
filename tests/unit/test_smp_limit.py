"""core.smp is reduced on arches whose guests cannot boot with several vCPUs."""

import inspect
import logging

import pytest

from penguin import arch_registry, penguin_run
from penguin.penguin_run import limit_smp

MIPS = [a for a in arch_registry.canonical_names() if a.startswith("mips")]


def _conf(arch, **core):
    return {"core": {"arch": arch, **core}}


@pytest.mark.parametrize("arch", MIPS)
def test_mips_is_reduced_to_one_with_a_warning(arch, caplog):
    conf = _conf(arch, smp=2)
    with caplog.at_level(logging.WARNING):
        limit_smp(conf, logging.getLogger("test_smp_limit"))
    assert conf["core"]["smp"] == 1
    assert "core.smp is 2" in caplog.text and arch in caplog.text


@pytest.mark.parametrize("arch,core", [
    ("mipsel", {"smp": 1}), ("mipsel", {}), ("mipsel", {"smp": None}),
    ("armel", {"smp": 2}), ("aarch64", {"smp": 4}), ("x86_64", {"smp": 2}),
])
def test_other_configs_are_left_alone(arch, core, caplog):
    conf = _conf(arch, **core)
    with caplog.at_level(logging.WARNING):
        limit_smp(conf, logging.getLogger("test_smp_limit"))
    assert conf == _conf(arch, **core)
    assert not caplog.records


def test_every_malta_arch_has_the_limit():
    malta = [a for a in arch_registry.canonical_names()
             if arch_registry.spec(a).qemu_machine == "malta"]
    assert malta and all(arch_registry.spec(a).max_smp == 1 for a in malta)


def test_run_config_limits_smp_before_it_reads_it():
    src = inspect.getsource(penguin_run.run_config)
    assert "limit_smp(conf, logger)" in src
    assert src.index("limit_smp(conf") < min(src.index('"smp"'), src.index("'smp'"))
