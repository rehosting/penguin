"""
Unit tests for ConfigLoader, the YAML loader configs are read with: CoreLoader's
YAML 1.2 core schema on libyaml's C parser.
"""

import textwrap

from penguin.common import yaml, ConfigLoader, CoreDumper, CoreLoader, style_config_for_dump


def test_config_loader_is_the_core_schema():
    text = textwrap.dedent("""
        mode: 0o755
        addr: 0x10000
        legacy_octal: 0755
        yes_is_a_string: yes
        on_is_a_string: on
        t: true
        n: null
        blob: !!binary aGVsbG8=
    """)
    c = yaml.load(text, Loader=ConfigLoader)
    assert c == yaml.load(text, Loader=CoreLoader)
    assert c["mode"] == 0o755 and c["addr"] == 0x10000
    assert c["legacy_octal"] == 755
    assert c["yes_is_a_string"] == "yes" and c["on_is_a_string"] == "on"
    assert c["t"] is True and c["n"] is None
    assert c["blob"] == b"hello"


def test_config_loader_reads_dumped_configs_back():
    conf = {"core": {"mode": 0o644, "addr": 0xdeadbeef}, "blob": b"\x00\x01", "s": "a\nb\n"}
    text = yaml.dump(style_config_for_dump(conf), Dumper=CoreDumper)
    assert yaml.load(text, Loader=ConfigLoader) == conf
