import os
import socket
import unittest
from contextlib import closing
from unittest.mock import patch

from penguin.penguin_run import find_free_port


def test_compose_range_searches_within_reserved_block(unused_ports, monkeypatch):
    base = unused_ports(2)
    monkeypatch.setenv("PENGUIN_TELNET_PORT_BASE", str(base))
    monkeypatch.setenv("PENGUIN_TELNET_PORT_RANGE", "2")
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as held:
        held.bind(("0.0.0.0", base))
        assert find_free_port() == base + 1


class TestFindFreePort(unittest.TestCase):
    def test_invalid_env_fails_clearly(self):
        with patch.dict(os.environ, {"PENGUIN_TELNET_PORT_BASE": "bad"}, clear=False):
            with self.assertRaisesRegex(ValueError, "PENGUIN_TELNET_PORT_BASE"):
                find_free_port()


if __name__ == "__main__":
    unittest.main()
