"""`penguin mcp` over its real transport: JSON-RPC lines on stdin and stdout.

The messages are written out here rather than sent with the SDK's client, so
the test is the same for every SDK version the server supports.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from penguin.mcp.project import Project
from penguin.mcp.runs import Runs
from test_mcp import FAKE_RUN, make_project, wait_for

WRAPPER = Path(__file__).resolve().parents[2] / "penguin"

SERVER = f"""
import sys
from penguin.mcp import runs, server
runs.Runs._command = lambda self, folder, timeout: [sys.executable, "-c", {FAKE_RUN!r}, folder, "slow"]
server.serve(sys.argv[1])
"""


class Client:
    def __init__(self, proj):
        self.proc = subprocess.Popen([sys.executable, "-c", SERVER, proj.root],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.id = 0
        self.info = self.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}})
        self.send({"method": "notifications/initialized"})

    def send(self, message):
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
        self.proc.stdin.flush()

    def request(self, method, params):
        self.id += 1
        self.send({"id": self.id, "method": method, "params": params})
        while True:
            line = self.proc.stdout.readline()
            assert line, "the server closed its output"
            message = json.loads(line)          # nothing else may be on stdout
            if message.get("id") == self.id:
                assert "error" not in message, message
                return message["result"]

    def call(self, tool, **arguments):
        result = self.request("tools/call", {"name": tool, "arguments": arguments})
        if result.get("isError"):
            return result["content"][0]["text"]
        return result["structuredContent"]


@pytest.fixture
def client(tmp_path):
    pytest.importorskip("mcp", reason="the MCP SDK is not installed")
    c = Client(make_project(tmp_path))
    c.project = Project(str(tmp_path / "proj"))
    yield c
    c.proc.kill()
    c.proc.wait()


def test_the_loop(client):
    assert "untrusted_guest_data" in client.info["instructions"]
    tools = {t["name"]: t for t in client.request("tools/list", {})["tools"]}
    assert {"config_patch", "run_start", "run_status", "run_stop", "results_read", "db_query"} <= set(tools)
    assert tools["results_read"]["annotations"]["readOnlyHint"] and not tools["run_start"]["annotations"]["readOnlyHint"]

    assert client.call("config_patch", change={"env": {"a": "1"}})["written"]
    assert "not allowed here" in client.call("config_patch", change={"core": {"root_shell": True}})
    assert client.call("config_show", option="env.a")["untrusted_guest_data"]["value"] == "1"

    assert client.call("run_start", timeout_s=60)["run"] == 0
    # The fake run writes no core_config.yaml, so it counts as still reading.
    assert "reading the config" in client.call("config_reset")
    wait_for(lambda: client.call("run_status")["untrusted_guest_data"].get("console"))
    assert client.call("run_status", wait_s=1)["state"] == "running"
    out = client.call("results_read", file="console.log")
    assert out["untrusted_guest_data"]["items"][0]["text"] == "hello from the guest"
    assert client.call("run_stop")["result"] == "stopped"
    assert client.call("config_reset")["removed"] == {"env": {"a": "1"}}


@pytest.mark.parametrize("how", ["stdin", "sigterm"])
def test_the_run_is_stopped_cleanly_when_the_client_goes_away(client, how):
    client.call("run_start", timeout_s=60)
    wait_for(lambda: client.call("run_status")["untrusted_guest_data"].get("console"))
    if how == "stdin":
        client.proc.stdin.close()
    else:
        client.proc.terminate()
    client.proc.wait(20)
    summary = json.load(open(os.path.join(client.project.root, "results", "0", "summary.json")))
    assert summary["end_reason"] == "sigterm"
    assert Runs(client.project).status(0)["result"] == "stopped"


@pytest.mark.parametrize("command, connected", [("mcp", True), ("validate", False)])
def test_the_wrapper_connects_stdin_for_mcp(tmp_path, command, connected):
    engine = tmp_path / "docker"
    engine.write_text('#!/bin/sh\n[ "$1" = run ] && echo "$@"\nexit 0\n')
    engine.chmod(0o755)
    (tmp_path / "proj").mkdir()
    p = subprocess.run(["bash", str(WRAPPER), "--image", "fake:img", command, "proj"], cwd=tmp_path,
                       env=dict(os.environ, PENGUIN_CONTAINER_ENGINE=str(engine)),
                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    lines = p.stdout.splitlines()
    assert len(lines) == 1                       # only the container writes to stdout
    args = lines[0].split()
    assert ("-i" in args) == connected and "-it" not in args
    assert ("--network" in args) != connected    # nothing to clean up if the client kills the wrapper
