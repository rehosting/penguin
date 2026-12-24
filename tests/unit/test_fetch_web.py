"""fetch_web: which binds are fetched, retries, the recorded status, and when it ends the run."""
import http.server
import shutil
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin import yaml
from penguin.testing import load_pyplugin

FETCH_WEB = Path(__file__).resolve().parents[2] / "pyplugins" / "actuation" / "fetch_web.py"
OK = "  HTTP/1.1 200 OK\n"


@pytest.fixture
def web(tmp_path):
    """web(answers, **args) -> plugin; ``answers`` maps a URL to a list of (exit
    code, stderr, body), used in order with the last one repeating. ``None``
    runs the real wget."""
    def make(answers=None, **args):
        shutdowns, begun = [], []

        def begin_work(what, expected_s=None):
            work = SimpleNamespace(what=what, expected_s=expected_s, ended=threading.Event())
            work.done = work.ended.set
            begun.append(work)
            return work

        lp = load_pyplugin(str(FETCH_WEB), outdir=tmp_path, args={"fetch_delay": 0, **args},
                           doubles={"begin_work": begin_work,
                                    "request_shutdown": lambda who, why: shutdowns.append(why)})
        module = lp.plugin.fetch.__func__.__globals__
        module["RETRY_INTERVAL"] = module["IDLE_WAIT"] = 0.05
        lp.urls, lp.shutdowns, lp.begun = [], shutdowns, begun

        def run(cmd, **_kw):
            url = next(a for a in cmd if "://" in a)
            lp.urls.append(url)
            queue = answers.get(url, [(4, "", b"")])
            code, stderr, body = queue.pop(0) if len(queue) > 1 else queue[0]
            Path(cmd[cmd.index("-O") + 1]).write_bytes(body)
            return SimpleNamespace(returncode=code, stderr=stderr)
        if answers is not None:
            module["subprocess"] = SimpleNamespace(run=run, DEVNULL=None, PIPE=None,
                                                   TimeoutExpired=subprocess.TimeoutExpired)

        def bind(port, proto="tcp", host_port=None):
            lp.dispatch("on_bind", proto, "192.168.0.1", port, host_port or port, "127.0.0.1", "httpd")
        lp.bind = bind
        lp.wait = lambda: [w.ended.wait(5) for w in list(begun)]
        lp.results = lambda: {r["guest_port"]: r for r in yaml.safe_load((tmp_path / "fetch_web.yaml").read_text())}
        return lp
    return make


def _until(cond, seconds=5):
    deadline = time.monotonic() + seconds
    while not cond() and time.monotonic() < deadline:
        time.sleep(0.01)
    return cond()


def test_page_and_status_are_saved(web, tmp_path):
    lp = web({"http://127.0.0.1:80": [(0, OK, b"hello")]})
    lp.bind(80)
    lp.wait()
    assert (tmp_path / "web_192.168.0.1_80").read_bytes() == b"hello"
    r = lp.results()[80]
    assert (r["status"], r["bytes"], r["attempts"], r["process"], r["error"]) == (200, 5, 1, "httpd", None)


@pytest.mark.parametrize("args, fetched", [
    ({}, {80, 8080}),
    ({"ports": [80]}, {80}),
    ({"ports": "all"}, {80, 8080, 5555}),
    # A page on 8080 must not end a single-shot run before port 80 is bound,
    # unless the config asks for 8080.
    ({"shutdown_after_www": True}, {80}),
    ({"shutdown_after_www": True, "ports": [80, 8080]}, {80, 8080}),
])
def test_ports(web, args, fetched):
    lp = web({}, retry_for=0, **args)
    for port in (80, 8080, 5555):
        lp.bind(port)
    lp.bind(80, proto="udp")
    lp.wait()
    assert {int(u.rsplit(":", 1)[1]) for u in lp.urls} == fetched


def test_other_ports_try_both_schemes(web):
    # A TLS server answers plain http with a 400.
    lp = web({"http://127.0.0.1:8080": [(8, "  HTTP/1.1 400 Bad Request\n", b"")],
              "https://127.0.0.1:8080": [(0, OK, b"x")]})
    lp.bind(8080)
    lp.wait()
    assert lp.urls == ["http://127.0.0.1:8080", "https://127.0.0.1:8080"]
    assert lp.results()[8080]["url"] == "https://127.0.0.1:8080"


def test_retries_until_the_service_answers(web, tmp_path):
    lp = web({"http://127.0.0.1:80": [(4, "", b""), (8, "  HTTP/1.1 503 Busy\n", b""), (0, OK, b"up")]})
    lp.bind(80)
    lp.wait()
    assert lp.results()[80]["attempts"] == 3
    assert (tmp_path / "web_192.168.0.1_80").read_bytes() == b"up"


def test_retries_when_the_redirect_target_does_not_answer(web):
    lp = web({"http://127.0.0.1:80": [
        (4, "  HTTP/1.1 302 Found\n  Location: /login.html\n", b""), (0, OK, b"login")]})
    lp.bind(80)
    lp.wait()
    r = lp.results()[80]
    assert (r["status"], r["attempts"], r["bytes"]) == (200, 2, 5)


def test_gives_up_after_retry_for(web):
    lp = web({}, retry_for=0)
    lp.bind(80)
    lp.wait()
    r = lp.results()[80]
    assert (r["status"], r["attempts"]) == (None, 1) and "status 4" in r["error"]


@pytest.mark.parametrize("port, wgets", [(80, 1), (443, 1), (8080, 2), (8443, 2)])
def test_says_how_long_a_fetch_can_take(web, port, wgets):
    # A shutdown request waits this long: the delay, the retries, and a last
    # attempt over each scheme that times out (30 s), with 5 s to spare.
    answer = {f"{s}://127.0.0.1:{port}": [(0, OK, b"x")] for s in ("http", "https")}
    lp = web(answer, fetch_delay=1, retry_for=200)
    lp.bind(port)
    assert lp.begun[0].expected_s == 1 + 200 + 30 * wgets + 5
    lp.wait()


def test_a_4xx_is_an_answer(web, tmp_path):
    lp = web({"http://127.0.0.1:80": [(6, "  HTTP/1.1 401 Unauthorized\n", b"")]}, shutdown_after_www=True)
    lp.bind(80)
    lp.wait()
    assert (lp.results()[80]["status"], lp.results()[80]["attempts"]) == (401, 1)
    assert (tmp_path / "web_192.168.0.1_80").read_bytes() == b""  # as before: no error page
    time.sleep(0.2)
    assert lp.shutdowns == []


def test_rebind_during_a_fetch_moves_it_to_the_new_host_port(web):
    lp = web({"http://127.0.0.1:9000": [(0, OK, b"x")]})
    lp.bind(80)
    assert _until(lambda: lp.urls)
    lp.bind(80, host_port=9000)
    lp.wait()
    assert len(lp.begun) == 1 and lp.urls[-1] == "http://127.0.0.1:9000"


def test_rebind_after_a_fetch_is_saved_as_alt(web, tmp_path):
    lp = web({"http://127.0.0.1:80": [(0, OK, b"1"), (0, OK, b"2")]})
    lp.bind(80)
    lp.wait()
    lp.bind(80)
    lp.wait()
    assert (tmp_path / "web_192.168.0.1_80").read_bytes() == b"1"
    assert (tmp_path / "web_192.168.0.1_80.alt").read_bytes() == b"2"


def test_shutdown_after_www_waits_for_fetches_in_progress(web):
    lp = web({"http://127.0.0.1:80": [(0, OK, b"x")],
              "https://127.0.0.1:443": [(4, "", b"")] * 8 + [(0, OK, b"y")]}, shutdown_after_www=True)
    lp.bind(443)
    assert _until(lambda: lp.urls)
    lp.bind(80)
    assert _until(lambda: lp.shutdowns)
    assert set(lp.results()) == {80, 443} and lp.results()[443]["status"] == 200
    assert lp.shutdowns == ["finished with 192.168.0.1:443"]


@pytest.mark.parametrize("code, stderr, ends", [(4, "", True), (0, OK, False)])
def test_shutdown_on_failure(web, code, stderr, ends):
    lp = web({"http://127.0.0.1:80": [(code, stderr, b"")]}, shutdown_on_failure=True, retry_for=0)
    lp.bind(80)
    lp.wait()
    assert _until(lambda: lp.shutdowns, seconds=0.5) == (["finished with 192.168.0.1:80"] if ends else [])


@pytest.mark.skipif(shutil.which("wget") is None, reason="needs wget")
def test_real_wget_follows_a_redirect(web, tmp_path):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302 if self.path == "/" else 200)
            if self.path == "/":
                self.send_header("Location", "/login.html")
            self.end_headers()
            self.wfile.write(b"" if self.path == "/" else b"log in")

        def log_message(self, *a):
            pass
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        lp = web()
        lp.bind(80, host_port=server.server_port)
        lp.begun[0].ended.wait(20)
    finally:
        server.shutdown()
        server.server_close()
    r = lp.results()[80]
    assert (r["status"], r["bytes"]) == (200, 6)
    assert r["url"] == f"http://127.0.0.1:{server.server_port}/login.html"


@pytest.mark.skipif(not shutil.which("wget"), reason="needs wget")
def test_real_wget_opens_a_new_connection_after_a_redirect(web, tmp_path):
    # Through the VPN bridge, a connection the guest has closed still looks open
    # to wget, and a second request on it gets no data.
    class OneAnswer(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.requestline == getattr(self, "first", self.requestline):
                self.first = self.requestline
            else:
                self.close_connection = True
                return
            body = b"" if self.path == "/" else b"login"
            self.send_response(302 if self.path == "/" else 200)
            if self.path == "/":
                self.send_header("Location", "/login.html")
            self.send_header("Connection", "keep-alive")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = False

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OneAnswer)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        lp = web(ports=[80], retry_for=0)
        lp.bind(80, host_port=server.server_port)
        lp.wait()
        r = lp.results()[80]
        assert (r["status"], r["bytes"], r["attempts"]) == (200, 5, 1)
    finally:
        server.shutdown()
        server.server_close()
