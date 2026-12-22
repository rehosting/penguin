"""
FetchWeb Plugin (fetch_web.py) for Penguin
==========================================

This module provides the FetchWeb plugin, which fetches a page from each web service the guest starts, through
the VPN plugin's host-side ports. For every TCP bind on one of ``ports`` it:

- waits ``fetch_delay`` seconds, so the service can start;
- fetches ``/`` with wget. A service that doesn't answer, redirects to one that doesn't, or answers with a 5xx
  status, is tried again until ``retry_for`` seconds have passed;
- logs the size and entropy of the response.

Port 80 is fetched with http and port 443 with https. On other ports both are tried.

Arguments
---------

- outdir (str): Output directory for storing fetched web content.
- ports (list or "all", optional): Guest TCP ports to fetch from. Defaults to 80, 443, 8000, 8080, 8081, 8443 and
  8888, or to 80 and 443 if shutdown_after_www is set, so that a page on another port doesn't end the run first.
- fetch_delay (int, optional): Seconds to wait after a bind before the first attempt.
- retry_for (int, optional): Seconds to keep trying after the first attempt.
- shutdown_after_www (bool, optional): If True, shut down emulation after a successful fetch, once no other
  fetch is in progress.
- shutdown_on_failure (bool, optional): If True, shut down emulation if no responsive servers are found.

Output
------

- ``web_<guest_ip>_<guest_port>``: the page. Empty if the last attempt failed. If the service is bound again after
  its fetch ended, the new page goes to the same name with ``.alt`` appended.
- ``fetch_web.yaml``: one entry per service with the last attempt's HTTP ``status`` (null if there was no HTTP
  answer), the URL it ended at after redirects, the size, and how many attempts it took.

Plugin Interface
----------------

- Subscribes to the VPN plugin's 'on_bind' event to trigger web fetches.
- Does not provide a direct interface for other plugins, but writes fetched content to files in the output directory.
"""

import math
import os
import re
import subprocess
import threading
import time
from collections import Counter
from typing import List, Literal, NamedTuple, Optional, Union
from urllib.parse import urljoin

from pydantic import Field
from penguin import plugins, Plugin, PluginArgs, yaml

# Ports that firmware commonly serves a web UI on.
DEFAULT_PORTS = [80, 443, 8000, 8080, 8081, 8443, 8888]
# With shutdown_after_www, a page on another port could end the run before these are bound.
SINGLE_SHOT_PORTS = [80, 443]
WGET_TIMEOUT = 30  # seconds for one attempt
RETRY_INTERVAL = 5  # seconds between attempts
IDLE_WAIT = 5  # seconds without a new bind before giving up (shutdown_on_failure)


def calculate_entropy(buffer: bytes) -> float:
    """
    Calculate the Shannon entropy of a byte buffer.

    Args:
        buffer (bytes): The data buffer to analyze.
    Returns:
        float: The calculated entropy value.
    """
    byte_counts = Counter(buffer)
    total_bytes = len(buffer)
    entropy = -sum((count / total_bytes) * math.log2(count / total_bytes) for count in byte_counts.values())
    return entropy


def schemes_for(port: int) -> List[str]:
    """URL schemes to try on a guest port, in order."""
    if port in (80, 443):
        return ["https" if port == 443 else "http"]
    return ["https", "http"] if port % 1000 == 443 else ["http", "https"]


class Response(NamedTuple):
    """The outcome of one wget run."""
    ok: bool  # wget saved a page
    status: Optional[int]  # last HTTP status, None if there was no HTTP answer
    url: str  # URL of the last request, after redirects
    error: Optional[str] = None


def parse_wget_headers(url: str, stderr: str) -> tuple:
    """
    Get the last HTTP status and URL from the headers ``wget -S`` prints.

    Args:
        url (str): The URL wget was given.
        stderr (str): wget's standard error.
    Returns:
        tuple: (status or None, URL after redirects).
    """
    status = None
    for line in stderr.splitlines():
        if m := re.match(r"\s*HTTP/[\d.]+\s+(\d{3})", line):
            status = int(m.group(1))
        elif status in (301, 302, 303, 307, 308) and (m := re.match(r"\s*Location:\s*(\S+)", line, re.I)):
            url = urljoin(url, m.group(1))
    return status, url


class FetchWeb(Plugin):
    class Args(PluginArgs):
        ports: Optional[Union[Literal["all"], List[int]]] = Field(
            default=None,
            description="Guest TCP ports to fetch from, or \"all\". Defaults to 80, 443, 8000, 8080, 8081, 8443 and 8888 when unset, or to 80 and 443 if shutdown_after_www is true. With \"all\", services that don't speak HTTP get an HTTP request too."
        )
        fetch_delay: Optional[int] = Field(
            default=None, description="Seconds to wait before fetching a newly bound web service. Defaults to 20 when unset."
        )
        retry_for: int = Field(
            default=60, ge=0, description="Seconds to keep trying a service that doesn't answer, or answers with a 5xx status. 0 means one attempt."
        )
        shutdown_after_www: bool = Field(
            default=False, description="If true, shut down emulation after a successful web fetch, once no other fetch is in progress."
        )
        shutdown_on_failure: bool = Field(
            default=False, description="If true, shut down emulation if no responsive servers are found."
        )

    def __init__(self) -> None:
        """
        Initialize the FetchWeb plugin, subscribe to VPN on_bind events, and set up state.
        """
        self.outdir = self.get_arg("outdir")
        self.shutdown_after_www = self.get_arg_bool("shutdown_after_www")
        self.shutdown_on_failure = self.get_arg_bool("shutdown_on_failure")
        self.ports = self.get_arg("ports")
        if self.ports is None:
            self.ports = SINGLE_SHOT_PORTS if self.shutdown_after_www else DEFAULT_PORTS
        self.retry_for = self.get_arg("retry_for")
        delay = self.get_arg("fetch_delay")
        self.fetch_delay = 20 if delay is None else int(delay)
        self.lock = threading.Lock()  # guards everything below
        self.active = {}  # (guest_ip, guest_port) being fetched -> (host_ip, host_port)
        self.binds = 0  # fetches started so far
        self.succeeded = False  # whether any fetch has
        self.shutting_down = False
        self.results = []  # contents of fetch_web.yaml
        self.start_time = time.time()
        plugins.subscribe(plugins.VPN, "on_bind", self.fetchweb_on_bind)

    def fetchweb_on_bind(self, proto: str, guest_ip: str, guest_port: int, host_port: int, host_ip: str, procname: str) -> None:
        """
        Handle a new bind event from the VPN plugin: start fetching if it is a web port.

        Args:
            proto (str): Protocol (e.g., 'tcp').
            guest_ip (str): Guest IP address.
            guest_port (int): Guest port.
            host_port (int): Host port mapped to the guest service.
            host_ip (str): Host IP address.
            procname (str): Name of the process binding the port.
        """
        if proto != "tcp" or (self.ports != "all" and guest_port not in self.ports):
            return

        service = (guest_ip, guest_port)
        with self.lock:
            if self.shutting_down:
                return
            rebound = service in self.active
            self.active[service] = (host_ip, host_port)
            if rebound:
                return  # the fetch in progress will reach the new listener
            self.binds += 1
            # The last round of attempts can start as late as retry_for.
            longest = self.fetch_delay + self.retry_for + WGET_TIMEOUT * len(schemes_for(guest_port))
            work = self.plugins.begin_work(f"fetch {guest_ip}:{guest_port}", expected_s=longest + 5)
        threading.Thread(target=self._fetch_service, args=(guest_ip, guest_port, procname, work), daemon=True).start()

    def _fetch_service(self, guest_ip: str, guest_port: int, procname: str, work) -> None:
        """
        Thread for one service: fetch from it, then shut the run down if that was asked for.
        """
        success = False
        try:
            time.sleep(self.fetch_delay)  # Give service plenty of time to start
            success = self.fetch(guest_ip, guest_port, procname)
        except Exception as e:
            self.logger.error(f"Fetching {guest_ip}:{guest_port} failed: {e}")
        finally:
            with self.lock:
                del self.active[(guest_ip, guest_port)]
                self.succeeded |= bool(success)
                binds = self.binds
            work.done()
            self._maybe_shut_down(guest_ip, guest_port, binds)

    def _maybe_shut_down(self, guest_ip: str, guest_port: int, binds: int) -> None:
        """
        Shut down if no fetch is in progress and the arguments ask for it.
        """
        if not (self.shutdown_after_www or self.shutdown_on_failure):
            return
        if self.shutdown_on_failure and not self.succeeded:
            time.sleep(IDLE_WAIT)  # another service may still come up
        with self.lock:
            wanted = self.shutdown_after_www if self.succeeded else self.shutdown_on_failure
            if self.active or self.shutting_down or self.binds != binds or not wanted:
                return
            self.shutting_down = True
        if not self.succeeded:
            self.logger.info("No responsive servers found.")
        timestamp = f"{(time.time() - self.start_time):.02f}s"
        self.logger.info(f"Shutting down after fetching {guest_ip}:{guest_port} ({timestamp} after boot)")
        self.plugins.request_shutdown(self, f"finished with {guest_ip}:{guest_port}")

    def fetch(self, guest_ip: str, guest_port: int, procname: str) -> bool:
        """
        Fetch a page from a service, retrying for up to ``retry_for`` seconds, and record the result.

        Args:
            guest_ip (str): Guest IP address.
            guest_port (int): Guest port.
            procname (str): Name of the process that bound the port.
        Returns:
            bool: True if fetch was successful, False otherwise.
        """
        log_file_name = os.path.join(self.outdir, f"web_{guest_ip}_{guest_port}")
        if os.path.isfile(log_file_name):
            log_file_name += ".alt"

        deadline = time.monotonic() + self.retry_for
        attempts = 0
        while True:
            attempts += 1
            answers = []
            for scheme in schemes_for(guest_port):
                host_ip, host_port = self.active[(guest_ip, guest_port)]
                answers.append(self._wget(f"{scheme}://{host_ip}:{host_port}", log_file_name))
                if answers[-1].ok:
                    break
            # The most useful answer: a page, else an HTTP status, else none.
            best = max(answers, key=lambda r: (r.ok, r.status is not None))
            # A last status of 3xx means the redirect's target didn't answer.
            final = best.ok or (best.status is not None and 400 <= best.status < 500)
            if final or time.monotonic() + RETRY_INTERVAL > deadline:
                break
            time.sleep(RETRY_INTERVAL)

        size = os.path.getsize(log_file_name) if os.path.isfile(log_file_name) else 0
        elapsed = time.time() - self.start_time
        with self.lock:
            self.results.append({
                "guest_ip": guest_ip,
                "guest_port": guest_port,
                "process": procname,
                "status": best.status,
                "url": best.url,
                "error": best.error,
                "file": os.path.basename(log_file_name),
                "bytes": size,
                "attempts": attempts,
                "time": round(elapsed, 2),
            })
            with open(os.path.join(self.outdir, "fetch_web.yaml"), "w") as f:
                yaml.dump(self.results, f, sort_keys=False)

        if not best.ok:
            self.logger.warning(
                f"{elapsed:.02f}s: No page from {guest_ip}:{guest_port} after {attempts} attempt(s): {best.error}")
            return False
        with open(log_file_name, "rb") as f:
            entropy = calculate_entropy(f.read())
        self.logger.info(f"Service on {guest_ip}:{guest_port} responds with {size} bytes, entropy {entropy:.02f}")
        return True

    def _wget(self, url: str, log_file_name: str) -> Response:
        """
        Make one attempt to save ``url`` as ``log_file_name``.
        """
        # The VPN bridge can be late to pass on that the guest closed a connection.
        # Reusing one after a redirect then gets no data.
        cmd = ["wget", "-q", "-S", "--tries=1", "--no-http-keep-alive", url, "--no-check-certificate", "-O", log_file_name]
        try:
            proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                  text=True, errors="replace", timeout=WGET_TIMEOUT)
            stderr, error = proc.stderr, None
            if proc.returncode:
                error = f"wget exited with status {proc.returncode}"
        except subprocess.TimeoutExpired as e:
            stderr = (e.stderr or b"").decode(errors="replace")
            error = f"no complete response after {WGET_TIMEOUT}s"
        status, final_url = parse_wget_headers(url, stderr)
        if error and status is not None and status >= 400:
            error = f"HTTP status {status}"
        return Response(error is None, status, final_url, error)
