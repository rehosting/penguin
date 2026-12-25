"""
Start, watch and stop ``penguin run``, and say how a run went.

A run is a child process with its output in ``results/<N>.log``, so the caller
can come back later to ask how it is doing. Only the process started here is
ever signalled. It stops its own emulation (see manager.GracefulStop).
"""
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

from penguin.common import END_REASON_FILE
from penguin.run_summary import SUMMARY_FILE

from .project import Project, ToolError, clean, tidy

MAX_TIMEOUT = 24 * 3600
# How long a run may take to unload its plugins and write its results.
STOP_GRACE = 60

# End reasons that mean the run did not do what it was asked to.
_FAILED = {
    "plugin_error": "a plugin raised an error, which ended the run",
    "setup_error": "the run could not be set up, so the firmware never started",
    "emulator_error": "the emulator did not start, crashed or was killed",
    "timeout_backstop": "the emulation did not stop at its timeout",
}
_STOPPED = ("sigterm", "sigint", "sigusr1")
# preinit.sh prints one of these when it gives up before the firmware's init.
_SETUP_FAILED = re.compile(
    r"\[IGLOO INIT\] (?:FATAL: igloo\.ko failed to load|ERROR: gen_live_image\.sh failed)")


def _read(path: str, limit: int = 1 << 20) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return None


def _tail(path: str, lines: int = 15) -> list[str]:
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 32768))
            data = f.read().decode(errors="replace")
    except OSError:
        return []
    return [clean(line, 400) for line in data.splitlines()[-lines:]]


def verdict(folder: str, exit_code: int | None, stop_sent: bool = False) -> dict:
    """How a finished run went, from its files and exit status (None if
    unknown). ``result`` is completed, stopped or failed. A run without a
    summary is never called completed. ``problems`` and ``notes`` never quote
    the guest; ``summary`` and ``error`` can."""
    try:
        summary = json.loads(_read(os.path.join(folder, SUMMARY_FILE), 1 << 24) or "null")
    except ValueError:
        summary = None
    if not isinstance(summary, dict):
        summary = None
    reason = (summary or {}).get("end_reason") or (_read(os.path.join(folder, END_REASON_FILE)) or "").strip() or None
    error = (summary or {}).get("error") or _read(os.path.join(folder, ".end_error"), 4000)
    problems = []
    if error:
        problems.append("Penguin reported an error; see `error`")
    if reason in _FAILED:
        problems.append(_FAILED[reason])
    if _SETUP_FAILED.search(_read(os.path.join(folder, "console.log")) or ""):
        problems.append("Penguin's boot script gave up before the firmware started; see [IGLOO INIT] in console.log")
    stopped = stop_sent or reason in _STOPPED or exit_code in (130, 143, -signal.SIGTERM, -signal.SIGINT)
    if summary is None:
        problems.append(f"it wrote no {SUMMARY_FILE}, so it did not finish; its log says why")
    if exit_code and not stopped:
        problems.append(f"penguin run exited with status {exit_code}")
    # A stopped run without results is still one that was stopped.
    result = "stopped" if stopped and reason not in _FAILED else "failed" if problems else "completed"

    notes = []
    if summary:
        if summary.get("panic"):
            notes.append("the guest kernel panicked")
        if summary.get("panic") is None:
            notes.append("there was no console to check for a panic")
        if summary.get("init_exit"):
            notes.append("the firmware's init exited; see init_exit in the summary")
        elif reason == "guest_exit" and not problems:
            notes.append("the guest stopped by itself before the timeout")
        if summary.get("plugin_errors"):
            notes.append(f"{len(summary['plugin_errors'])} different plugin errors; see plugin_errors in the summary")
    return {"result": result, "end_reason": reason if reason is None or re.fullmatch(r"\w{1,40}", reason) else "?", "exit_code": exit_code,
            "problems": problems, "notes": notes,
            "error": clean(error) if error else None, "summary": tidy(summary)}


class Runs:
    """The runs of one project. One at a time is started here."""

    def __init__(self, project: Project) -> None:
        self.project = project
        self._lock = threading.Lock()
        self._proc = None      # the last run started here
        self._id = None
        self._started = 0.0
        self._timeout = 0
        self._codes = {}       # exit statuses of the runs before that
        self._stopped = set()  # runs that were told to stop

    @property
    def active(self) -> int | None:
        """The run started here that is still going."""
        if self._proc is None or self._proc.poll() is not None:
            return None
        return self._id

    def _allocate(self) -> tuple[int, str]:
        base = self.project.path("results")
        os.makedirs(base, exist_ok=True)
        used = [int(d) for d in os.listdir(base) if d.isdigit()]
        run = max(used, default=-1) + 1
        while True:
            try:
                # Fails if `penguin run` elsewhere just took the number.
                os.mkdir(os.path.join(base, str(run)))
                break
            except FileExistsError:
                run += 1
        link = os.path.join(base, "latest")
        if os.path.islink(link) or not os.path.exists(link):
            tmp = os.path.join(base, f".latest.{os.getpid()}")
            os.symlink(f"./{run}", tmp)
            os.replace(tmp, link)
        return run, os.path.join(base, str(run))

    def _command(self, folder: str, timeout: int) -> list[str]:
        return [sys.executable, "-m", "penguin", "run", self.project.root,
                "--output", folder, "--timeout", str(timeout)]

    def start(self, timeout: int) -> dict:
        if not 1 <= timeout <= MAX_TIMEOUT:
            raise ToolError(f"the timeout must be 1 to {MAX_TIMEOUT} seconds")
        with self._lock:
            if self.active is not None:
                raise ToolError(f"run {self._id} is still going; wait for it or stop it first")
            if self._proc is not None:
                self._codes[self._id] = self._proc.returncode
            run, folder = self._allocate()
            log = os.open(folder + ".log", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
            try:
                # Its own session: a Ctrl+C meant for the server doesn't reach it.
                self._proc = subprocess.Popen(
                    self._command(folder, timeout), stdin=subprocess.DEVNULL, stdout=log,
                    stderr=subprocess.STDOUT, start_new_session=True)
            finally:
                os.close(log)
            self._id, self._started, self._timeout = run, time.monotonic(), timeout
        return {"run": run, "state": "running", "results": self.project.rel(folder), "timeout_s": timeout}

    def latest(self) -> int:
        try:
            found = [int(d) for d in os.listdir(self.project.path("results")) if d.isdigit()]
        except FileNotFoundError:
            found = []
        if not found:
            raise ToolError("this project has no runs yet")
        return max(found)

    def folder(self, run: int | None) -> str:
        """The results directory of a run, relative to the project."""
        name = f"results/{self.latest() if run is None else int(run)}"
        if not os.path.isdir(self.project.path(name)):
            raise ToolError(f"there is no run {run}")
        return name

    def active_folder(self) -> str:
        """The absolute results directory of the run started here that is still going."""
        run = self.active
        if run is None:
            raise ToolError("no run started by this server is going, so there is no guest to work on; "
                            "use run_start")
        return self.project.path(self.folder(run))

    @property
    def reading_config(self) -> bool:
        """A run is starting, and reads the config more than once."""
        return self.active is not None and not os.path.exists(
            os.path.join(self.project.path("results"), str(self._id), "core_config.yaml"))

    def status(self, run: int | None = None) -> dict:
        name = self.folder(run)
        run = int(os.path.basename(name))
        folder = self.project.path(name)
        if self.active == run:
            return {
                "run": run, "state": "running", "results": name,
                "elapsed_s": round(time.monotonic() - self._started), "timeout_s": self._timeout,
                "log": _tail(folder + ".log"), "console": _tail(os.path.join(folder, "console.log")),
            }
        out = {"run": run, "state": "finished", "results": name}
        code = self._proc.returncode if self._proc and self._id == run else self._codes.get(run)
        if code is None and not os.path.exists(os.path.join(folder, SUMMARY_FILE)):
            # Started elsewhere: no way to tell a dead run from one still going.
            out["state"] = "unknown: not started here, and it has written no summary"
        out.update(verdict(folder, code, run in self._stopped))
        if out["result"] != "completed":
            out["log"] = _tail(folder + ".log", 30)
        return out

    def stop(self, force: bool = False, grace: float = STOP_GRACE) -> dict:
        """Stop the run started here. Without ``force`` it gets SIGTERM and
        ``grace`` seconds to write its results."""
        run, proc = self.active, self._proc
        if run is None:
            raise ToolError("no run started by this server is going")
        self._stopped.add(run)
        if force:
            # `penguin run` kills its emulation at the second Ctrl+C.
            for _ in range(2):
                self._signal(proc, signal.SIGINT)
                time.sleep(0.5)
        else:
            self._signal(proc, signal.SIGTERM)
        try:
            proc.wait(10 if force else grace)
        except subprocess.TimeoutExpired:
            if not force:
                return {**self.status(run), "state": "stopping: still writing its results; "
                        "check again, or stop it with force"}
            proc.kill()
            proc.wait()
        return self.status(run)

    @staticmethod
    def _signal(proc, sig) -> None:
        # poll() first: Popen.send_signal does not signal a pid it has reaped.
        if proc.poll() is None:
            proc.send_signal(sig)

    def shutdown(self) -> None:
        """Leave no run behind when the server ends."""
        for force in (False, True):
            if self.active is not None:
                self.stop(force=force)
