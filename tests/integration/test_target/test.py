#!/usr/bin/env python3
import json
import logging
import os
import re
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
import click
import shutil
import subprocess
import yaml

import console_scan
import guest_diag

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("penguin.tests")

SCRIPT_PATH = Path(__file__).resolve().parent.parent  # Script's directory
TEST_DIR = Path(__file__).resolve().parent

proj_dir = Path(__file__).resolve().parent


WRAPPER = os.path.join(os.path.dirname(os.path.dirname(SCRIPT_PATH)), "penguin")
WATCH_POLL = 2.0        # seconds between console checks while the guest runs
STOP_GRACE = 60         # `docker stop -t`: SIGTERM, then SIGKILL after this many seconds
STOP_WAIT = 120         # seconds to wait for the run to exit after that


def latest_results():
    latest = TEST_DIR / "results" / "latest"
    return latest.resolve() if latest.exists() else None


def _container_name(name):
    """The container name the wrapper gives `--name NAME` (it appends
    PENGUIN_NAME_SUFFIX on shared CI daemons)."""
    suffix = os.environ.get("PENGUIN_NAME_SUFFIX")
    return f"{name}-{suffix}" if suffix else name


def _stop_run(proc, name):
    """Stop the run with SIGTERM to its container (`docker stop`), then
    SIGKILL after STOP_GRACE seconds. A penguin that handles SIGTERM stops
    gracefully and keeps its final results; one that does not is killed after
    the grace period. The wrapper then removes the container (--rm) and its
    network (EXIT trap). This is the stop that `penguin down` starts with, but
    not `penguin down` itself: that also reaps every idle penguin network on
    the Docker daemon, which on a shared CI daemon can belong to another job.
    Kill the wrapper only if the run is still there long after that."""
    if name:
        cmd = ["docker", "stop", "-t", str(STOP_GRACE), _container_name(name)]
        logger.error(f"Stopping the run: {' '.join(cmd)}")
        subprocess.run(cmd, check=False, timeout=STOP_GRACE + 60)
    else:
        proc.terminate()
    try:
        proc.wait(timeout=STOP_WAIT)
    except subprocess.TimeoutExpired:
        logger.error("Run still alive after docker stop; killing the wrapper")
        proc.kill()


def _watch_console(proc, previous_results, watch, name, wedge, diagnose=None):
    """While the run is alive, feed its console.log to ``watch`` (a
    console_scan.ConsoleWatch). If the guest is wedged after a crash, or its
    console has been silent for ``watch.stall`` seconds before the suite
    finished, call ``diagnose(run_dir, description, test)`` once, stop the
    run, and record the description in ``wedge`` (a one-item list)."""
    console = None
    while proc.poll() is None:
        time.sleep(WATCH_POLL)
        if console is None:
            latest = latest_results()
            if latest is None or latest == previous_results or not (latest / "console.log").exists():
                continue        # this run has not started its guest yet
            console = latest / "console.log"
        try:
            text = console.read_text(errors="replace")
        except OSError:
            continue
        now = time.monotonic()
        watch.update(text, now)
        crash = watch.wedged(now)
        if crash is not None:
            what = console_scan.describe_wedge(crash, watch.quiet)
        elif watch.stalled(now):
            what = console_scan.describe_stall(watch, now)
        else:
            continue
        if proc.poll() is not None:
            return
        wedge.append(what)
        logger.error(wedge[0])
        if diagnose is not None:
            try:
                out = diagnose(console.parent, what, watch.test)
                logger.error(f"Guest diagnostics written to {out}")
            except Exception as e:      # never let diagnostics keep the run alive
                logger.error(f"Guest diagnostics failed: {e}")
        _stop_run(proc, name)
        return


def penguin_run(config, image, name=None, watch=None, previous_results=None):
    """Run penguin. Returns (ran, wedge): ran is True if it exited 0; wedge is
    None, or why test.py stopped the run when ``watch`` (a
    console_scan.ConsoleWatch) found the guest wedged after a crash or
    stalled."""
    cmd = [WRAPPER]
    if name:
        cmd.extend(["--name", name])
    cmd.extend([
        "--image",
        image,
        "run",
        config,
    ])
    proc = subprocess.Popen(cmd)
    wedge = []
    watcher = None
    if watch is not None:
        def diagnose(run_dir, what, test):
            return guest_diag.capture(run_dir, what, test, watch.arch, watch.kernel, image)
        watcher = threading.Thread(target=_watch_console, daemon=True,
                                   args=(proc, previous_results, watch, name, wedge, diagnose))
        watcher.start()
    try:
        rc = proc.wait()
    except BaseException:
        proc.terminate()
        raise
    if watcher is not None:
        watcher.join()
        if not wedge and watch.last_change is not None:
            gap, test = watch.longest
            logger.info(f"Longest console silence while the suite ran: {gap:.0f} s, during test {test} "
                        f"(stall timeout {watch.stall:.0f} s)")
    _remove_qmp_socket(previous_results)
    if rc != 0:
        logger.error(f"Penguin run failed (exit status {rc})")
    return rc == 0, (wedge[0] if wedge else None)


def _remove_qmp_socket(previous_results):
    """Delete this run's qmp.sock. QEMU leaves it behind, and a socket in
    results/latest/ is no use in the uploaded CI artifact."""
    latest = latest_results()
    if latest is not None and latest != previous_results:
        sock = latest / "qmp.sock"
        if sock.is_socket():
            sock.unlink()


def scan_kernel_console(arch, kernel, allow_file, previous_results, warn_report_only=False, wedge=None):
    """Run console_scan.py on this run's console.log and write its reports.

    Writes console_scan.{txt,json,xml} next to console.log, and a Markdown
    table to the GitHub job summary when there is one. Returns the scan
    result, or None when this run left no console.log to scan.
    """
    latest = latest_results()
    if latest is None or latest == previous_results:
        logger.warning("This run made no results directory; kernel console not scanned")
        return None
    console = latest / "console.log"
    if not console.exists():
        logger.warning(f"No {console}; kernel console not scanned")
        return None
    label = f"{arch} {kernel}"
    allow = console_scan.load_allowlist(allow_file) if allow_file else []
    result = console_scan.scan_console(console, allow, arch, str(kernel), warn_report_only=warn_report_only)
    if wedge:
        result["summary"]["wedged"] = wedge
    report = console_scan.format_text(result, label)
    (latest / "console_scan.txt").write_text(report + "\n")
    (latest / "console_scan.json").write_text(json.dumps(result, indent=1) + "\n")
    console_scan.write_junit(result, latest / "console_scan.xml", label)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a") as f:
            f.write(console_scan.format_markdown(result, label))
    failed = result["summary"]["unallowed"] or wedge
    for line in report.splitlines():
        (logger.error if failed else logger.warning if result["summary"]["report_only"] else logger.info)(line)
    return result


def failed_guest_scripts(previous_results):
    """The /tests/ scripts that run_tests.sh reported as failed on this run's
    console. A script's exit status has no verifier condition of its own, so
    without this a failure only counts if a condition happens to see it."""
    latest = latest_results()
    if latest is None or latest == previous_results or not (latest / "console.log").exists():
        return []
    text = (latest / "console.log").read_text(errors="replace")
    return sorted(set(re.findall(r"/tests/([\w.+-]+) FAIL\b", text)))


def assert_docs_built():
    """Validate a --docs-only run.

    The doc_generator plugin builds the docs and then calls ``os._exit(0)``,
    so a docs build intentionally never boots the guest and never produces a
    ``.ran`` file or verifier output. Assert the documentation artifacts were
    produced instead (this also still catches a broken docs/PDF build).
    """
    latest = TEST_DIR / "results" / "latest"
    html_index = latest / "sphinx" / "html" / "index.html"
    pdfs = list((latest / "sphinx" / "latex").glob("*.pdf"))

    if not html_index.exists():
        raise AssertionError(
            f"Docs build did not produce HTML output; missing {html_index}"
        )
    if not pdfs:
        raise AssertionError(
            f"Docs build did not produce a PDF in {latest / 'sphinx' / 'latex'}"
        )


def assert_penguin_run_succeeded():
    latest = TEST_DIR / "results" / "latest"
    ran_file = latest / ".ran"
    verifier_xml = latest / "verifier.xml"

    if not ran_file.exists():
        raise AssertionError(
            f"Penguin run did not complete successfully; missing {ran_file}"
        )
    if not verifier_xml.exists():
        raise AssertionError(
            f"Penguin verifier output is missing; missing {verifier_xml}"
        )

    root = ET.parse(verifier_xml).getroot()
    failed = []
    for testcase in root.iter("testcase"):
        if testcase.find("failure") is not None or testcase.find("error") is not None:
            failed.append(testcase.get("name", "<unnamed>"))

    failures = sum(int(suite.get("failures", 0)) for suite in root.iter("testsuite"))
    errors = sum(int(suite.get("errors", 0)) for suite in root.iter("testsuite"))
    tests = sum(int(suite.get("tests", 0)) for suite in root.iter("testsuite"))
    # An empty suite reports failures="0" and would otherwise pass here, so a
    # verifier that checked nothing would read as a green run.
    if not tests:
        raise AssertionError(
            f"Penguin verifier ran no test cases (tests=\"0\" in {verifier_xml}); "
            "nothing was actually verified"
        )
    if failures or errors:
        failed_msg = ", ".join(failed) if failed else "unknown verifier testcase"
        raise AssertionError(
            f"Penguin verifier failed with {failures} failures and {errors} errors: "
            f"{failed_msg}"
        )


def create_tar_gz_with_binaries(dest_tar_gz, files_dict):
    """
    Create a tar.gz archive at dest_tar_gz containing binary files at the root.
    files_dict: dict of {filename: bytes_content}
    """
    import tarfile
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        for fname, content in files_dict.items():
            fpath = tmpdir_path / fname
            with open(fpath, "wb") as f:
                f.write(content)
        with tarfile.open(dest_tar_gz, "w:gz") as tar:
            for fname in files_dict:
                tar.add(tmpdir_path / fname, arcname=fname)


def run_test(kernel, arch, image, test_file=None, docs_only=False, execution_mode="qemu", name="test_target",
             scan_console=True, console_allow=None, warn_report_only=False,
             wedge_quiet=console_scan.DEFAULT_WEDGE_QUIET, stall_quiet=console_scan.DEFAULT_STALL_QUIET):
    # Create tar.gz with several binary files at the root
    files_dict = {
        "helloworld": b"helloworld\0",
        "testfile1.bin": b"\x01\x02\x03\x04",
        "testfile2.bin": b"\x10\x20\x30\x40",
        "testfile3.bin": b"\xde\xad\xbe\xef",
        "testfile4.bin": b"\xaa\xbb\xcc\xdd",
        "testfile5.bin": b"\x01\x02\x03\x04",
        "testfile6.bin": bytes(range(16)),  # 00 01 02 ... 0f; multi-patch target
        "shim.txt": b"original data\0",
        "shimtarget.txt": b"target data\0",
    }

    # Now get the test executables from the docker image
    for binname in ("test_executable", "uprobes_test", "proc_mtd_dynamic",
                    "getrandom_probe"):
        result = subprocess.run([
                "docker", "run", "--rm", image,
                "cat", f"/igloo_static/utils.bin/{binname}.{arch}"
            ], stdout=subprocess.PIPE, check=True)
        files_dict[binname] = result.stdout
    stale_index = Path(f"{TEST_DIR}/empty_fs.tar.gz.index.sqlite")
    if stale_index.exists():
        stale_index.unlink()
    create_tar_gz_with_binaries(f"{TEST_DIR}/empty_fs.tar.gz", files_dict)
    base_config = str(Path(TEST_DIR, "base_config.yaml"))
    new_config = str(Path(TEST_DIR, "config.yaml"))
    os.makedirs(str(Path(TEST_DIR, "base")), exist_ok=True)

    with open(base_config, "r") as file:
        base_config = yaml.safe_load(file)

    base_config["patches"].append(f"patches/arches/{arch}.yaml")
    base_config["core"]["kernel"] = str(kernel)
    base_config["core"]["execution_mode"] = execution_mode

    if docs_only:
        base_config["plugins"]["doc_generator"] = {}
    elif wedge_quiet or stall_quiet:
        # A QMP socket (results/N/qmp.sock), so guest_diag can read the vCPU
        # registers of a stalled guest. The plugin only adds -qmp to QEMU's
        # command line; no QMP command is used unless a run stalls.
        base_config["plugins"].setdefault("qmp", {})

    if test_file:
        logger.info(f"Running specific test: {test_file}")
        # Ensure only our specific test is included
        base_config["patches"] = [p for p in base_config["patches"] if "patches/tests" not in p]
        base_config["patches"].append(f"patches/tests/{test_file}")
        base_config["core"]["auto_patching"] = False

    with open(new_config, "w") as file:
        yaml.dump(base_config, file, sort_keys=False)

    logger.info("Created new config file at " + new_config)

    # Start from a clean nvram_state.yaml; a test may ship a preset
    # (patches/tests/<test>.state.yaml) to exercise the persistence reload path.
    # The full suite has one state file too: nvram.yaml's.
    state_dir = Path(TEST_DIR, "state")
    state_dir.mkdir(exist_ok=True)
    state_dest = state_dir / "nvram_state.yaml"
    if state_dest.exists():
        state_dest.unlink()
    state_preset = Path(TEST_DIR, "patches", "tests", f"{Path(test_file or 'nvram.yaml').stem}.state.yaml")
    if state_preset.exists():
        shutil.copyfile(state_preset, state_dest)
        logger.info(f"Placed preset nvram_state.yaml from {state_preset.name}")

    previous_results = latest_results()
    watch = None
    if (wedge_quiet or stall_quiet) and not docs_only:
        allow = console_scan.load_allowlist(console_allow) if console_allow else []
        watch = console_scan.ConsoleWatch(wedge_quiet, allow, arch, str(kernel), stall=stall_quiet)
    ran, wedge = penguin_run(new_config, image, name, watch, previous_results)
    if docs_only:
        if not ran:
            sys.exit(1)
        # A docs-only run builds documentation and exits without emulating,
        # so assert the docs artifacts rather than a successful penguin run.
        assert_docs_built()
        logger.info("Test completed")
        return

    # Scan the kernel console before judging the run, so a crash is reported
    # even when it also made penguin or the verifier fail.
    scan = (scan_kernel_console(arch, kernel, console_allow, previous_results, warn_report_only, wedge)
            if scan_console else None)
    problems = []
    if wedge:
        problems.append(f"Run stopped: {wedge}")
    if not ran:
        if problems:
            raise AssertionError("\n".join(problems))
        sys.exit(1)
    try:
        assert_penguin_run_succeeded()
    except AssertionError as e:
        problems.append(str(e))
    failed = failed_guest_scripts(previous_results)
    if failed:
        problems.append(f"Test scripts exited with an error in the guest: {', '.join(failed)}; "
                        "see results/latest/shared/tests/<script>/stderr")
    if scan and scan["summary"]["unallowed"]:
        problems.append(
            f"Kernel console has {scan['summary']['unallowed']} crash/warning report(s) "
            f"not in the allowlist ({', '.join(scan['summary']['kinds'])}); "
            f"see results/latest/console_scan.txt")
    if problems:
        raise AssertionError("\n".join(problems))
    logger.info("Test completed")


DEFAULT_KERNELS = ['4.10', '6.13']
DEFAULT_ARCHES = ['armel', 'aarch64',
                  'mipsel', 'mipseb', 'mips64el', 'mips64eb',
                  'x86_64']

# these are the architectures that only work with certain kernels
NONDEFAULT_KERNEL_ARCHES = {
    '6.13': ['powerpc64', 'powerpc', 'powerpc64le', 'loongarch64', 'riscv64'],
}


@click.command()
@click.option("--kernel", "-k", multiple=True, default=DEFAULT_KERNELS)
@click.option("--arch", "-a", multiple=True, default=DEFAULT_ARCHES)
@click.option("--image", "-i", default="rehosting/penguin:latest")
@click.option("--name", "-n", default=None, help="Container name to pass to the Penguin wrapper.")
@click.option("--test-file", "-t", default=None, help="Run specific test file from patches/tests/ - no prefix needed (e.g., bash.yaml)")
@click.option("--docs-only", is_flag=True, help="Only build the docs and leave. Useful for CI.")
@click.option("--mode", "-m", default="qemu", type=click.Choice(["qemu", "kvm"]))
@click.option("--no-console-scan", is_flag=True,
              help="Do not fail the run on kernel crashes and warnings in console.log (see console_scan.py).")
@click.option("--console-allow", default=str(console_scan.default_allowlist()), show_default=True,
              help="Allowlist of known kernel splats for the console scan ('' for none).")
@click.option("--warn-report-only", is_flag=True,
              help="Report kernel warnings (WARN splats, taint W) in the console scan without failing the run. "
                   "Crashes, BUG, KASAN, lockups etc. still fail it.")
@click.option("--wedge-timeout", type=float, default=console_scan.DEFAULT_WEDGE_QUIET, show_default=True,
              help="Stop the run (docker stop) when the console stays quiet this many seconds after a "
                   "crash-class kernel splat. 0 disables.")
@click.option("--stall-timeout", type=float, default=console_scan.DEFAULT_STALL_QUIET, show_default=True,
              help="Write stall_diagnostics.txt (vCPU registers over QMP, console tail) and stop the run "
                   "when the console has been silent this many seconds before the suite finished, crash "
                   "or no crash. 0 disables.")
def test(kernel, arch, image, name, test_file, docs_only, mode, no_console_scan, console_allow,
         warn_report_only, wedge_timeout, stall_timeout):
    if docs_only:
        logger.info("Docs only mode enabled, will only build docs and exit")
        kernel = ['4.10']
        arch = ['armel']
    if test_file:
        # load_config only logs a patch path it cannot find and carries on, so
        # a misspelled -t name would boot base_config with no fixture at all.
        if not Path(TEST_DIR, "patches", "tests", test_file).is_file():
            raise click.BadParameter(
                f"no such fixture: patches/tests/{test_file}", param_hint="--test-file")
        logger.info(f"Running specific test: {test_file} for {kernel} on {arch}")
    else:
        logger.info(f"Running all tests for {kernel} on {arch}")

    if console_allow and (not no_console_scan or wedge_timeout or stall_timeout):
        # A broken allowlist should stop the run here, not after the first guest.
        console_scan.load_allowlist(console_allow)

    # Allow DEFAULT_ARCHES plus any arches referenced in NONDEFAULT_KERNEL_ARCHES
    allowed_arches = set(DEFAULT_ARCHES)
    for arches in NONDEFAULT_KERNEL_ARCHES.values():
        allowed_arches.update(arches)

    if any(a not in allowed_arches for a in arch):
        logger.error(
            f"Unsupported architectures specified. Allowed: {sorted(allowed_arches)}")
        return

    # Run tests for each kernel and architecture
    for k in kernel:
        for a in arch:
            # If this architecture is restricted to specific kernels, enforce it
            restricted_kernels = {
                kern for kern, arches in NONDEFAULT_KERNEL_ARCHES.items() if a in arches}
            if restricted_kernels and k not in restricted_kernels:
                logger.info(
                    f"Skipping kernel {k} for arch {a} (requires kernels: {sorted(restricted_kernels)})")
                continue

            logger.info(f"Running tests for kernel {k} on arch {a} (mode={mode})")
            run_test(
                k,
                a,
                image,
                test_file,
                docs_only,
                execution_mode=mode,
                name=name or "test_target",
                scan_console=not no_console_scan,
                console_allow=console_allow or None,
                warn_report_only=warn_report_only,
                wedge_quiet=wedge_timeout,
                stall_quiet=stall_timeout,
            )


if __name__ == "__main__":
    test()
