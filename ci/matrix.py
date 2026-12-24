#!/usr/bin/env python3
"""Query ci/matrix.yaml (the CI test matrix, fixtures and step timeouts).

    matrix.py cells                     gated/quarantined matrices as JSON;
                                        also appended to $GITHUB_OUTPUT if set
    matrix.py timeout STEP [ARCH KERNEL]   e.g. `timeout test_target armel 4.10`
    matrix.py cell-fixtures ARCH KERNEL [SPLIT]
                                        fixtures to run in this cell, one per line
    matrix.py fixture NAME              "<timeout> <warn_report_only 0|1>"

Stdlib plus PyYAML. Set CI_MATRIX to read a different file.
"""
import json
import os
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - only on a bare runner without PyYAML
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet",
                           "--user", "--break-system-packages", "pyyaml"])
    import site
    sys.path.append(site.getusersitepackages())
    import yaml

MATRIX = Path(os.environ.get("CI_MATRIX", Path(__file__).resolve().parent / "matrix.yaml"))


def die(msg):
    raise SystemExit(msg)


def load():
    with open(MATRIX) as f:
        return yaml.safe_load(f)


def key(c):
    return f"{c['arch']}/{c['kernel']}"


def all_cells(m):
    only = m.get("only_kernels") or {}
    cells = [{"arch": a, "kernel": k} for a in m["arches"] for k in m["kernels"]
             if k in only.get(a, m["kernels"])]
    for fx in m.get("fixtures") or []:
        for cell in fx.get("split") or []:
            arch, _, kernel = cell.partition("/")
            cells.append({"arch": arch, "kernel": kernel, "fixture": fx["name"]})
    return cells


def cmd_cells(m):
    cells = all_cells(m)
    known = {key(c) for c in cells}
    quarantine = {}
    for cell, issue in (m.get("quarantine") or {}).items():
        if not str(issue or "").strip():
            die(f"QUARANTINE entry {cell!r} names no issue")
        quarantine[cell] = str(issue).strip()
    unknown = sorted(set(quarantine) - known)
    if unknown:
        die(f"QUARANTINE names cells that do not exist: {unknown}")
    for fx in m.get("fixtures") or []:
        for cell in fx.get("cells") or []:
            if cell not in known:
                die(f"fixture {fx['name']!r} names a cell that does not exist: {cell!r}")

    gated = [c for c in cells if key(c) not in quarantine]
    held = [c for c in cells if key(c) in quarantine]
    if not gated:
        die("every cell is quarantined; ci_gate would test nothing")
    for k, why in quarantine.items():
        print(f"::notice::quarantined (report only): {k} -- {why}")
    lines = [
        f"gated={json.dumps({'include': gated})}",
        f"quarantined={json.dumps({'include': held})}",
        f"has_quarantine={'true' if held else 'false'}",
    ]
    print("\n".join(lines))
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write("\n".join(lines) + "\n")


def cmd_timeout(m, step, arch=None, kernel=None):
    t = (m.get("timeouts") or {}).get(step)
    if t is None:
        die(f"no timeout for step {step!r} in {MATRIX}")
    if isinstance(t, dict):
        t = t.get(f"{arch}/{kernel}", t.get("default"))
        if t is None:
            die(f"no default timeout for step {step!r}")
    print(t)


def fixture(m, name):
    for fx in m.get("fixtures") or []:
        if fx["name"] == name:
            return fx
    die(f"unknown fixture {name!r} (add it to {MATRIX})")


def cmd_cell_fixtures(m, arch, kernel, split=""):
    cell = f"{arch}/{kernel}"
    if split:
        # A split-out fixture cell runs only its own fixture.
        if cell not in (fixture(m, split).get("split") or []):
            die(f"fixture {split!r} is not split out to {cell}")
        print(split)
        return
    for fx in m.get("fixtures") or []:
        if cell in (fx.get("cells") or []):
            print(fx["name"])


def cmd_fixture(m, name):
    fx = fixture(m, name)
    print(fx["timeout"], 1 if fx.get("warn_report_only") else 0)


def main(argv):
    cmds = {"cells": cmd_cells, "timeout": cmd_timeout,
            "cell-fixtures": cmd_cell_fixtures, "fixture": cmd_fixture}
    if not argv or argv[0] not in cmds:
        die(__doc__)
    cmds[argv[0]](load(), *argv[1:])


if __name__ == "__main__":
    main(sys.argv[1:])
