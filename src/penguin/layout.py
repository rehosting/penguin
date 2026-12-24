"""
penguin.layout
==============

Firmware with more than one filesystem: which one is the root, and where the
others go. fw2tar lists them with a suggestion (``--filesystems``) and builds the
result (``--layout``). This module asks the user, or takes the answers from a
file, and writes them down so that the next ``penguin init`` needs no questions.
"""

import json
import os
import subprocess
from pathlib import Path

import click

INDEX = "filesystems.json"
#: What was used, or what fw2tar suggests if nothing was chosen.
LAYOUT = "layout.json"
SUGGESTED = "suggested_layout.json"
VERSION = 1

#: ``--layout suggested``: every mount point that fw2tar is confident of.
USE_SUGGESTED = "suggested"
_LEAVE_OUT = "-"
_MAX_SHOWN = 8


class LayoutError(ValueError):
    """The layout does not fit this firmware."""


def load_index(filesystems: Path) -> dict:
    with open(filesystems / INDEX) as f:
        index = json.load(f)
    if index.get("version") != VERSION:
        raise LayoutError(
            f"this fw2tar writes version {index.get('version')} of {INDEX}, "
            f"and this Penguin reads version {VERSION}")
    return index


def suggestion(filesystem: dict, root: str) -> dict | None:
    return next((s for s in filesystem.get("suggestions", []) if s["root"] == root), None)


def _by_content(index: dict, id: str) -> dict:
    """The ids are only positions in this list, so a layout names a filesystem by its hash."""
    fs = next(fs for fs in index["filesystems"] if fs["id"] == id)
    return {key: fs[key] for key in ("sha256", "type", "offset", "path") if fs.get(key) is not None}


def make(index: dict, root: str, places: dict) -> dict:
    """The layout with ``root`` and ``places``, which is ``{filesystem id: mount point}``."""
    return {
        "version": VERSION,
        "extractor": index["extractor"],
        "root": _by_content(index, root),
        "mounts": [{"at": at, "filesystem": _by_content(index, id)} for id, at in places.items()],
    }


def suggested(index: dict) -> dict:
    return make(index, index["root"], suggested_places(index))


def suggested_places(index: dict) -> dict:
    root = index["root"]
    places = {}
    for fs in index["filesystems"]:
        best = suggestion(fs, root)
        if fs["id"] != root and best and best["confident"]:
            places[fs["id"]] = best["at"]
    return places


def save(layout: dict, path: Path) -> Path:
    with open(path, "w") as f:
        json.dump(layout, f, indent=2)
        f.write("\n")
    return path


def _fw2tar(fw2tar: str, args: list, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run([fw2tar, *map(str, args)], capture_output=True, text=True,
                          errors="replace", env=env)


def _reason(result: subprocess.CompletedProcess) -> str:
    said = result.stderr.strip().removeprefix("Cannot use the layout: ")
    return said or f"exit status {result.returncode}"


def check(fw2tar: str, filesystems: Path, layout: Path, env: dict) -> dict:
    """What fw2tar would do with ``layout``. Writes nothing."""
    result = _fw2tar(fw2tar, ["--layout", layout, "--check", filesystems], env)
    if result.returncode != 0:
        raise LayoutError(_reason(result))
    return json.loads(result.stdout)


def build(fw2tar: str, filesystems: Path, layout: Path, output: Path, env: dict) -> str:
    """Replace the root filesystem at ``output`` by the one that ``layout`` describes."""
    result = _fw2tar(
        fw2tar, ["--layout", layout, "--force", "--output", output, filesystems], env)
    if result.returncode != 0:
        raise LayoutError(_reason(result))
    return result.stdout + result.stderr


def left_out(index: dict) -> list[str]:
    """What the default root filesystem lacks although its place is known."""
    files = {fs["id"]: fs["files"] for fs in index["filesystems"]}
    return [f"{at} ({files[id]} files)" for id, at in suggested_places(index).items()]


def printable(text: str) -> str:
    """Names in firmware can hold anything, also codes that change the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def _size(size: float) -> str:
    for unit in ("B", "K", "M"):
        if size < 1024:
            return f"{size:.0f}{unit}"
        size /= 1024
    return f"{size:.1f}G"


def show(index: dict) -> None:
    click.echo(f"\nFilesystems in this image, from {index['extractor']}:\n")
    for fs in index["filesystems"]:
        names = fs["top_level"][:_MAX_SHOWN]
        more = " ..." if len(fs["top_level"]) > _MAX_SHOWN else ""
        click.echo(f"  {fs['id']:<5} {fs['type']:<9} {fs['files']:>5} files {_size(fs['bytes']):>6}  "
                   f"{printable(' '.join(names))}{more}")
        where = f"at {fs['offset']:#x}, " if fs.get("offset") is not None else ""
        click.echo(f"        {where}{printable(fs['path'])}")
        notes = []
        if fs["id"] == index["root"]:
            notes.append("most likely the root")
        elif fs.get("same_as"):
            notes.append(f"the same content as {fs['same_as']}")
        elif system := fs.get("other_system"):
            if system["copy_of_root"]:
                notes.append("another copy of the root, not to be mounted in it: "
                             f"{system['changed']} entries differ, {system['only_here']} are only here, "
                             f"{system['only_in_root']} only in the root")
            else:
                notes.append("another system that starts by itself, such as a recovery")
        elif fs["root_signs"]:
            notes.append(f"has {' '.join(fs['root_signs'])}")
        if fs.get("inside"):
            notes.append(f"was a file in {fs['inside']['filesystem']}: {fs['inside']['path']}")
        notes += [f"files may be missing: {problem}" for problem in fs.get("incomplete", [])]
        for note in notes:
            click.echo(f"        {printable(note)}")
    for fs in index.get("left_out", []):
        click.echo(f"  not listed: {printable(fs['path'])}, {fs['type']}, {fs['files']} files, "
                   f"because {printable(fs['reason'])}")
    click.echo()


def _ask_once(index: dict, before: tuple[str, dict] | None) -> tuple[str, dict]:
    ids = [fs["id"] for fs in index["filesystems"]]
    root = click.prompt("Root filesystem", type=click.Choice(ids),
                        default=before[0] if before else index["root"])
    # The places of the last round were for the root of that round.
    old = before[1] if before and before[0] == root else None
    places = {}
    for fs in index["filesystems"]:
        if fs["id"] == root:
            continue
        best = suggestion(fs, root)
        click.echo(f"\n{fs['id']}, {fs['type']}, {fs['files']} files:")
        if best:
            sure = "goes" if best["confident"] else "maybe goes"
            click.echo(f"  {sure} at {printable(best['at'])}")
            for reason in best["evidence"]:
                click.echo(f"    {printable(reason)}")
        else:
            click.echo("  nothing in the firmware says where it goes")
        if old is not None:
            default = old.get(fs["id"], _LEAVE_OUT)
        else:
            default = best["at"] if best and best["confident"] else _LEAVE_OUT
        while True:
            at = click.prompt(f"  Mount point, or {_LEAVE_OUT} to leave it out", default=default).strip()
            if at == _LEAVE_OUT or at.startswith("/"):
                break
            click.echo("  A mount point starts with /")
        if at != _LEAVE_OUT:
            places[fs["id"]] = at
    return root, places


def ask(index: dict, try_out) -> dict:
    """
    Ask for a layout until one works and the user agrees to it.

    :param try_out: Takes a layout and returns fw2tar's plan, or raises :class:`LayoutError`.
    """
    show(index)
    answers = None
    while True:
        answers = _ask_once(index, answers)
        layout = make(index, *answers)
        try:
            plan = try_out(layout)
        except LayoutError as e:
            click.echo(f"\nThat does not work: {printable(e)}\n")
            continue
        click.echo(f"\nRoot filesystem: {plan['root']}, {plan['files']} files in the result")
        for mount in plan["mounts"]:
            real = f" (really {mount['resolved']})" if mount["resolved"] != mount["at"] else ""
            click.echo(f"  {mount['filesystem']} at {printable(mount['at'] + real)}, {mount['files']} files")
            if mount["hides"]:
                click.echo(f"    WARNING: that hides {mount['hides']} files, such as "
                           f"{printable(', '.join(mount['hidden_examples']))}")
        chosen = {answers[0], *answers[1]}
        rest = [fs["id"] for fs in index["filesystems"] if fs["id"] not in chosen]
        if rest:
            click.echo(f"  left out: {', '.join(rest)}")
        if click.confirm("Use this?", default=True):
            return layout
        click.echo()


def read(path: str | os.PathLike) -> dict:
    """A layout file, checked only as far as Penguin itself needs it."""
    try:
        with open(path) as f:
            layout = json.load(f)
    except (OSError, ValueError) as e:
        raise LayoutError(f"cannot read the layout {path}: {e}") from None
    if not isinstance(layout, dict) or "root" not in layout:
        raise LayoutError(f"{path} is not a layout: it names no root")
    return layout
