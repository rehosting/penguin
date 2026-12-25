"""A project directory, the path checks around it, and output cleaning."""
import json
import os
import re
import stat

# The most text one answer carries, in characters of JSON.
MAX_CHARS = 12000
# The longest single string in an answer.
MAX_STR = 2000


class ToolError(Exception):
    """A problem to report to the caller as it is."""


class Project:
    """One project directory. Paths given to its methods must stay inside it,
    also after links are followed."""

    def __init__(self, path: str) -> None:
        self.root = os.path.realpath(path)
        if not os.path.isfile(os.path.join(self.root, "config.yaml")):
            raise ToolError(f"{path} is not a Penguin project: it has no config.yaml "
                            "(create one with `penguin init`)")

    def path(self, *parts: str) -> str:
        """The real path of a project-relative path, which may not exist yet."""
        real = os.path.realpath(os.path.join(self.root, *parts))
        if not is_inside(real, self.root):
            raise ToolError(f"{os.path.join(*parts)} is outside the project directory")
        return real

    def rel(self, path: str) -> str:
        return os.path.relpath(path, self.root)

    def open(self, *parts: str, within: str = ""):
        """Open a regular file for reading, in binary. The check is on the file
        that was opened, so a link swapped in between is caught too."""
        name = os.path.join(*parts)
        try:
            # O_NONBLOCK: opening a FIFO must not wait for a writer.
            fd = os.open(os.path.join(self.root, name), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except (OSError, ValueError) as e:
            hint = (" (the plugin that writes it may be off, or the run did not get that far)"
                    if within and isinstance(e, FileNotFoundError) else "")
            raise ToolError(f"cannot open {name}: {getattr(e, 'strerror', None) or e}{hint}") from None
        problem = None
        if not is_inside(os.readlink(f"/proc/self/fd/{fd}"), self.path(within) if within else self.root):
            problem = f"is outside {within or 'the project directory'}"
        elif not stat.S_ISREG(os.fstat(fd).st_mode):
            problem = "is not a regular file"
        if problem:
            os.close(fd)
            raise ToolError(f"{name} {problem}")
        return os.fdopen(fd, "rb")


def is_inside(real: str, root: str) -> bool:
    return real == root or real.startswith(root.rstrip("/") + "/")


# Terminal escape sequences; then control characters, and the invisible
# characters that can hide or reorder text from a person reading along.
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")
_HIDDEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")


def clean(text: str, limit: int = MAX_STR) -> str:
    """Text without escape sequences or invisible characters, cut to ``limit``."""
    # Cut before matching, so a huge line costs no more than a long one.
    cut = text[:limit * 4]
    out = _HIDDEN.sub("", _ANSI.sub("", cut))
    dropped = len(text) - len(cut) + max(0, len(out) - limit)
    return out[:limit] + (f"... [{dropped} more characters]" if dropped else "")


def tidy(value, budget: int = MAX_CHARS):
    """A JSON-safe copy of ``value`` with cleaned strings. Once ``budget``
    characters are used, the rest is replaced by a note."""
    left = [budget]

    def note(n):
        return f"[{n} more left out: ask for a narrower part]"

    def walk(v, depth=0):
        if v is None or isinstance(v, (bool, int, float)):
            left[0] -= 8
            # JSON has no NaN or infinity, and huge integers have no use here.
            if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
                return str(v)
            return v if not isinstance(v, int) or v.bit_length() < 1024 else hex(v)[:80]
        if isinstance(v, (dict, list, tuple)):
            if depth > 40:
                return "[nested too deeply]"
            is_dict = isinstance(v, dict)
            out = {} if is_dict else []
            for i, item in enumerate(v.items() if is_dict else v):
                if left[0] <= 0:
                    if is_dict:
                        out["..."] = note(len(v) - i)
                    else:
                        out.append(note(len(v) - i))
                    break
                if is_dict:
                    key = clean(str(item[0]))
                    left[0] -= len(key) + 4
                    out[key] = walk(item[1], depth + 1)
                else:
                    out.append(walk(item, depth + 1))
            return out
        text = clean(v.hex() if isinstance(v, bytes) else str(v))
        left[0] -= len(text) + 4
        return text

    return walk(value)


def page(items, offset: int = 0, limit: int = 100, total: int | None = None) -> dict:
    """``items[offset:offset + limit]``, tidied, and fewer if they are big."""
    offset, limit = max(0, offset), max(1, min(limit, 1000))
    out, used = [], 0
    for item in items[offset:offset + limit]:
        item = tidy(item)
        used += len(json.dumps(item, ensure_ascii=False))
        if out and used > MAX_CHARS:
            break
        out.append(item)
    total = len(items) if total is None else total
    end = offset + len(out)
    return {"total": total, "offset": offset, "next_offset": end if end < total else None, "items": out}
