"""
Where each value of a loaded config came from.

``load_config`` builds the effective config from several layers: the main
config file, then each patch in order, then values the loader adds itself
(project drop-ins, ``core.startup_script``, guest helpers, the resolved
kernel). :class:`Provenance` records which layer set each option, in order, so
``penguin validate --effective`` can annotate the merged config and
``penguin validate --explain KEY`` can list every layer that touched a key.

Paths are dotted option paths as the user writes them (``core.root_shell``,
``env.igloo_init``, ``static_files./igloo/serial``). Dict keys that contain
dots (file paths) are not escaped, which is fine for display and prefix
matching.
"""

import json
import os
import re
import typing
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import yaml
from pydantic import BaseModel
from pydantic_core import PydanticUndefined

# Source name patch_config uses for the main config file.
BASE_CONFIG = "base_config"
# Tag for values the loader adds or changes outside any file layer.
LOADER = "loader"
# Tag for values filled in from the schema default.
DEFAULT = "schema default"

MISSING = object()
_ROOT_SEGMENT = re.compile(r"\.root(?=\.|$)")


def clean_path(path: str) -> str:
    """Drop pydantic RootModel ``.root`` segments from a dotted path."""
    path = _ROOT_SEGMENT.sub("", path)
    if path == "root":
        return ""
    if path.startswith("root."):
        path = path[len("root."):]
    return path


def _model_class(annotation) -> Optional[type]:
    """The BaseModel class inside an annotation (Optional[X], Annotated[X, ...])."""
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return annotation
    for arg in typing.get_args(annotation):
        cls = _model_class(arg)
        if cls is not None:
            return cls
    return None


def schema_default(path: str, root: Optional[type] = None) -> Any:
    """
    The schema default for a dotted option path, or ``MISSING`` if the path
    is not a model field with a default (e.g. a key inside ``env`` or
    ``nvram``).
    """
    if root is None:
        from penguin.penguin_config import structure
        root = structure.Main
    model = root
    parts = clean_path(path).split(".") if path else []
    for i, part in enumerate(parts):
        if model is None or part not in getattr(model, "model_fields", {}):
            return MISSING
        info = model.model_fields[part]
        if i == len(parts) - 1:
            if info.default is not PydanticUndefined:
                return info.default
            if info.default_factory is not None:
                try:
                    return info.default_factory()
                except TypeError:
                    return MISSING
            return MISSING
        model = _model_class(info.annotation)
    return MISSING


def is_schema_default(path: str, value: Any) -> bool:
    """True if ``value`` equals the schema default of ``path``."""
    default = schema_default(path)
    if default is MISSING:
        return False
    if isinstance(default, BaseModel):
        default = default.model_dump()
    return plain(value) == plain(default)


def plain(value: Any) -> Any:
    """A model or RootModel value as plain Python data."""
    if isinstance(value, BaseModel):
        return value.model_dump(exclude_none=True)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    return value


@dataclass
class Event:
    path: str
    source: str
    value: Any
    how: str  # "set", "override", "same", "append", "merge", "replace", "ignored"


@dataclass
class Provenance:
    """Ordered record of the layers that set each option."""
    config_path: str = ""
    proj_dir: str = ""
    events: List[Event] = field(default_factory=list)
    # Last layer to set each path (as display names).
    origin: Dict[str, str] = field(default_factory=dict)

    def display(self, source: str) -> str:
        if source == BASE_CONFIG:
            return os.path.basename(self.config_path) or "config.yaml"
        if self.proj_dir and os.path.isabs(source):
            rel = os.path.relpath(source, self.proj_dir)
            if not rel.startswith(".."):
                return rel
        return source

    def record(self, path: str, source: str, value: Any, how: str) -> None:
        path = clean_path(path)
        name = self.display(source)
        self.events.append(Event(path, name, plain(value), how))
        if how != "ignored":
            self.origin[path] = name

    def source_of(self, path: str) -> Optional[str]:
        """The layer that last set ``path`` or its nearest recorded parent."""
        p = path
        while p:
            if p in self.origin:
                return self.origin[p]
            if "." not in p:
                break
            p = p.rsplit(".", 1)[0]
        return None

    def note_loader_changes(self, before: dict, after: dict, explicit: Dict[str, str]) -> None:
        """
        Record what the loader changed between the merged patches (``before``)
        and the final config (``after``). ``explicit`` names the source of
        paths the loader knows (drop-in files, startup_script, kernel); other
        changes are tagged ``loader``, and values equal to the schema default
        that no layer set are tagged ``schema default``.
        """
        old = dict(flatten(before))
        for path, value in flatten(after):
            if path in old and plain(old[path]) == plain(value):
                continue
            src = _lookup_prefix(explicit, path)
            if src is None:
                if old.get(path) is None and self.source_of(path) is None \
                        and (value in ({}, []) or is_schema_default(path, value)):
                    src = DEFAULT
                else:
                    src = LOADER
            how = "set" if old.get(path) is None else "override"
            self.events.append(Event(path, src, plain(value), how))
            self.origin[path] = src


def _lookup_prefix(mapping: Dict[str, str], path: str) -> Optional[str]:
    for key, src in mapping.items():
        if path == key or path.startswith(key + "."):
            return src
    return None


def flatten(value: Any, prefix: str = "") -> List[Tuple[str, Any]]:
    """(dotted path, leaf value) pairs; lists and empty dicts are leaves."""
    if isinstance(value, dict) and value:
        out = []
        for k, v in value.items():
            out.extend(flatten(v, f"{prefix}.{k}" if prefix else str(k)))
        return out
    return [(prefix, value)]


def _scalar(value: Any) -> str:
    if isinstance(value, str) and "\n" in value:
        return json.dumps(value)
    text = yaml.safe_dump(value, default_flow_style=True, width=1 << 30)
    text = text.strip()
    if text.endswith("\n..."):
        text = text[:-4].strip()
    elif text.endswith("..."):
        text = text[:-3].strip()
    return text


def _key(key: Any) -> str:
    return _scalar(str(key)) if not isinstance(key, str) else _scalar(key)


def render_effective(config: dict, prov: Provenance) -> str:
    """The merged config as YAML, each value annotated with its source."""
    lines: List[str] = []

    def walk(node: dict, prefix: str, indent: int) -> None:
        pad = "  " * indent
        for k, v in node.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict) and v:
                lines.append(f"{pad}{_key(k)}:")
                walk(v, path, indent + 1)
                continue
            src = prov.source_of(path) or DEFAULT
            sources = _list_sources(prov, path) if isinstance(v, list) else None
            if sources and len(sources) > 1:
                src = ", ".join(sources)
            lines.append(f"{pad}{_key(k)}: {_scalar(v)}  # {src}")

    walk(config, "", 0)
    return "\n".join(lines) + "\n"


def _list_sources(prov: Provenance, path: str) -> List[str]:
    seen: List[str] = []
    for ev in prov.events:
        if ev.path == path and ev.source not in seen:
            seen.append(ev.source)
    return seen


def explain(key: str, config: dict, prov: Provenance) -> str:
    """Every layer that set ``key`` (or an option under it), in order."""
    key = clean_path(key.strip("."))
    hits = [
        ev for ev in prov.events
        if ev.path == key or ev.path.startswith(key + ".")
    ]
    effective = _get(config, key)
    lines = []
    if not hits:
        lines.append(f"{key}: not set by any config file, patch or drop-in.")
        default = schema_default(key)
        if default is not MISSING:
            lines.append(f"  schema default: {_scalar(plain(default))}")
    else:
        lines.append(f"{key} is set by, in order (later wins):")
        for i, ev in enumerate(hits, 1):
            sub = "" if ev.path == key else f" {ev.path}"
            note = {
                "override": " (overrides the previous value)",
                "append": " (appended)",
                "merge": " (merged)",
                "replace": " (replaces the previous value)",
                "same": " (same value)",
                "ignored": " (ignored: a generated stub doesn't replace a model set in the config file)",
            }.get(ev.how, "")
            lines.append(f"  {i}. {ev.source}:{sub} {_scalar(ev.value)}{note}")
    if effective is not MISSING:
        if isinstance(effective, dict):
            lines.append("effective value:")
            for line in render_effective(effective, _Sub(prov, key)).splitlines():
                lines.append("  " + line)
        else:
            src = prov.source_of(key) or DEFAULT
            lines.append(f"effective value: {_scalar(effective)}  ({src})")
    return "\n".join(lines) + "\n"


class _Sub:
    """A view of a Provenance rooted at ``prefix`` (for nested renders)."""

    def __init__(self, prov: Provenance, prefix: str):
        self.prov = prov
        self.prefix = prefix
        self.events = [
            Event(ev.path[len(prefix) + 1:], ev.source, ev.value, ev.how)
            for ev in prov.events if ev.path.startswith(prefix + ".")
        ]

    def source_of(self, path: str) -> Optional[str]:
        return self.prov.source_of(f"{self.prefix}.{path}")


def _get(config: dict, key: str) -> Any:
    """Look up a dotted key, allowing dict keys that contain dots."""
    if not key:
        return config
    node: Any = config
    rest = key
    while rest:
        if not isinstance(node, dict):
            return MISSING
        if rest in node:
            return node[rest]
        # Longest key that prefixes the remaining path.
        match = None
        for k in node:
            ks = str(k)
            if rest.startswith(ks + ".") and (match is None or len(ks) > len(str(match))):
                match = k
        if match is None:
            return MISSING
        node = node[match]
        rest = rest[len(str(match)) + 1:]
    return node
