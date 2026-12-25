"""
Jinja2 "meta variable" templating for Penguin configs.

Lets a config or patch reference values like ``{{ arch }}`` / ``{{ core.arch }}``,
any other ``core.*`` scalar, user-defined ``vars:``, and ``{{ kernel_version }}``
so that changing one value (e.g. ``core.arch``) flows everywhere it is used.

Substitution runs per-file on the parsed YAML dict, before patch merging:
each file resolves against the main config's ``core``/``arch`` plus its own and
the main config's ``vars``. ``kernel_version`` is special — the real kernel path
is only resolved late, so first-pass rendering replaces ``{{ kernel_version }}``
with a sentinel that ``resolve_kernel_version`` substitutes once it is known.

Configs that contain no ``{{ }}``/``{% %}`` are returned untouched.
"""

import re

import jinja2
from jinja2.sandbox import ImmutableSandboxedEnvironment

# First-pass placeholder for the late-bound kernel_version variable.
# Printable but improbable: a literal control character here breaks the Sphinx
# LaTeX/PDF docs build (autodoc renders this value and pdflatex rejects control
# chars), while this token is still effectively un-typeable in real configs.
KERNEL_VERSION_SENTINEL = "__IGLOO_KERNEL_VERSION_SENTINEL_b3f0c1__"


class Template(str):
    """
    A string an init plugin means as a template, e.g.
    ``Template("/libs/{{ arch_dir }}/*")``. In generated files every other
    string is literal text (see :func:`escape_literals`).
    """


class TemplateError(Exception):
    """Raised when a config template references an undefined var or is malformed."""


def _env():
    # Sandboxed and immutable: a template reads the values in the context and
    # can't change them or use Python attributes. Generated patches also carry
    # text found in the firmware.
    return ImmutableSandboxedEnvironment(
        undefined=jinja2.StrictUndefined,
        autoescape=False,
        keep_trailing_newline=True,
        # Jinja comments are effectively off: "{#" is common in shell text
        # (${#var}). Jinja needs some delimiter, so use one that starts with
        # "{%" and is not valid template syntax otherwise.
        comment_start_string="{%#",
        comment_end_string="#%}",
    )


def _looks_templated(s):
    return "{{" in s or "{%" in s


def escape_literals(obj):
    """
    Return a copy of ``obj`` (dicts, lists, scalars) whose strings, dict keys
    included, render back to exactly themselves. :class:`Template` strings are
    kept as templates. The result holds only plain ``str`` strings.
    """
    if isinstance(obj, Template):
        return str(obj)
    if isinstance(obj, str):
        if not _looks_templated(obj):
            return str(obj)
        # Break up each delimiter by printing its "{" from an expression.
        # Jinja also turns "\r" in template text into "\n", so print that too.
        return re.sub(r"\{(?=[{%\r])|\r", lambda m: "{{ %r }}" % m.group(), obj)
    if isinstance(obj, dict):
        return {escape_literals(k): escape_literals(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [escape_literals(v) for v in obj]
    return obj


def _render_str(s, ctx, env, where):
    if not _looks_templated(s):
        return s
    try:
        return env.from_string(s).render(**ctx)
    except jinja2.UndefinedError as e:
        defined = sorted(k for k in ctx if not k.startswith("_"))
        raise TemplateError(
            f"undefined template variable in {where}: {e}; defined vars: {defined}"
        )
    except jinja2.TemplateSyntaxError as e:
        raise TemplateError(f"template syntax error in {where}: {e}")
    except Exception as e:  # noqa: BLE001 - e.g. SecurityError, a bad operand
        raise TemplateError(
            f"cannot render template in {where}: {type(e).__name__}: {e}")


def substitute(obj, ctx, env=None, where="config"):
    """Recursively render every string leaf of ``obj`` with the Jinja context."""
    env = env or _env()
    if isinstance(obj, str):
        return _render_str(obj, ctx, env, where)
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            nk = _render_str(k, ctx, env, where) if isinstance(k, str) else k
            out[nk] = substitute(v, ctx, env, where)
        return out
    if isinstance(obj, list):
        return [substitute(v, ctx, env, where) for v in obj]
    return obj


def _arch_derived_vars(arch):
    """
    Compute arch-derived template variables for a given config arch name.

    Returns a dict with ``arch_dir`` (generic static subdir) and ``dylib_dir``
    (prebuilt-dylib subdir). Imports are lazy and failures are swallowed so the
    templating module stays usable in self-contained contexts (e.g. schema
    generation) where penguin.utils/arch aren't importable; in that case these
    variables are simply absent and a template referencing them errors clearly.
    """
    out = {}
    try:
        from penguin.utils import get_arch_subdir
        out["arch_dir"] = get_arch_subdir({"core": {"arch": arch}})
    except Exception:
        pass
    try:
        from penguin.arch import get_dylib_subdir
        out["dylib_dir"] = get_dylib_subdir(arch)
    except Exception:
        pass
    return out


def _set_arch(ctx, arch):
    """Expose ``arch`` (canonical name) and its derived vars in ``ctx``."""
    ctx["arch"] = arch
    try:
        from penguin.arch_registry import normalize_arch
        ctx["arch"] = normalize_arch(arch)
    except Exception:
        pass
    ctx.update(_arch_derived_vars(arch))


def build_context(raw_config, extra=None, env=None, where="vars", arch=None):
    """
    Build the Jinja context for a config/patch dict.

    Exposes ``arch``, the arch-derived ``arch_dir`` / ``dylib_dir`` static-layout
    subdirs, ``core`` (so ``{{ core.mem }}`` works), the late-bound
    ``kernel_version`` sentinel, anything in ``extra`` (e.g. the main config's
    context when rendering a patch), and the file's own ``vars:`` (which may
    themselves reference earlier vars / arch).

    ``arch``, if given, is the project's final core.arch (after all patches)
    and replaces the file's own for ``arch``/``arch_dir``/``dylib_dir``, so
    every file targets the arch the run uses.
    """
    env = env or _env()
    ctx = {"kernel_version": KERNEL_VERSION_SENTINEL}
    if extra:
        ctx.update(extra)
    core = raw_config.get("core") if isinstance(raw_config, dict) else None
    if isinstance(core, dict):
        ctx["core"] = dict(core)
        own_arch = core.get("arch")
        if own_arch and not arch:
            # Expose the canonical arch name so {{ arch }} is stable regardless of
            # which accepted alias the user wrote (e.g. intel64 -> x86_64).
            _set_arch(ctx, own_arch)
    if arch:
        _set_arch(ctx, arch)
    user_vars = raw_config.get("vars") if isinstance(raw_config, dict) else None
    if isinstance(user_vars, dict):
        for k, v in user_vars.items():
            ctx[k] = substitute(v, ctx, env, where)
    return ctx


def render_config(raw_config, extra=None, env=None, where="config", arch=None):
    """
    Render a raw config/patch dict in place-equivalent fashion, returning the
    rendered dict and the context used (so callers can reuse it for patches).
    """
    env = env or _env()
    ctx = build_context(raw_config, extra=extra, env=env, arch=arch)
    return substitute(raw_config, ctx, env, where), ctx


def resolve_kernel_version(obj, kernel_version):
    """Second pass: replace the kernel_version sentinel with the resolved value."""
    kv = str(kernel_version) if kernel_version is not None else ""
    if isinstance(obj, str):
        return obj.replace(KERNEL_VERSION_SENTINEL, kv)
    if isinstance(obj, dict):
        return {
            (k.replace(KERNEL_VERSION_SENTINEL, kv) if isinstance(k, str) else k):
                resolve_kernel_version(v, kv)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [resolve_kernel_version(v, kv) for v in obj]
    return obj
