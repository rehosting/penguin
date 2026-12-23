"""
Config templates are limited to reading the values Penguin passes in, and text
that is not meant as a template comes back unchanged.
"""

import random

import pytest
import yaml

from penguin import penguin_config as pc
from penguin.init_plugin import InitPlugin, Template
from penguin.init_runner import InitPluginRunner
from penguin.penguin_config import templating
from test_init_runner import fresh_manager, make_ctx

CORE = {"arch": "armel", "mem": "1G", "strace": ["httpd"]}


def render(text, **extra):
    out, _ = templating.render_config({"core": dict(CORE), "x": text, **extra})
    return out["x"]


# ------------------------------------------------------------ sandboxed render

@pytest.mark.parametrize("text", [
    "{{ core.__class__ }}",
    "{{ core|attr('__class__') }}",
    "{{ core.update(arch='mipsel') }}",
    "{{ core.strace.append('x') }}",
    "{{ range(10 ** 9) }}",
])
def test_template_only_reads_the_values_in_the_context(text):
    raw = {"core": {"arch": "armel", "strace": ["httpd"]}, "x": text}
    with pytest.raises(templating.TemplateError, match="cannot render template in config"):
        templating.render_config(raw)
    assert raw["core"] == {"arch": "armel", "strace": ["httpd"]}


def test_failing_expression_names_the_file():
    with pytest.raises(templating.TemplateError, match="p.yaml: ZeroDivisionError"):
        templating.substitute("{{ 1 / 0 }}", {}, where="p.yaml")


def test_ordinary_expressions_still_work():
    assert render("{{ core.mem }} {{ arch | upper }}") == "1G ARMEL"
    assert render("{% if arch == 'armel' %}a{% else %}b{% endif %}") == "a"
    assert render("{% for p in core.strace %}{{ p }};{% endfor %}") == "httpd;"


# ------------------------------------------------------------ "{#" is plain text

@pytest.mark.parametrize("text", ["echo ${#v}", "a {# b #} c", "x{#y", "#} {#"])
def test_comment_delimiters_are_plain_text(text):
    assert render(text) == text
    assert render(text + " {{ arch }}") == text + " armel"


# ------------------------------------------------ literal text in generated files

LITERALS = [
    "{{ foo }}", "{{foo}}", "{% if x %}", "{%- raw -%}x{% endraw %}", "{# c #}",
    "{%# c #%}", "{{{x}}}", "{{{{", "a{", "}}", "{ {", "{{ '{' }}", "{{ arch_dir }}",
    "cr\r\nlf {{ x }}\r\n", "\r{{", "{\r{%", "nl {{ x }}\n\n", "  {%+ x", "${#v} {{ x }}",
    "caf\u00e9 {{ \\n }}", "plain", "",
]


def _render_all(obj):
    return templating.substitute(
        obj, templating.build_context({"core": dict(CORE)}))


@pytest.mark.parametrize("text", LITERALS)
def test_escaped_text_renders_back_unchanged(text):
    escaped = templating.escape_literals({text: [text, {"k": text}], "n": 1})
    assert _render_all(escaped) == {text: [text, {"k": text}], "n": 1}


def test_escape_round_trip_random_text():
    rng = random.Random(1)
    parts = ["{", "}", "%", "#", "-", "+", "raw", "endraw", " ", "'", '"', "\\",
             "\r", "\n", "arch", "|"]
    for _ in range(3000):
        text = "".join(rng.choices(parts, k=rng.randint(1, 14)))
        assert _render_all(templating.escape_literals(text)) == text


def test_template_strings_stay_templates_and_become_plain_str():
    out = templating.escape_literals({"p": templating.Template("/x/{{ arch_dir }}/*")})
    assert out == {"p": "/x/{{ arch_dir }}/*"} and type(out["p"]) is str
    assert _render_all(out) == {"p": "/x/armel/*"}


def _generate(tmp_path, plugin):
    """Write ``plugin``'s patch with the real runner; return the project."""
    ctx = make_ctx(tmp_path)
    runner = InitPluginRunner([plugin], ctx, manager=fresh_manager(), jobs=1)
    runner.render_patches(runner.run())
    (tmp_path / "config.yaml").write_text(yaml.safe_dump({
        "core": {"arch": "armel", "version": 2}, "static_files": {},
        "patches": [f"static_patches/{plugin.patch_name}.yaml"],
    }))
    return tmp_path


def _load(proj):
    return pc.load_config(str(proj), str(proj / "config.yaml"), validate=False,
                          resolved_kernel="/k/kernels/6.13/vmlinux")


def test_any_plugins_patch_loads_back_unchanged(tmp_path):
    class Custom(InitPlugin):
        patch_name = "vendor.custom"

        def patch(self, ctx):
            return {
                "nvram": {f"k{i}": t for i, t in enumerate(LITERALS)}
                | {"{{ key }}": "v"},
                "static_files": {
                    "/etc/{{ name }}": {"type": "inline_file", "mode": 0o644,
                                        "contents": "a\r\n{% x %}\n"},
                    "/lib/x": {"type": "host_file", "mode": 0o755,
                               "host_path": Template("/s/{{ arch_dir }}/x")},
                },
            }

    config = _load(_generate(tmp_path, Custom))
    assert config["nvram"] == {f"k{i}": t for i, t in enumerate(LITERALS)} | {"{{ key }}": "v"}
    assert config["static_files"]["/etc/{{ name }}"]["contents"] == "a\r\n{% x %}\n"
    assert config["static_files"]["/lib/x"]["host_path"] == "/s/armel/x"


def test_version_auto_fix_keeps_literal_text(tmp_path, monkeypatch):
    """The auto-fix writes the rendered config back; it must load the same."""
    monkeypatch.setattr(pc.click, "confirm", lambda *a, **k: True)
    path = tmp_path / "config.yaml"
    raw = {"core": {"arch": "armel", "version": "1.0.0"}, "nvram": {"k": "{{ x }}"}}
    config = pc.structure.Main(**{
        **raw, "env": {}, "pseudofiles": {}, "lib_inject": {"aliases": {}}, "static_files": {},
        "plugins": {}, "netdevs": [], "uboot_env": {}, "blocked_signals": [],
    }).model_dump()
    path.write_text("{}\n")
    with pytest.raises(SystemExit):
        pc._validate_config_version(config, str(path))
    assert _load(tmp_path)["nvram"] == {"k": "{{ x }}"}


def test_strings_that_look_like_numbers_stay_strings(tmp_path):
    values = {k: k for k in ("1e5", "0o17", "012", "0x1f", "1_000", "yes", "null",
                             "true", "~", "1.5", "12:30:45")}

    class Custom(InitPlugin):
        patch_name = "vendor.custom"

        def patch(self, ctx):
            return {"nvram": values}

    assert _load(_generate(tmp_path, Custom))["nvram"] == values


def test_unwritable_patch_does_not_stop_the_others(tmp_path):
    class Bad(InitPlugin):
        patch_name = "a.bad"

        def patch(self, ctx):
            return {"nvram": {"k": object()}}

    class Good(InitPlugin):
        patch_name = "b.good"

        def patch(self, ctx):
            return {"nvram": {"k": "v"}}

    ctx = make_ctx(tmp_path)
    runner = InitPluginRunner([Bad, Good], ctx, manager=fresh_manager(), jobs=1)
    outcome = runner.render_patches(runner.run())
    assert outcome["written"] == ["b.good"]
    assert not (ctx.patch_dir / "a.bad.yaml").exists()
    assert runner.manifest["Bad"]["status"] == "failed"
