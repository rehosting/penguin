"""
Config templates are limited to reading the values Penguin passes in, and text
that is not meant as a template comes back unchanged.
"""

import pytest

from penguin.penguin_config import templating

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
