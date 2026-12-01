"""AEG-SEC-001 distinguishes literal cookie values from their names."""

from pathlib import Path

import networkx as nx
import pytest

from aegify.models import Language
from aegify.rules.cookie_credentials import matches_cookie_credentials
from aegify.rules.yaml_rule import load_yaml_rules
from aegify.scanner.ast_parser import ASTParser

RULES = Path(__file__).resolve().parents[2] / "rules" / "hardcoded_secrets.yml"


@pytest.mark.parametrize("suffix", ["js", "ts"])
def test_cookie_arguments_keep_independent_literal_credentials(tmp_path, suffix):
    rule = load_yaml_rules(RULES)[0]
    source = tmp_path / f"client.{suffix}"
    cases = [
        ('send({headers: {Cookie: "authjs.session-token=" + cookies[user]}})', False),
        ('send({Cookie: "TOKEN=" + cookies[user], label: "ordinary"})', False),
        ('send({Cookie: "theme=light; session-token=" + value, label: "ordinary"})', False),
        ('send({Cookie: `session-token=${value}`, label: "ordinary"})', False),
        ('headers.set("Cookie", "session-token=" + value)', False),
        ('send({Cookie: "session-token=fixed-demo-value"})', True),
        ('headers.set("Cookie", "session-token=" + "fixed-demo-value")', True),
        ('send({Cookie: "session-token=" + value, next: secret = "fixed-demo-value"})', True),
        ('send({Cookie: "session-token=" + value + "; api_key=fixed-demo-value"})', True),
        ('send({Cookie: "theme=light; session-token=fixed-demo-value"})', True),
        ('send(token = "+fixture")', True),
    ]
    for call, applies in cases:
        source.write_text(f"function handler(user, value) {{\n  {call};\n}}\n")
        parsed = ASTParser().parse_file(source)
        hits = rule.evaluate([parsed], nx.DiGraph(), [])
        assert {finding.line_start for finding in hits} == ({2} if applies else set()), call


@pytest.mark.parametrize(
    ("suffix", "source"),
    [
        ("py", 'def handle():\n    connect(password="demo-fixed-value")\n'),
        ("go", "package p\nfunc f() { connect(\"password='demo-fixed-value'\") }"),
        ("java", "class C { void f(){ connect(\"password='demo-fixed-value'\"); } }"),
        ("js", "function f(){ connect(\"password='demo-fixed-value'\"); }"),
        ("ts", "function f(){ connect(\"password='demo-fixed-value'\"); }"),
    ],
)
def test_existing_credential_rules_still_match_each_supported_language(tmp_path, suffix, source):
    path = tmp_path / f"service.{suffix}"
    path.write_text(source)
    rule = load_yaml_rules(RULES)[0]
    assert rule.evaluate([ASTParser().parse_file(path)], nx.DiGraph(), [])


def test_ordinary_calls_do_not_reparse_arguments(monkeypatch):
    from aegify.scanner import ast_parser

    def unexpected(_language):
        raise AssertionError("ordinary arguments should not be reparsed")

    monkeypatch.setattr(ast_parser, "_get_parser", unexpected)
    pattern = load_yaml_rules(RULES)[0].spec.patterns[0]._args_match_re
    for arg in ('{name: "ordinary"}', 'secret="demo-fixed-value"', "{Cookie: value}"):
        actual = matches_cookie_credentials([arg], arg, Language.JAVASCRIPT, "send", pattern)
        assert actual == bool(pattern.search(arg))
