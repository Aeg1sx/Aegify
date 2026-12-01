"""Disambiguate a credential's cookie name from its value in JS call arguments."""

from __future__ import annotations

import re

from tree_sitter import Node

from aegify.models import Language

_COOKIE = re.compile(r"\bcookie\b", re.I)
_CREDENTIAL = re.compile(r"(?:password|passwd|secret|api_key|apikey|token|private_key)$", re.I)
_LABEL = re.compile(rb"(?:password|passwd|secret|api_key|apikey|token|private_key)\s*=", re.I)
_UNKNOWN = "\0"


def _cookie_text(node: Node, source: bytes, masked: bytearray, depth: int = 0) -> str:
    if depth >= 24:
        return _UNKNOWN
    if node.type in {"parenthesized_expression", "as_expression", "satisfies_expression"}:
        return _cookie_text(node.named_children[0], source, masked, depth + 1)
    if node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if op and op.type == "+" and left and right:
            return _cookie_text(left, source, masked, depth + 1) + _cookie_text(
                right, source, masked, depth + 1
            )
    if node.type not in {"string", "template_string"}:
        return _UNKNOWN
    # A lexical assignment matcher can misread the closing quote as the opening
    # quote of a value. Only mask the '=' at the very end of a literal cookie
    # name. Independent assignments in the same call still see the original text.
    if node.type == "string":
        for marker in _LABEL.finditer(source, node.start_byte + 1, node.end_byte - 1):
            if marker.end() == node.end_byte - 1:
                masked[marker.end() - 1] = ord(":")
    return "".join(
        source[part.start_byte : part.end_byte].decode()
        if part.type == "string_fragment"
        else _UNKNOWN
        for part in node.named_children
    )


def matches_cookie_credentials(
    arguments: list[str], args_text: str, language: Language, callee: str, lexical: re.Pattern[str]
) -> bool:
    ordinary = bool(lexical.search(args_text))
    if language not in {Language.JAVASCRIPT, Language.TYPESCRIPT} or len(args_text) > 32_768:
        return ordinary
    if not _COOKIE.search(args_text):
        return ordinary
    source = ("_(" + ", ".join(arguments) + ")").encode()
    if not _LABEL.search(source):
        return ordinary
    # Only ambiguous cookie calls enter this bounded parse. Calls without a cookie
    # or credential-name assignment, and other languages, retain the lexical rule.
    from aegify.scanner.ast_parser import _get_parser

    parsed = _get_parser(language).parse(source).root_node
    if parsed.has_error:
        return ordinary
    masked = bytearray(source)
    pending = [parsed]
    while pending:
        entry = pending.pop()
        pending.extend(entry.named_children)
        value = None
        if entry.type == "pair":
            key = entry.child_by_field_name("key")
            if key and source[key.start_byte : key.end_byte].lower() in {
                b"cookie",
                b'"cookie"',
                b"'cookie'",
            }:
                value = entry.child_by_field_name("value")
        elif entry.type == "arguments" and entry.parent and entry.parent.start_byte == 0:
            args = entry.named_children
            if callee.lower() in {"set", "append", "setheader"} and len(args) == 2:
                if source[args[0].start_byte : args[0].end_byte].lower() in {
                    b'"cookie"',
                    b"'cookie'",
                }:
                    value = args[1]
        if value is not None:
            for field in _cookie_text(value, source, masked).split(";"):
                name, sep, item = field.strip().partition("=")
                if (
                    sep
                    and _CREDENTIAL.search(name)
                    and _UNKNOWN not in item
                    and len(item.strip()) >= 4
                ):
                    return True
    return ordinary if masked == source else bool(lexical.search(masked[2:-1].decode()))
