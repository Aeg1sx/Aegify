"""Identify JavaScript/TypeScript session mutations for advisory race review."""

import re

from tree_sitter import Node

from aegify.scanner.javascript_functions import CALLABLES

_CONCURRENT = re.compile(rb"async|await|concurrent|parallel|thread|worker", re.IGNORECASE)
_MUTATORS = {
    b"set",
    b"setAttribute",
    b"put",
    b"update",
    b"delete",
    b"remove",
    b"removeAttribute",
    b"clear",
    b"destroy",
    b"regenerate",
    b"save",
    b"touch",
    b"push",
    b"pop",
    b"shift",
    b"unshift",
    b"splice",
    b"add",
}
_ACCESS = {"member_expression", "subscript_expression"}


def _key(access: Node) -> bytes:
    prop = access.child_by_field_name("property") or access.child_by_field_name("index")
    if prop is not None:
        if prop.type == "property_identifier":
            return prop.text or b""
        if prop.type == "string":
            return (prop.text or b"")[1:-1]
    return b""


def _session_access(node: Node | None) -> bool:
    while node is not None:
        if node.type in {"parenthesized_expression", "as_expression", "non_null_expression"}:
            node = node.named_child(0)
            continue
        if node.type not in _ACCESS:
            break
        if _key(node) == b"session":
            return True
        node = node.child_by_field_name("object")
    if node is None:
        return False
    if node.type == "identifier":
        return node.text in {b"session", b"httpSession"}
    if node.type == "call_expression":
        callee = node.child_by_field_name("function")
        return callee is not None and (
            callee.text == b"getSession" or _key(callee) == b"getSession"
        )
    return False


def _mutation(node: Node) -> bool:
    if node.type in {"assignment_expression", "augmented_assignment_expression"}:
        target = node.child_by_field_name("left")
    elif node.type == "update_expression":
        target = node.child_by_field_name("argument")
    elif node.type == "unary_expression" and node.children[0].type == "delete":
        target = node.child_by_field_name("argument")
    elif node.type == "call_expression":
        callee = node.child_by_field_name("function")
        return bool(
            callee
            and callee.type in _ACCESS
            and _key(callee) in _MUTATORS
            and _session_access(callee.child_by_field_name("object"))
        )
    else:
        return False
    return bool(target and target.type in _ACCESS and _session_access(target))


def concurrent_writes(root: Node, source: bytes) -> list[tuple[int, str]]:
    if b"session" not in source.lower() or not _CONCURRENT.search(source):
        return []
    pending = [(root, root)]
    concurrent: set[Node] = set()
    writes: dict[Node, set[int]] = {}
    while pending:
        node, owner = pending.pop()
        if node.type in CALLABLES:
            owner = node
            if any(child.type == "async" for child in node.children):
                concurrent.add(owner)
        if node.type == "await_expression" or (
            node.type in {"identifier", "property_identifier"}
            and _CONCURRENT.search(node.text or b"")
        ):
            concurrent.add(owner)
        if _mutation(node):
            writes.setdefault(owner, set()).add(node.start_point.row + 1)
        pending.extend((child, owner) for child in node.named_children)
    matched = sorted({line for owner in concurrent for line in writes.get(owner, ())})
    if not matched:
        return []
    lines = source.split(b"\n")
    return [(line, lines[line - 1][:1000].decode(errors="replace")) for line in matched]
