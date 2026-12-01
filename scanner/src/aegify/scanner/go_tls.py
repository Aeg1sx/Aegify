"""Recognize inline crypto/tls configurations at standard Go client APIs."""

from collections.abc import Iterator, Sequence

from tree_sitter import Node

from aegify.models import GoClientTLSOption, ImportInfo


def _text(node: Node, field: str) -> bytes:
    child = node.child_by_field_name(field)
    return (child.text or b"") if child is not None else b""


def _walk(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def package_declares_true(root: Node) -> bool:
    for declaration in root.named_children:
        if declaration.type in {
            "function_declaration",
            "type_declaration",
            "var_declaration",
            "const_declaration",
        }:
            if _text(declaration, "name") == b"true":
                return True
            for spec in declaration.named_children:
                if spec.type in {"const_spec", "var_spec", "type_spec", "type_alias"} and any(
                    name.text == b"true" for name in spec.children_by_field_name("name")
                ):
                    return True
    return False


def _local_true(node: Node) -> bool:
    if node.type in {
        "parameter_declaration",
        "variadic_parameter_declaration",
        "var_spec",
        "const_spec",
        "type_spec",
        "type_alias",
    }:
        return any(name.text == b"true" for name in node.children_by_field_name("name"))
    if node.type in {"short_var_declaration", "range_clause", "receive_statement"}:
        left = node.child_by_field_name("left")
        return bool(left and any(child.text == b"true" for child in left.named_children))
    return False


def _qualified(node: Node | None, packages: dict[bytes, str], member: bytes) -> str:
    if node is None or node.type != "qualified_type" or _text(node, "name") != member:
        return ""
    return packages.get(_text(node, "package"), "")


def _client(config: Node, packages: dict[bytes, str]) -> str:
    address = config.parent
    if address is None or address.type != "unary_expression" or _text(address, "operator") != b"&":
        return ""
    parent = address.parent
    if parent is None:
        return ""
    if parent.type == "argument_list":
        call = parent.parent
        function = call.child_by_field_name("function") if call else None
        if not function or packages.get(_text(function, "operand")) != "crypto/tls":
            return ""
        name = _text(function, "field")
        arity = {b"Client": 2, b"Dial": 3, b"DialWithDialer": 4}.get(name)
        args = [arg for arg in parent.named_children if arg.type != "comment"]
        if arity and len(args) == arity and args[-1] == address:
            return "crypto/tls." + name.decode("ascii")
    if parent.type == "literal_element":
        field = parent.parent
        if field and field.type == "keyed_element" and _text(field, "key") == b"TLSClientConfig":
            body = field.parent
            transport = body.parent if body else None
            if (
                transport
                and _qualified(transport.child_by_field_name("type"), packages, b"Transport")
                == "net/http"
            ):
                return "net/http.Transport.TLSClientConfig"
    return ""


def client_options(root: Node, imports: Sequence[ImportInfo]) -> list[GoClientTLSOption]:
    packages = {
        (info.alias or info.module.rsplit("/", 1)[-1]).encode(): info.module
        for info in imports
        if info.module in {"net/http", "crypto/tls"} and info.alias not in {".", "_"}
    }
    if "crypto/tls" not in packages.values() or root.has_error:
        return []
    facts = []
    for node in _walk(root):
        if _local_true(node):
            return []
        if (
            node.type != "composite_literal"
            or _qualified(node.child_by_field_name("type"), packages, b"Config") != "crypto/tls"
        ):
            continue
        body = node.child_by_field_name("body")
        if body is None:
            continue
        fields = {
            _text(field, "key"): field
            for field in body.named_children
            if field.type == "keyed_element"
        }
        option = fields.get(b"InsecureSkipVerify")
        if (
            option is None
            or _text(option, "value") != b"true"
            or any(name in fields for name in (b"VerifyConnection", b"VerifyPeerCertificate"))
        ):
            continue
        if client := _client(node, packages):
            facts.append(GoClientTLSOption(client=client, line=option.start_point.row + 1))
    return facts
