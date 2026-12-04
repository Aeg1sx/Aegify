"""Static SQL-text evidence at typed JDBC calls, bounded to one Java method."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from tree_sitter import Node

from aegify.models import FileAST, QueryExpression
from aegify.scanner.java_types import known_types

CONNECTION_METHODS = frozenset({"prepareStatement", "prepareCall"})
STATEMENT_METHODS = frozenset(
    {"execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch"}
)
JDBC_METHODS = CONNECTION_METHODS | STATEMENT_METHODS
_MODELED = JDBC_METHODS | {"addValue"}
_REQUESTS = {"javax.servlet.http.HttpServletRequest", "jakarta.servlet.http.HttpServletRequest"}
_INPUTS = {
    "getParameter": 1,
    "getHeader": 1,
    "getQueryString": 0,
    "getPathInfo": 0,
    "getRequestURI": 0,
}
_METHODS = {"method_declaration", "constructor_declaration"}
_BOUNDARIES = _METHODS | {"lambda_expression", "class_body", "enum_body", "interface_body"}
_SCOPES = {
    "block",
    "constructor_body",
    "for_statement",
    "enhanced_for_statement",
    "try_with_resources_statement",
    "switch_block",
}
_SQL = re.compile(rb"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH|MERGE|CALL)\b", re.I)
_MAX_NODES = 100_000
_MAX_EXPRESSION = 128


def _text(node: Node | None) -> str:
    if node is None or node.end_byte - node.start_byte > 256:
        return ""
    return (node.text or b"").decode(errors="replace")


def _operand(node: Node, field: str) -> str:
    return _text(node.child_by_field_name(field))


def _null_default(write: Node, name: str) -> bool:
    """A literal default on the null path preserves non-null input on the other path."""
    right = write.child_by_field_name("right")
    stmt = write.parent
    if (
        right is None
        or right.type != "string_literal"
        or _operand(write, "operator") != "="
        or stmt is None
        or stmt.type != "expression_statement"
    ):
        return False
    parent = stmt.parent
    if parent is not None and parent.type == "block" and parent.named_child_count == 1:
        stmt, parent = parent, parent.parent
    if (
        parent is None
        or parent.type != "if_statement"
        or parent.child_by_field_name("consequence") != stmt
        or parent.child_by_field_name("alternative") is not None
    ):
        return False
    test = parent.child_by_field_name("condition")
    if test is None or test.named_child_count != 1:
        return False
    check = test.named_child(0)
    return (
        check is not None
        and check.type == "binary_expression"
        and _operand(check, "operator") == "=="
        and {_operand(check, "left"), _operand(check, "right")} == {name, "null"}
    )


@dataclass(frozen=True)
class _Binding:
    declared: Node
    type_name: str
    value: Node | None
    scope: Node
    parameter: bool


@dataclass(frozen=True)
class _Value:
    sql: bool = False
    origins: frozenset[int] = frozenset()
    constructions: frozenset[str] = frozenset()
    parameters: frozenset[str] = frozenset()


def _literal_fields(body: Node, types: dict[str, str]) -> dict[str, Node]:
    fields = {}
    for field in body.named_children:
        if (
            field.type != "field_declaration"
            or types.get(_operand(field, "type")) != "java.lang.String"
        ):
            continue
        modifiers = next(
            (child for child in field.named_children if child.type == "modifiers"), None
        )
        if modifiers is None or not {"private", "static", "final"} <= {
            child.type for child in modifiers.children
        }:
            continue
        for decl in field.named_children:
            value = decl.child_by_field_name("value")
            name = _operand(decl, "name")
            if name and value is not None and value.type == "string_literal":
                fields[name] = value
    return fields


def _guarded_read(write: Node, body: Node | None) -> bool:
    """Recognize a single assignment guarded by a null check on the same servlet read."""
    right = write.child_by_field_name("right")
    stmt = write.parent
    if (
        right is None
        or right.type != "method_invocation"
        or _operand(right, "name") not in _INPUTS
        or stmt is None
    ):
        return False
    branch = stmt.parent
    if branch is not None and branch.type == "block" and branch.named_child_count == 1:
        stmt, branch = branch, branch.parent
    if (
        branch is None
        or branch.type != "if_statement"
        or branch.parent != body
        or branch.child_by_field_name("consequence") != stmt
        or branch.child_by_field_name("alternative") is not None
    ):
        return False
    cond = branch.child_by_field_name("condition")
    check = cond.named_child(0) if cond is not None else None
    if check is None or check.type != "binary_expression" or _operand(check, "operator") != "!=":
        return False
    read = _text(right)
    return bool(read) and {_operand(check, "left"), _operand(check, "right")} == {read, "null"}


class _Method:
    def __init__(self, node: Node, types: dict[str, str], fields: dict[str, Node]) -> None:
        self.fields = fields
        self.types = types
        self.writes: dict[str, list[tuple[Node, bool]]] = defaultdict(list)
        body = node.child_by_field_name("body")
        self.bindings: dict[str, list[_Binding]] = defaultdict(list)
        self.changed: set[str] = set()
        self.calls: list[Node] = []
        self.limited = False
        pending = [(child, node) for child in node.named_children]
        steps = 0
        while pending:
            current, scope = pending.pop()
            steps += 1
            if steps > _MAX_NODES:
                self.limited = True
                return
            if current.type in _BOUNDARIES:
                continue
            if current.type in _SCOPES:
                scope = current
            if current.type in {"variable_declarator", "formal_parameter", "resource"}:
                owner = current.parent if current.type == "variable_declarator" else current
                if owner is not None:
                    name = _operand(current, "name")
                    spelling = _operand(owner, "type")
                    typ = "var" if spelling == "var" else types.get(spelling, "")
                    if owner.child_by_field_name("dimensions") or current.child_by_field_name(
                        "dimensions"
                    ):
                        typ = ""
                    self.bindings[name].append(
                        _Binding(
                            current,
                            typ,
                            current.child_by_field_name("value"),
                            scope,
                            current.type == "formal_parameter",
                        )
                    )
            elif current.type in {
                "catch_formal_parameter",
                "enhanced_for_statement",
                "type_pattern",
                "instanceof_expression",
            }:
                self.changed.add(_operand(current, "name"))
            elif current.type == "assignment_expression":
                self.record_write(current, body)
            elif current.type == "update_expression":
                self.changed.add(_text(current.named_child(0)))
            elif current.type == "method_invocation" and _operand(current, "name") in _MODELED:
                self.calls.append(current)
            pending.extend((child, scope) for child in current.named_children)

    def record_write(self, write: Node, body: Node | None) -> None:
        name = _operand(write, "left")
        if _null_default(write, name):
            return
        stmt = write.parent
        if (
            stmt is not None
            and stmt.type == "expression_statement"
            and _operand(write, "operator") == "="
        ):
            guarded = _guarded_read(write, body)
            if stmt.parent == body or guarded:
                self.writes[name].append((write, guarded))
                return
        self.changed.add(name)

    def binding(self, ref: Node | None, *, allow_writes: bool = False) -> _Binding | None:
        if ref is None or ref.type != "identifier":
            return None
        name = _text(ref)
        bindings = self.bindings.get(name)
        if (
            not name
            or not bindings
            or len(bindings) != 1
            or name in self.changed
            or (name in self.writes and not allow_writes)
        ):
            return None
        binding = bindings[0]
        if (
            binding.declared.end_byte <= ref.start_byte
            and binding.scope.start_byte <= ref.start_byte < binding.scope.end_byte
        ):
            return binding
        return None

    def value(self, node: Node | None, budget: list[int]) -> _Value:
        budget[0] -= 1
        if budget[0] < 0 or node is None:
            return _Value()
        if node.type == "string_literal":
            return _Value(
                sql=node.end_byte - node.start_byte <= 4096 and bool(_SQL.search(node.text or b""))
            )
        if node.type == "identifier":
            binding = self.binding(node, allow_writes=True)
            if binding is None or binding.type_name != "java.lang.String":
                return _Value()
            writes = self.writes.get(_text(node), [])
            budget[0] -= len(writes)
            if budget[0] < 0:
                return _Value()
            preceding = [
                (w, g)
                for w, g in writes
                if binding.declared.end_byte <= w.start_byte and w.end_byte <= node.start_byte
            ]
            if preceding:
                last, guarded = max(preceding, key=lambda pair: pair[0].start_byte)
                if guarded and (
                    len(preceding) != 1
                    or binding.value is None
                    or binding.value.type != "string_literal"
                ):
                    return _Value()
                return self.value(last.child_by_field_name("right"), budget)
            if binding.parameter:
                return _Value(
                    origins=frozenset({binding.declared.start_point[0] + 1}),
                    parameters=frozenset({_text(node)}),
                )
            return self.value(binding.value, budget)
        if node.type == "parenthesized_expression":
            return self.value(node.named_child(0), budget)
        if node.type == "binary_expression" and _operand(node, "operator") == "+":
            left = self.value(node.child_by_field_name("left"), budget)
            right = self.value(node.child_by_field_name("right"), budget)
            return _Value(
                left.sql or right.sql,
                left.origins | right.origins,
                left.constructions | right.constructions | {"concatenation"},
                left.parameters | right.parameters,
            )
        if node.type == "method_invocation":
            binding = self.binding(node.child_by_field_name("object"))
            args = node.child_by_field_name("arguments")
            name = _operand(node, "name")
            receiver = node.child_by_field_name("object")
            if args is not None and name == "formatted":
                return self.formatted(receiver, args, budget)
            if (
                args is not None
                and name == "decode"
                and args.named_child_count == 2
                and self.types.get(_text(receiver)) == "java.net.URLDecoder"
                and _text(receiver).split(".")[0] not in self.bindings
            ):
                decoded = self.value(args.named_child(0), budget)
                return _Value(origins=decoded.origins, parameters=decoded.parameters)
            if (
                binding
                and binding.type_name in _REQUESTS
                and args is not None
                and _INPUTS.get(_operand(node, "name")) == args.named_child_count
            ):
                return _Value(origins=frozenset({node.start_point[0] + 1}))
        return _Value()

    def formatted(self, receiver: Node | None, args: Node, budget: list[int]) -> _Value:
        if receiver is None:
            return _Value()
        template: Node | None = receiver
        if receiver.type == "identifier":
            name = _text(receiver)
            if name in self.bindings or name in self.changed or name in self.writes:
                binding = self.binding(receiver)
                template = (
                    binding.value if binding and binding.type_name == "java.lang.String" else None
                )
            else:
                template = self.fields.get(name)
        if (
            template is None
            or template.type != "string_literal"
            or template.end_byte - template.start_byte > 4096
        ):
            return _Value()
        raw = template.text or b""
        if b"\\" in raw or not _SQL.search(raw):
            return _Value()
        # The supported Formatter subset consumes arguments sequentially. An escaped
        # percent and a newline consume none. Reject every other conversion.
        conversions = re.findall(rb"%(?:.|$)", raw, re.DOTALL)
        if not conversions or any(c not in {b"%s", b"%%", b"%n"} for c in conversions):
            return _Value()
        consumed = conversions.count(b"%s")
        if args.named_child_count > _MAX_EXPRESSION:
            budget[0] = -1
            return _Value()
        values = [c for c in args.named_children if c.type not in {"line_comment", "block_comment"}]
        if not consumed or consumed > len(values):
            return _Value()
        substitutions = [self.value(arg, budget) for arg in values[:consumed]]
        return _Value(
            True,
            frozenset().union(*(v.origins for v in substitutions)),
            frozenset({"format_call"}),
            frozenset().union(*(v.parameters for v in substitutions)),
        )

    def receiver_type(self, node: Node | None, depth: int = 0) -> str:
        if node is None or depth >= 6:
            return ""
        if node.type == "method_invocation":
            receiver = self.receiver_type(node.child_by_field_name("object"), depth + 1)
            name = _operand(node, "name")
            if receiver == "javax.sql.DataSource" and name == "getConnection":
                return "java.sql.Connection"
            if receiver == "java.sql.Connection" and name == "createStatement":
                return "java.sql.Statement"
        binding = self.binding(node)
        if binding:
            if binding.type_name == "var":
                return self.receiver_type(binding.value, depth + 1)
            return binding.type_name
        return ""

    def bound_parameters(self, call: Node) -> list[str]:
        decl = call.parent
        if (
            decl is None
            or decl.type != "variable_declarator"
            or decl.child_by_field_name("value") != call
        ):
            return []
        statement = decl.parent
        if (
            statement is None
            or self.types.get(_operand(statement, "type")) != "java.sql.PreparedStatement"
        ):
            return []
        names: set[str] = set()
        stmt = statement.next_named_sibling
        for _ in range(32):
            if stmt is None or stmt.type != "expression_statement":
                break
            setter = stmt.named_child(0)
            if (
                setter is None
                or setter.type != "method_invocation"
                or _operand(setter, "name") not in {"setString", "setObject", "setInt", "setLong"}
            ):
                break
            handle = self.binding(setter.child_by_field_name("object"))
            args = setter.child_by_field_name("arguments")
            if (
                not handle
                or handle.declared != decl
                or args is None
                or args.named_child_count != 2
                or args.named_children[0].type != "decimal_integer_literal"
            ):
                break
            value = args.named_children[1]
            binding = self.binding(value)
            if binding and binding.parameter:
                names.add(_text(value))
            stmt = stmt.next_named_sibling
        return sorted(names)

    def fieldless_value(self, call: Node) -> QueryExpression | None:
        owner = _operand(call, "object")
        args = call.child_by_field_name("arguments")
        if (
            self.types.get(owner) != "org.apache.ofbiz.entity.condition.EntityConditionUtils"
            or owner.split(".")[0] in self.bindings
            or args is None
            or args.named_child_count != 4
        ):
            return None
        buffer, field, value, _ = args.named_children
        binding = self.binding(value)
        if binding:
            declared = (
                binding.declared.parent
                if binding.declared.type == "variable_declarator"
                else binding.declared
            )
            if binding.type_name in {
                "java.lang.String",
                "java.lang.Integer",
                "java.lang.Long",
                "java.lang.Float",
                "java.lang.Double",
            } or (
                declared
                and _operand(declared, "type")
                in {"byte", "short", "int", "long", "float", "double"}
            ):
                return None
            if binding.value is not None and binding.value.type in {
                "string_literal",
                "decimal_integer_literal",
            }:
                return None
        if (
            self.receiver_type(buffer) != "java.lang.StringBuilder"
            or field.type != "null_literal"
            or value.type not in {"identifier", "field_access"}
        ):
            return None
        return QueryExpression(
            state="constructed",
            has_sql=True,
            selection="ofbiz_fieldless_value",
            constructions=["fieldless SQL value rendering"],
            origin_lines=[value.start_point[0] + 1],
        )

    def selects_jdbc_text(self, call: Node) -> bool:
        receiver = self.receiver_type(call.child_by_field_name("object"))
        expected = (
            "java.sql.Connection"
            if _operand(call, "name") in CONNECTION_METHODS
            else "java.sql.Statement"
        )
        args = call.child_by_field_name("arguments")
        return (
            _operand(call, "name") in JDBC_METHODS
            and receiver == expected
            and args is not None
            and bool(args.named_child_count)
        )

    def direct_sql_parameter(self, call: Node) -> bool:
        if not self.selects_jdbc_text(call):
            return False
        arguments = call.child_by_field_name("arguments")
        assert arguments is not None
        argument = next(
            (
                node
                for node in arguments.named_children
                if node.type not in {"line_comment", "block_comment"}
            ),
            None,
        )
        binding = self.binding(argument)
        return bool(binding and binding.parameter and binding.type_name == "java.lang.String")

    def query(self, call: Node) -> QueryExpression | None:
        if _operand(call, "name") == "addValue":
            return self.fieldless_value(call)
        args = call.child_by_field_name("arguments")
        if not self.selects_jdbc_text(call) or args is None:
            return None
        first = next(
            (
                arg
                for arg in args.named_children
                if arg.type not in {"line_comment", "block_comment"}
            ),
            None,
        )
        if first is None:
            return None
        budget = [_MAX_EXPRESSION]
        value = self.value(first, budget)
        if budget[0] < 0:
            return QueryExpression(uncertainties=["expression_limit"])
        if value.sql and value.origins and value.constructions:
            return QueryExpression(
                state="constructed",
                has_sql=True,
                selection="first_positional",
                constructions=sorted(value.constructions),
                origin_lines=sorted(value.origins),
                text_parameters=sorted(value.parameters),
                bound_parameters=self.bound_parameters(call),
            )
        return None


def annotate(ast: FileAST, root: Node) -> None:
    sites = {
        (call.line, call.column, call.callee): call for call in ast.calls if call.callee in _MODELED
    }
    if not sites or root.has_error:
        return
    types = known_types(root, ast.imports)
    fields_by_class: dict[Node, dict[str, Node]] = {}
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type in _METHODS:
            owner = node.parent
            if owner is not None and owner not in fields_by_class:
                fields_by_class[owner] = _literal_fields(owner, types)
            method = _Method(
                node, types, fields_by_class.get(owner, {}) if owner is not None else {}
            )
            if method.limited:
                ast.query_expression_limit_count += 1
            else:
                for call in method.calls:
                    site = sites.get(
                        (call.start_point[0] + 1, call.start_point[1], _operand(call, "name"))
                    )
                    if site is not None:
                        facts = method.query(call)
                        site.query_expression = facts
                        # Generic Java dataflow conservatively joins branches and opaque calls.
                        # Only promote modeled SQL-text origins or an unchanged SQL parameter.
                        site.jdbc_sql_argument = method.direct_sql_parameter(call) or bool(
                            facts
                            and facts.state == "constructed"
                            and facts.selection == "first_positional"
                        )
                        if (
                            site.query_expression
                            and "expression_limit" in site.query_expression.uncertainties
                        ):
                            ast.query_expression_limit_count += 1
        pending.extend(node.named_children)
