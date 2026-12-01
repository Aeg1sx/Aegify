"""Tests for the AST parser module."""

import hashlib
from pathlib import Path

import pytest

from aegify.models import Language
from aegify.scanner.ast_parser import ASTParser, detect_language

FIXTURES = Path(__file__).parent / "fixtures"


class TestDetectLanguage:
    def test_python(self):
        assert detect_language(Path("app.py")) == Language.PYTHON

    def test_javascript(self):
        assert detect_language(Path("app.js")) == Language.JAVASCRIPT
        assert detect_language(Path("app.jsx")) == Language.JAVASCRIPT
        assert detect_language(Path("app.mjs")) == Language.JAVASCRIPT
        assert detect_language(Path("app.cjs")) == Language.JAVASCRIPT

    def test_typescript(self):
        assert detect_language(Path("app.ts")) == Language.TYPESCRIPT
        assert detect_language(Path("app.tsx")) == Language.TYPESCRIPT
        assert detect_language(Path("app.mts")) == Language.TYPESCRIPT
        assert detect_language(Path("app.cts")) == Language.TYPESCRIPT

    def test_java(self):
        assert detect_language(Path("App.java")) == Language.JAVA

    def test_go(self):
        assert detect_language(Path("main.go")) == Language.GO

    def test_unsupported(self):
        assert detect_language(Path("style.css")) is None
        assert detect_language(Path("README.md")) is None


@pytest.mark.parametrize(
    ("name", "template"),
    [
        ("total.py", "def total(a):\n    return %s\n"),
        ("total.jsx", "export function total(a) { return <span>{%s}</span>; }"),
        ("total.tsx", "export function total(a: number) { return <span>{%s}</span>; }"),
        ("Total.java", "class Total { int total(int a) { return %s; } }"),
        ("total.go", "package check\nfunc total(a int) int { return %s }\n"),
        ("total.rs", "fn total(a: i32) -> i32 { %s }"),
        ("total.swift", "func total(_ a: Int) -> Int { return %s }"),
        ("Total.kt", "fun total(a: Int): Int = %s"),
    ],
)
def test_parse_long_expression_in_each_source_language(tmp_path, name, template):
    path = tmp_path / name
    path.write_text(template % " + ".join(["a"] * 1300))
    parsed = ASTParser().parse_file(path)
    assert parsed is not None and parsed.parse_error_count == 0
    assert [function.name for function in parsed.functions] == ["total"]


class TestASTParser:
    @pytest.fixture
    def parser(self):
        return ASTParser()

    def test_parse_vulnerable_python(self, parser):
        result = parser.parse_file(FIXTURES / "vulnerable_app.py")
        assert result is not None
        assert result.language == Language.PYTHON
        assert len(result.functions) > 0

        # Check that route handlers are found
        func_names = [f.name for f in result.functions]
        assert "get_user" in func_names
        assert "search" in func_names
        assert "ping" in func_names
        assert "render" in func_names

    def test_java_call_types_across_field_local_and_nested_methods(self, parser, tmp_path):
        path = tmp_path / "Service.java"
        path.write_text(
            """class Service {
    Catalog store;
    void route(Account input) {
        store.read(input);
        Archive store = new Archive();
        store.save(input);
        class Nested {
            void report(Receipt input) { audit(input); }
        }
        store.finish(input);
    }
    void next(Invoice input) { store.send(input); }
}
"""
        )
        ast = parser.parse_file(path)
        assert ast is not None
        assert [(c.callee, c.receiver_type, c.argument_types) for c in ast.calls] == [
            ("read", "Catalog", ["Account"]),
            ("save", "Archive", ["Account"]),
            ("audit", "", ["Receipt"]),
            ("finish", "Archive", ["Account"]),
            ("send", "Catalog", ["Invoice"]),
        ]

    def test_parse_safe_python(self, parser):
        result = parser.parse_file(FIXTURES / "safe_app.py")
        assert result is not None

        # Check that functions have decorators
        get_user = next(f for f in result.functions if f.name == "get_user")
        decorator_texts = " ".join(get_user.decorators)
        assert "auth_required" in decorator_texts or "route" in decorator_texts

    def test_parse_extracts_calls(self, parser):
        result = parser.parse_file(FIXTURES / "vulnerable_app.py")
        assert result is not None
        assert len(result.calls) > 0

        # Check that cursor.execute calls are found
        execute_calls = [c for c in result.calls if c.callee == "execute"]
        assert len(execute_calls) > 0

    def test_parse_extracts_imports(self, parser):
        result = parser.parse_file(FIXTURES / "vulnerable_app.py")
        assert result is not None
        assert len(result.imports) > 0

    def test_parse_nonexistent_file(self, parser):
        result = parser.parse_file(Path("/nonexistent/file.py"))
        assert result is None

    def test_parse_unsupported_file(self, parser):
        result = parser.parse_file(Path("style.css"))
        assert result is None

    def test_tsx_uses_jsx_grammar_and_keeps_calls(self, parser, tmp_path):
        path = tmp_path / "view.tsx"
        path.write_text('export function View() { return <main>{renderTitle("hello")}</main>; }')
        ast = parser.parse_file(path)
        assert ast.parser_grammar == "tsx"
        assert ast.parse_error_count == 0
        assert any(call.callee == "renderTitle" for call in ast.calls)

    def test_typescript_angle_assertions_remain_typescript(self, parser, tmp_path):
        path = tmp_path / "value.ts"
        path.write_text("export function value(input: unknown) { return <string>input; }")
        ast = parser.parse_file(path)
        assert ast.parser_grammar == "typescript"
        assert ast.parse_error_count == 0

    @pytest.mark.parametrize("suffix", [".ts", ".tsx"])
    def test_typed_tag_locations(self, parser, tmp_path, suffix):
        path = tmp_path / ("tags" + suffix)
        path.write_text(
            "export async function read() {\n"
            "  const rows = await library.records<{ café: string }[]>\n"
            "    `items ${label()}`;\n"
            "  const note = format<Row[]> /* captured */ `report`;\n"
            "  return [rows, note];\n"
            "}\n"
        )
        ast = parser.parse_file(path)
        assert ast is not None and ast.parse_error_count == 0
        assert {(call.callee, call.line) for call in ast.calls} >= {
            ("records", 2),
            ("label", 3),
            ("format", 4),
        }
        assert ast.source_digest == hashlib.sha256(path.read_bytes()).hexdigest()

    @pytest.mark.parametrize(
        "broken",
        [
            "const value = ;",
            "const value = tag<Row[> `x`;",
            "const value = tag<Row[]> `unfinished",
        ],
    )
    def test_typed_tag_keeps_syntax_errors(self, parser, tmp_path, broken):
        source = tmp_path / "tags.ts"
        source.write_text("function read() { return tag<{ name: string }[]>`ok`; }\n" + broken)
        ast = parser.parse_file(source)
        assert ast is not None and ast.parse_diagnostics
        assert all(gap.line_start == 2 for gap in ast.parse_diagnostics)
        assert any(call.callee == "tag" and call.line == 1 for call in ast.calls)

    def test_recovered_ast_records_error_location_and_source_digest(self, parser, tmp_path):
        path = tmp_path / "broken.py"
        path.write_text("value = 1\ndef broken(:\n    return value\n")
        ast = parser.parse_file(path)
        assert ast.parse_error_count > 0
        assert ast.parse_diagnostics[0].file_path == str(path)
        assert ast.parse_diagnostics[0].line_start == 2
        assert ast.source_digest == hashlib.sha256(path.read_bytes()).hexdigest()

    def test_invalid_encoding_is_an_explicit_diagnostic(self, parser, tmp_path):
        path = tmp_path / "encoding.py"
        path.write_bytes(b"# invalid byte: \xff\nvalue = 1\n")
        ast = parser.parse_file(path)
        assert ast.parse_error_count > 0
        assert any(item.kind == "invalid_encoding" for item in ast.parse_diagnostics)

    def test_collect_files_excludes_nested_dependency_environments(self, parser, tmp_path):
        source = tmp_path / "src" / "app.py"
        vendored = tmp_path / "service" / ".venv" / "lib" / "dependency.py"
        node_dependency = tmp_path / "web" / "node_modules" / "package" / "index.js"
        source.parent.mkdir(parents=True)
        vendored.parent.mkdir(parents=True)
        node_dependency.parent.mkdir(parents=True)
        source.write_text("print('app')\n")
        vendored.write_text("print('dependency')\n")
        node_dependency.write_text("export const dependency = true;\n")

        files = parser._collect_files(
            tmp_path,
            {"**/.venv/**", "**/node_modules/**"},
        )

        assert files == [source]
