"""JDBC query text, typed receivers and scoped string origins in static source."""

import networkx as nx
import pytest

from aegify.rules.sql_injection import SQLStringConcatRule
from aegify.scanner import java_sql
from aegify.scanner.ast_parser import ASTParser


def review(tmp_path, body, params="Connection c, Statement s, String input", extra=""):
    source = f"""import java.sql.Connection;
import java.sql.Statement;
import javax.sql.DataSource;
import jakarta.servlet.http.HttpServletRequest;
class Queries {{
    {extra}
    void run({params}) throws Exception {{
        {body}
    }}
}}
"""
    path = tmp_path / "Queries.java"
    path.write_text(source)
    ast = ASTParser().parse_file(path)
    assert ast is not None and ast.parse_error_count == 0
    findings = SQLStringConcatRule().evaluate([ast], nx.DiGraph(), [])
    return ast, findings


@pytest.mark.parametrize(
    "body",
    [
        'c.prepareStatement("SELECT ?" + input, 1);',
        'c.prepareCall("{call " + input + "}");',
        's.execute("UPDATE " + input, 1);',
        's.executeQuery("SELECT " + input);',
        's.executeUpdate("DELETE FROM " + input);',
        's.executeLargeUpdate("UPDATE " + input);',
        's.addBatch("INSERT INTO " + input);',
        'String sql = "SELECT " + input; String alias = (sql); s.execute(alias);',
        'try (Statement local = c.createStatement()) { local.executeQuery("SELECT " + input); }',
        'c.createStatement().executeQuery("SELECT " + input);',
    ],
)
def test_selects_first_sql_argument(tmp_path, body):
    ast, findings = review(tmp_path, body)
    assert len(findings) == 1
    facts = next(call.query_expression for call in ast.calls if call.query_expression)
    assert facts.state == "constructed"
    assert facts.selection == "first_positional"
    assert facts.origin_lines == [7]


def test_servlet_read_survives_null_default_and_partial_binding(tmp_path):
    ast, findings = review(
        tmp_path,
        """String name = req.getParameter("name");
        if (null == name) { name = ""; }
        String sql = "SELECT id FROM users WHERE status=? AND name='" + name + "'";
        var ps = c.prepareStatement(sql);
        ps.setString(1, "active");
        ps.execute();""",
        "java.sql.Connection c, HttpServletRequest req",
    )
    assert [finding.line_start for finding in findings] == [11]
    assert [
        (call.callee, call.query_expression.origin_lines)
        for call in ast.calls
        if call.query_expression
    ] == [("prepareStatement", [8])]


def test_datasource_factory_types_with_inferred_locals(tmp_path):
    _, findings = review(
        tmp_path,
        "var db = pool.getConnection(); var stmt = db.createStatement(); "
        'stmt.execute("SELECT " + input);',
        "DataSource pool, String input",
    )
    assert len(findings) == 1


@pytest.mark.parametrize(
    ("body", "params", "extra"),
    [
        (
            'var p = c.prepareStatement("SELECT id FROM t WHERE value=?"); '
            "p.setString(1,input); p.execute();",
            "Connection c, String input",
            "",
        ),
        (
            'c.prepareStatement("SELECT 1", new String[]{"SELECT " + input});',
            "Connection c, String input",
            "",
        ),
        (
            's.execute("SELECT " + ("x".equals(input) ? "x" : "y"));',
            "Statement s, String input",
            "",
        ),
        (
            'String q = "SELECT "+input; q = "SELECT 1"; s.execute(q);',
            "Statement s, String input",
            "",
        ),
        (
            'String q = "x"; if (input != null) q = "fixed"; s.execute("SELECT " + q);',
            "Statement s, String input",
            "",
        ),
        (
            's.execute("SELECT " + sanitize(input));',
            "Statement s, String input",
            "String sanitize(String s) { return s; }",
        ),
        (
            's.execute("SELECT " + req.getParameter("name"));',
            "Statement s, FakeRequest req",
            "interface FakeRequest { String getParameter(String s); }",
        ),
        (
            's.execute("SELECT " + input);',
            "Local s, String input",
            "interface Local { void execute(String q); }",
        ),
        (
            's.execute("SELECT " + input);',
            "Statement s, String input",
            "interface Statement { void execute(String q); }",
        ),
        ('s.execute("SELECT " + input);', "Statement s, String input", "class String {}"),
        (
            '{ String q="SELECT "+input; } s.execute(q);',
            "Statement s, String input",
            'String q = "SELECT 1";',
        ),
        ('s.execute("SELECT " + input.length());', "Statement s, String input", ""),
        (
            'Runnable f = () -> s.execute("SELECT " + input);',
            "Local s, String input",
            "interface Local { void execute(String q); }",
        ),
        (
            'var s = factory.createStatement(); s.execute("SELECT " + input);',
            "Factory factory, String input",
            "interface Factory { Statement createStatement(); }",
        ),
    ],
)
def test_bound_unknown_and_fixed_values(tmp_path, body, params, extra):
    _, findings = review(tmp_path, body, params, extra)
    assert findings == []


def test_reports_exhaustion_without_positive_fact(tmp_path, monkeypatch):
    monkeypatch.setattr(java_sql, "_MAX_EXPRESSION", 2)
    ast, findings = review(tmp_path, 's.execute("SELECT " + input);')
    assert not findings
    assert ast.query_expression_limit_count == 1


def test_long_identifiers_do_not_alias_on_text_limit(tmp_path):
    field = "f" * 257
    parameter = "p" * 257
    _, findings = review(
        tmp_path,
        f's.execute("SELECT " + {field});',
        f"Statement s, String {parameter}",
        f'final String {field} = "x";',
    )
    assert findings == []


def test_class_sql_text_block_tracks_only_consumed_format_arguments(tmp_path):
    template = 'private static final String QUERY = """\nSELECT %s %% %n\n""";'
    ast, findings = review(
        tmp_path,
        "String sql = QUERY.formatted(input, other); c.prepareStatement(sql);",
        "Connection c, String input,\nString other",
        template,
    )
    facts = next(call.query_expression for call in ast.calls if call.query_expression)
    assert len(findings) == 1
    assert facts.origin_lines == [9]
    assert facts.constructions == ["format_call"]


@pytest.mark.parametrize(
    "expr",
    [
        '"SELECT %%s".formatted(input)',
        '"SELECT %s".formatted("fixed", input)',
        '"SELECT %s %s".formatted(input)',
        '"SELECT %d".formatted(input)',
        '"SELECT %1$s".formatted(input)',
        "QUERY.formatted(sanitize(input))",
    ],
)
def test_unconsumed_unmodeled_and_transformed_arguments(tmp_path, expr):
    _, findings = review(
        tmp_path,
        f"c.prepareStatement({expr});",
        extra=(
            'private static final String QUERY = "SELECT %s"; '
            "String sanitize(String x) { return x; }"
        ),
    )
    assert not findings


@pytest.mark.parametrize(
    ("body", "extra"),
    [
        (
            'String QUERY = "fixed %s"; c.prepareStatement(QUERY.formatted(input));',
            'private static final String QUERY = "SELECT %s";',
        ),
        ("c.prepareStatement(QUERY.formatted(input));", 'static String QUERY = "SELECT %s";'),
        (
            "c.prepareStatement(QUERY.formatted(input));",
            'class Nested { private static final String QUERY = "SELECT %s"; }',
        ),
    ],
)
def test_field_template_respects_ownership_and_shadowing(tmp_path, body, extra):
    _, findings = review(tmp_path, body, extra=extra)
    assert not findings


def test_latest_local_write_and_guarded_servlet_read(tmp_path):
    ast, findings = review(
        tmp_path,
        """String user = "";
        if (null != req.getHeader("u")) { user = req.getHeader("u"); }
        user = java.net.URLDecoder.decode(user, "UTF-8");
        String query = "SELECT " + user;
        s.execute(query);
        query = "SELECT fixed";
        s.execute(query);""",
        "Statement s, HttpServletRequest req",
    )
    assert [f.line_start for f in findings] == [12]
    assert [c.query_expression.origin_lines for c in ast.calls if c.query_expression] == [[9]]


@pytest.mark.parametrize(
    "writes",
    [
        'if (req.getHeader("a") != null) val = req.getHeader("b");',
        'if (req.getHeader("a") != null) val = req.getHeader("a"); else val = "fixed";',
        'val = input; if (input.length() > 2) val = "fixed";',
        "while (input.length() > 2) { val = input; }",
        'val = input; val = "fixed";',
        'val = input; val = other.decode(val, "UTF-8");',
    ],
)
def test_uncertain_or_overwritten_writes_do_not_supply_evidence(tmp_path, writes):
    _, findings = review(
        tmp_path,
        f'String val = ""; {writes} s.execute("SELECT " + val);',
        "Statement s, String input, HttpServletRequest req, Decoder other",
        "interface Decoder { String decode(String s, String charset); }",
    )
    assert not findings


def test_controller_service_and_dao_report_only_dynamic_sql_text(tmp_path):
    from pathlib import Path

    from aegify.scanner.engine import ScanEngine

    for file in (Path(__file__).parent / "fixtures" / "java_jdbc_flow").glob("*.java"):
        (tmp_path / file.name).write_bytes(file.read_bytes())
    result = ScanEngine().scan(tmp_path)
    assert result.status == "completed"
    flows = [finding.taint_flow for finding in result.findings if finding.rule_id == "AEG-SQL-001"]
    assert len(flows) == 1
    assert [(Path(step.file_path).name, step.line) for step in flows[0].path] == [
        ("Controller.java", 8),
        ("CatalogService.java", 7),
        ("CatalogDao.java", 9),
        ("CatalogDao.java", 11),
    ]


def test_fieldless_rendering_requires_qualified_helper_and_buffer(tmp_path):
    import networkx as nx

    for package, second, buffer, expected in (
        ("org.apache.ofbiz.entity.condition", "null", "StringBuilder", 1),
        ("org.example", "null", "StringBuilder", 0),
        ("org.apache.ofbiz.entity.condition", "field", "StringBuilder", 0),
        ("org.apache.ofbiz.entity.condition", "null", "Buffer", 0),
    ):
        path = tmp_path / "A.java"
        path.write_text(
            f"package {package}; class A {{ void build({buffer} buf, Object field,"
            f" Object value,Object params) {{EntityConditionUtils.addValue(buf,{second},"
            "value,params);}}"
        )
        ast = ASTParser().parse_file(path)
        assert len(SQLStringConcatRule().evaluate([ast], nx.DiGraph(), [])) == expected


def test_typed_jdbc_sink_needs_a_proven_sql_operand(tmp_path):
    ast, _ = review(
        tmp_path,
        """String chosen = pickAllowlistedColumn(input);
        c.prepareStatement("SELECT " + chosen);
        c.prepareCall(input);
        s.execute("SELECT " + input);""",
    )
    assert [
        (call.callee, call.jdbc_sql_argument)
        for call in ast.calls
        if call.callee in java_sql.JDBC_METHODS
    ] == [("prepareStatement", False), ("prepareCall", True), ("execute", True)]
