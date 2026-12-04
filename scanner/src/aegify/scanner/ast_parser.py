"""AST parsing using tree-sitter for multi-language support."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import stat
from collections import deque
from collections.abc import Callable, Collection, Iterator
from fnmatch import fnmatch
from functools import lru_cache
from importlib.metadata import version
from pathlib import Path

import tree_sitter_go as tsgo
import tree_sitter_java as tsjava
import tree_sitter_javascript as tsjs
import tree_sitter_kotlin as tskotlin
import tree_sitter_python as tspython
import tree_sitter_rust as tsrust
import tree_sitter_swift as tsswift
import tree_sitter_typescript as tsts
from tree_sitter import Language, Node, Parser, Tree

from aegify.models import (
    CallSite,
    ClassDef,
    FileAST,
    FunctionDef,
    ImportInfo,
    ParseDiagnostic,
    PythonParameterKind,
    SessionExpiry,
)
from aegify.models import (
    Language as Lang,
)
from aegify.scanner import (
    call_arguments,
    conditional_storage,
    credential_randomness,
    flask_responses,
    flask_sessions,
    go_tls,
    java_randomness,
    java_sql,
    java_types,
    javascript_functions,
    javascript_regex,
    javascript_session,
    python_buffers,
    python_code,
    python_deserialization,
    python_files,
    python_hosts,
    python_jinja,
    python_ldap,
    python_literals,
    python_process,
    python_redirect,
    python_regex,
    python_requests,
    python_scope,
    python_signing_keys,
    python_storage,
    python_templates,
    python_text,
    python_tls,
    python_values,
    python_xml,
    servlet_cookies,
    session_expiry,
    sql_queries,
    wrangler,
)

logger = logging.getLogger(__name__)

# Language registry
_LANGUAGES: dict[Lang, Language] = {}
_PARSERS: dict[Lang, Parser] = {}
_TSX_PARSER: Parser | None = None
_TSX_LANGUAGE: Language | None = None

# These are source languages without an installed extraction contract. Count
# them separately so a mixed-language repository cannot appear fully analyzed.
UNSUPPORTED_SOURCE_EXTENSIONS = {
    ".php": "php",
    ".phtml": "php",
    ".rb": "ruby",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".sh": "shell",
    ".bash": "shell",
    ".ps1": "powershell",
    ".scala": "scala",
    ".ex": "elixir",
    ".exs": "elixir",
    ".dart": "dart",
}


@lru_cache(maxsize=1)
def parser_fingerprint() -> str:
    """Invalidate serialized ASTs when extraction code or grammar packages change."""
    packages = ["tree-sitter", "tree-sitter-toml"]
    packages.extend(f"tree-sitter-{lang.value}" for lang in Lang if lang != Lang.WRANGLER)
    material = {
        "schema": 4,
        "extractor": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "wrangler": hashlib.sha256(Path(wrangler.__file__).read_bytes()).hexdigest(),
        "conditional_storage": hashlib.sha256(
            Path(conditional_storage.__file__).read_bytes()
        ).hexdigest(),
        "session_expiry": hashlib.sha256(Path(session_expiry.__file__).read_bytes()).hexdigest(),
        "java_randomness": hashlib.sha256(Path(java_randomness.__file__).read_bytes()).hexdigest(),
        "java_sql": hashlib.sha256(Path(java_sql.__file__).read_bytes()).hexdigest(),
        "java_types": hashlib.sha256(Path(java_types.__file__).read_bytes()).hexdigest(),
        "servlet_cookies": hashlib.sha256(Path(servlet_cookies.__file__).read_bytes()).hexdigest(),
        "call_arguments": hashlib.sha256(Path(call_arguments.__file__).read_bytes()).hexdigest(),
        "sql_queries": hashlib.sha256(Path(sql_queries.__file__).read_bytes()).hexdigest(),
        "flask_sessions": hashlib.sha256(Path(flask_sessions.__file__).read_bytes()).hexdigest(),
        "flask_responses": hashlib.sha256(Path(flask_responses.__file__).read_bytes()).hexdigest(),
        "python_jinja": hashlib.sha256(Path(python_jinja.__file__).read_bytes()).hexdigest(),
        "python_signing_keys": hashlib.sha256(
            Path(python_signing_keys.__file__).read_bytes()
        ).hexdigest(),
        "python_scope": hashlib.sha256(Path(python_scope.__file__).read_bytes()).hexdigest(),
        "python_code": hashlib.sha256(Path(python_code.__file__).read_bytes()).hexdigest(),
        "python_deserialization": hashlib.sha256(
            Path(python_deserialization.__file__).read_bytes()
        ).hexdigest(),
        "python_hosts": hashlib.sha256(Path(python_hosts.__file__).read_bytes()).hexdigest(),
        "python_files": hashlib.sha256(Path(python_files.__file__).read_bytes()).hexdigest(),
        "python_ldap": hashlib.sha256(Path(python_ldap.__file__).read_bytes()).hexdigest(),
        "javascript_functions": hashlib.sha256(
            Path(javascript_functions.__file__).read_bytes()
        ).hexdigest(),
        "javascript_regex": hashlib.sha256(
            Path(javascript_regex.__file__).read_bytes()
        ).hexdigest(),
        "javascript_session": hashlib.sha256(
            Path(javascript_session.__file__).read_bytes()
        ).hexdigest(),
        "python_regex": hashlib.sha256(Path(python_regex.__file__).read_bytes()).hexdigest(),
        "python_redirect": hashlib.sha256(Path(python_redirect.__file__).read_bytes()).hexdigest(),
        "python_text": hashlib.sha256(Path(python_text.__file__).read_bytes()).hexdigest(),
        "python_requests": hashlib.sha256(Path(python_requests.__file__).read_bytes()).hexdigest(),
        "python_storage": hashlib.sha256(Path(python_storage.__file__).read_bytes()).hexdigest(),
        "python_templates": hashlib.sha256(
            Path(python_templates.__file__).read_bytes()
        ).hexdigest(),
        "python_literals": hashlib.sha256(Path(python_literals.__file__).read_bytes()).hexdigest(),
        "python_values": hashlib.sha256(Path(python_values.__file__).read_bytes()).hexdigest(),
        "go_tls": hashlib.sha256(Path(go_tls.__file__).read_bytes()).hexdigest(),
        "python_tls": hashlib.sha256(Path(python_tls.__file__).read_bytes()).hexdigest(),
        "python_xml": hashlib.sha256(Path(python_xml.__file__).read_bytes()).hexdigest(),
        "python_buffers": hashlib.sha256(Path(python_buffers.__file__).read_bytes()).hexdigest(),
        "python_process": hashlib.sha256(Path(python_process.__file__).read_bytes()).hexdigest(),
        "credential_randomness": hashlib.sha256(
            Path(credential_randomness.__file__).read_bytes()
        ).hexdigest(),
        "packages": {package: version(package) for package in packages},
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def _get_language(lang: Lang) -> Language:
    """Get or create a tree-sitter Language instance."""
    if lang not in _LANGUAGES:
        match lang:
            case Lang.PYTHON:
                _LANGUAGES[lang] = Language(tspython.language())
            case Lang.JAVASCRIPT:
                _LANGUAGES[lang] = Language(tsjs.language())
            case Lang.TYPESCRIPT:
                _LANGUAGES[lang] = Language(tsts.language_typescript())
            case Lang.JAVA:
                _LANGUAGES[lang] = Language(tsjava.language())
            case Lang.GO:
                _LANGUAGES[lang] = Language(tsgo.language())
            case Lang.RUST:
                _LANGUAGES[lang] = Language(tsrust.language())
            case Lang.SWIFT:
                _LANGUAGES[lang] = Language(tsswift.language())
            case Lang.KOTLIN:
                _LANGUAGES[lang] = Language(tskotlin.language())
    return _LANGUAGES[lang]


def _get_parser(lang: Lang) -> Parser:
    """Get or create a parser for the given language."""
    if lang not in _PARSERS:
        parser = Parser(_get_language(lang))
        _PARSERS[lang] = parser
    return _PARSERS[lang]


def _get_file_parser(lang: Lang, file_path: Path) -> Parser:
    global _TSX_PARSER, _TSX_LANGUAGE
    if lang == Lang.TYPESCRIPT and file_path.suffix.lower() == ".tsx":
        if _TSX_PARSER is None:
            _TSX_LANGUAGE = Language(tsts.language_tsx())
            _TSX_PARSER = Parser(_TSX_LANGUAGE)
        return _TSX_PARSER
    return _get_parser(lang)


# TypeScript permits comments and line breaks between a tag's type arguments
# and the opening backtick. Match at the grammar-provided end of the arguments.
_TEMPLATE_AFTER_TYPES = re.compile(rb"(?:\s++|//[^\r\n]*+|/\*.*?\*/)*+`", re.DOTALL)


def _parse_typed_templates(parser: Parser, tree: Tree, source: bytes) -> Tree:
    # In a recovered TS/TSX tree, a valid tag can be an instantiation_expression
    # under ERROR or a synthetic non-null assertion. Reparse its runtime form.
    # Byte-for-byte spacing keeps positions and excerpts tied to the original.
    pending = [tree.root_node]
    stripped: bytearray | None = None
    while pending:
        node = pending.pop()
        if node.has_error:
            pending.extend(
                child
                for child in node.named_children
                if child.has_error or child.type == "instantiation_expression"
            )
        elif node.type == "instantiation_expression":
            args = node.child_by_field_name("type_arguments")
            if (
                args is None
                or args.end_byte != node.end_byte
                or not _TEMPLATE_AFTER_TYPES.match(source, args.end_byte)
            ):
                continue
            if stripped is None:
                stripped = bytearray(source)
            stripped[args.start_byte : args.end_byte] = re.sub(
                rb"[^\r\n]", b" ", source[args.start_byte : args.end_byte]
            )
    return parser.parse(bytes(stripped)) if stripped is not None else tree


def detect_language(file_path: Path) -> Lang | None:
    """Detect supported source languages and named deployment manifests."""
    if file_path.name in wrangler.MANIFEST_NAMES:
        return Lang.WRANGLER
    ext_map: dict[str, Lang] = {
        ".py": Lang.PYTHON,
        ".js": Lang.JAVASCRIPT,
        ".mjs": Lang.JAVASCRIPT,
        ".cjs": Lang.JAVASCRIPT,
        ".jsx": Lang.JAVASCRIPT,
        ".ts": Lang.TYPESCRIPT,
        ".mts": Lang.TYPESCRIPT,
        ".cts": Lang.TYPESCRIPT,
        ".tsx": Lang.TYPESCRIPT,
        ".java": Lang.JAVA,
        ".go": Lang.GO,
        ".rs": Lang.RUST,
        ".swift": Lang.SWIFT,
        ".kt": Lang.KOTLIN,
        ".kts": Lang.KOTLIN,
    }
    return ext_map.get(file_path.suffix.lower())


class ASTParser:
    """Multi-language AST parser using tree-sitter."""

    def parse_file(
        self,
        file_path: Path,
        *,
        repository_id: str = "",
        repository_root: Path | None = None,
    ) -> FileAST | None:
        """Parse a single file and extract structural information."""
        lang = detect_language(file_path)
        if lang is None:
            return None

        try:
            source = file_path.read_bytes()
        except OSError as e:
            logger.warning("Failed to read %s: %s", file_path, e)
            return None

        if lang == Lang.WRANGLER:
            ast = wrangler.parse_manifest(file_path, source)
        else:
            ast = self._parse_code(file_path, source, lang)
        ast.source_digest = hashlib.sha256(source).hexdigest()
        ast.parser_grammar = "tsx" if file_path.suffix.lower() == ".tsx" else lang.value
        if repository_id or repository_root is not None:
            self.apply_repository_context(
                ast,
                repository_id=repository_id,
                repository_root=repository_root or file_path.parent,
            )
        return ast

    def _parse_code(self, file_path: Path, source: bytes, lang: Lang) -> FileAST:
        parser = _get_file_parser(lang, file_path)
        tree = parser.parse(source)
        if lang == Lang.TYPESCRIPT and tree.root_node.has_error and b"`" in source:
            tree = _parse_typed_templates(parser, tree, source)

        extractor = _get_extractor(lang)
        ast = extractor.extract(tree.root_node, source, str(file_path), lang)
        if lang in {Lang.PYTHON, Lang.JAVA, Lang.JAVASCRIPT, Lang.TYPESCRIPT, Lang.GO}:
            ast.conditional_writes = conditional_storage.guarded_writes(tree.root_node, source)
        call_arguments.annotate_call_arguments(ast, tree.root_node, source)
        sql_queries.annotate_sql_queries(ast, tree.root_node, source)
        pending = [tree.root_node] if tree.root_node.has_error else []
        while pending:
            node = pending.pop()
            if node.is_error or node.is_missing:
                ast.parse_error_count += 1
                if len(ast.parse_diagnostics) < 100:
                    ast.parse_diagnostics.append(
                        ParseDiagnostic(
                            file_path=str(file_path),
                            kind="error" if node.is_error else "missing",
                            # tuple access avoids the Point attribute refcount
                            # regression in py-tree-sitter 0.26.0 (upstream #500).
                            line_start=node.start_point[0] + 1,
                            line_end=node.end_point[0] + 1,
                        )
                    )
            pending.extend(reversed([child for child in node.children if child.has_error]))
        try:
            source.decode("utf-8")
        except UnicodeDecodeError as error:
            ast.parse_error_count += 1
            line = source[: error.start].count(b"\n") + 1
            ast.parse_diagnostics.append(
                ParseDiagnostic(
                    file_path=str(file_path),
                    kind="invalid_encoding",
                    line_start=line,
                    line_end=line,
                )
            )
        self._apply_callable_identities(ast)
        return ast

    @staticmethod
    def _apply_callable_identities(ast: FileAST) -> None:
        """Assign descriptor-safe identities even for a single-repository scan."""

        seen: set[int] = set()
        functions = list(ast.functions)
        for cls in ast.classes:
            functions.extend(cls.methods)
        for function in functions:
            if id(function) in seen:
                continue
            seen.add(id(function))
            function.language = ast.language
            function.symbol_id = function.callable_name
        ASTParser._bind_callers(ast, functions)

    @staticmethod
    def _bind_callers(ast: FileAST, functions: list[FunctionDef]) -> None:
        # Stable sorting preserves the original tie break for identical ranges.
        definitions = sorted(functions, key=lambda fn: fn.line_start)
        active: list[FunctionDef] = []
        index = 0
        for call in sorted(ast.calls, key=lambda call: call.line):
            while index < len(definitions) and definitions[index].line_start <= call.line:
                active.append(definitions[index])
                index += 1
            active = [fn for fn in active if fn.line_end >= call.line]
            candidates = (
                fn
                for fn in active
                if fn.source_columns is None
                or (fn.line_start, fn.source_columns[0])
                <= (call.line, call.column)
                < (fn.line_end, fn.source_columns[1])
            )
            caller = min(
                candidates,
                default=None,
                key=lambda fn: (
                    fn.line_end - fn.line_start,
                    -fn.line_start,
                    -(fn.source_columns or (0, 0))[0],
                    (fn.source_columns or (0, 0))[1],
                ),
            )
            if caller is not None:
                call.caller_symbol_id = caller.symbol_id
                if caller.source_columns is not None:
                    call.in_function = caller.qualified_name

    @staticmethod
    def apply_repository_context(
        ast: FileAST,
        *,
        repository_id: str,
        repository_root: Path,
    ) -> None:
        """Attach stable module- and optionally repository-qualified identities.

        Display names intentionally remain language-native (for example,
        ``UserController.getUser``). ``symbol_id`` is the collision-resistant
        graph identity used by directory and workspace scans.
        """
        file_path = Path(ast.file_path).resolve()
        root = repository_root.resolve()
        try:
            module_path = file_path.relative_to(root).as_posix()
        except ValueError:
            module_path = file_path.as_posix()
        ast.repository_id = repository_id
        ast.module_path = module_path

        seen: set[int] = set()
        functions = list(ast.functions)
        for cls in ast.classes:
            functions.extend(cls.methods)
        for func in functions:
            if id(func) in seen:
                continue
            seen.add(id(func))
            func.repository_id = repository_id
            func.module_path = module_path
            func.symbol_id = (
                f"repo:{repository_id}:{module_path}::{func.callable_name}"
                if repository_id
                else f"file:{module_path}::{func.callable_name}"
            )
        ASTParser._bind_callers(ast, functions)
        for call in ast.calls:
            call.repository_id = repository_id

    def parse_directory(
        self, directory: Path, exclude_patterns: list[str] | None = None
    ) -> list[FileAST]:
        """Parse all supported files in a directory."""
        results: list[FileAST] = []
        exclude = set(exclude_patterns or [])

        for file_path in self._collect_files(directory, exclude):
            ast = self.parse_file(file_path, repository_root=directory)
            if ast is not None:
                results.append(ast)

        logger.info("Parsed %d files from %s", len(results), directory)
        return results

    def _collect_files(
        self,
        directory: Path,
        exclude: set[str],
        *,
        include_unsupported: bool = False,
        include_path: Callable[[Path], bool] | None = None,
        on_error: Callable[[OSError], None] | None = None,
        repository_roots: Collection[Path] = (),
    ) -> list[Path]:
        """Collect regular source candidates and report failures within the requested scope."""
        files: list[Path] = []
        # fnmatch's final wildcard also matches slashes. Once it matches a directory
        # prefix ending in "/", every possible suffix under that prefix is excluded.
        tree_patterns = [pattern for pattern in exclude if pattern.endswith("*")]
        if any(fnmatch("", pattern) for pattern in tree_patterns):
            return files

        def excluded_tree(rel: str) -> bool:
            prefix = rel + "/"
            return any(fnmatch(prefix, pattern) for pattern in tree_patterns)

        def candidate(path: Path) -> bool:
            return (
                detect_language(path) is not None
                or (include_unsupported and path.suffix.lower() in UNSUPPORTED_SOURCE_EXTENSIONS)
                or bool(include_path and include_path(path))
            )

        pending = [directory]
        while pending:
            parent = pending.pop()
            relative_parent = parent.relative_to(directory)
            try:
                with os.scandir(parent) as entries:
                    for entry in entries:
                        rel = (relative_parent / entry.name).as_posix()
                        path = parent / entry.name
                        # A nested manifest root is enumerated under its own repository ID.
                        if path in repository_roots:
                            continue
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if not excluded_tree(rel) and not entry.is_junction():
                                    pending.append(path)
                                continue
                            if not candidate(path) or any(
                                fnmatch(rel, pattern) for pattern in exclude
                            ):
                                continue
                            mode = entry.stat(follow_symlinks=False).st_mode
                            if stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                                files.append(path)
                        except OSError as error:
                            # An unclassified entry can be a directory with an arbitrary name.
                            if on_error and (
                                not excluded_tree(rel)
                                or (candidate(path) and not any(fnmatch(rel, p) for p in exclude))
                            ):
                                on_error(error)
            except OSError as error:
                if on_error:
                    on_error(error)
        return sorted(files)


# --- Language-specific extractors ---


class _BaseExtractor:
    """Base class for language-specific AST extraction."""

    def extract(self, root: Node, source: bytes, file_path: str, lang: Lang) -> FileAST:
        raise NotImplementedError

    def _node_text(self, node: Node, source: bytes) -> str:
        return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _find_nodes(self, node: Node, type_name: str) -> list[Node]:
        """Find named syntax nodes in source order, including the subtree root."""
        results: list[Node] = []
        pending = [node]
        while pending:
            current = pending.pop()
            if current.type == type_name:
                results.append(current)
            pending.extend(reversed(current.named_children))
        return results

    def _find_enclosing_function(
        self, node: Node, source: bytes, func_types: tuple[str, ...]
    ) -> str | None:
        """Find the enclosing function name for a given node."""
        current = node.parent
        while current is not None:
            if current.type in func_types:
                name_node = current.child_by_field_name("name")
                if name_node:
                    return self._node_text(name_node, source)
            current = current.parent
        return None

    def _find_enclosing_node(
        self,
        node: Node,
        func_types: tuple[str, ...],
    ) -> Node | None:
        current = node.parent
        while current is not None:
            if current.type in func_types:
                return current
            current = current.parent
        return None

    @staticmethod
    def _infer_expression_type(
        expression: str,
        scope_types: dict[str, str],
        *,
        kotlin: bool,
    ) -> str:
        value = expression.strip()
        if kotlin and "=" in value:
            possible_name, _, assigned = value.partition("=")
            if re.fullmatch(r"[A-Za-z_$][\w$]*\s*", possible_name):
                value = assigned.strip()
        if value in scope_types:
            return scope_types[value]
        if re.fullmatch(r'"(?:\\.|[^"\\])*"', value, re.DOTALL):
            return "String"
        if re.fullmatch(r"'(?:\\.|[^'\\])'", value, re.DOTALL):
            return "Char" if kotlin else "char"
        if value in {"true", "false"}:
            return "Boolean" if kotlin else "boolean"
        if value == "null":
            return "Nothing?" if kotlin else "null"
        if re.fullmatch(r"[-+]?\d+[lL]", value):
            return "Long" if kotlin else "long"
        if re.fullmatch(r"[-+]?\d+", value):
            return "Int" if kotlin else "int"
        if re.fullmatch(r"[-+]?(?:\d+\.\d*|\d*\.\d+)[fF]", value):
            return "Float" if kotlin else "float"
        if re.fullmatch(r"[-+]?(?:\d+\.\d*|\d*\.\d+)(?:[dD])?", value):
            return "Double" if kotlin else "double"
        allocation = re.match(r"(?:new\s+)?([A-Z][\w.$<>?]*)\s*\(", value)
        if allocation:
            return allocation.group(1)
        cast = re.match(r"\(\s*([A-Za-z_$][\w.$<>?\[\]]*)\s*\)", value)
        if cast:
            return cast.group(1)
        return ""


class _PythonExtractor(_BaseExtractor):
    """Extract Python-specific AST information."""

    def extract(self, root: Node, source: bytes, file_path: str, lang: Lang) -> FileAST:
        functions: list[FunctionDef] = []
        classes: list[ClassDef] = []
        imports: list[ImportInfo] = []
        calls: list[CallSite] = []

        self._extract_imports(root, source, imports)
        self._extract_functions(root, source, file_path, functions)
        self._extract_classes(root, source, file_path, classes, functions)
        extensions, ldap_factories = self._extract_calls(root, source, file_path, calls)

        stored_reads, config_reads = python_storage.storage_facts(source)
        routers, responses = flask_responses.response_facts(source)
        for call in calls:
            if (call.line, call.column) in config_reads and call.callee in {
                "get",
                "getint",
                "getfloat",
                "getboolean",
                "items",
            }:
                call.resolved_source = "configparser.file_value"
        return FileAST(
            file_path=file_path,
            language=lang,
            functions=functions,
            classes=classes,
            imports=imports,
            calls=calls,
            python_stored_reads=stored_reads,
            python_stdin_resolved=True,
            python_request_body_reads=python_requests.body_reads(source),
            python_file_access_resolved=True,
            python_process_resolved=True,
            python_regex_resolved=True,
            python_redirect_resolved=True,
            python_custom_request_data=python_requests.custom_request_data(source),
            python_host_checks=python_hosts.host_checks(source),
            python_directory_checks=python_files.directory_checks(source),
            python_read_limits=python_files.post_read_limits(source),
            python_ldap_factories=ldap_factories,
            python_deserialization_resolved=True,
            python_yaml_extensions=extensions,
            session_writes=flask_sessions.session_writes(source),
            flask_routers=routers,
            flask_responses=responses,
            session_expiry=session_expiry.python_settings(source),
            jinja_environments=python_jinja.environments(source),
            python_signing_keys=python_signing_keys.signing_keys(source),
            credential_randomness=credential_randomness.credential_uses(source),
            tls_settings=python_tls.tls_settings(source),
        )

    def _extract_imports(self, root: Node, source: bytes, imports: list[ImportInfo]) -> None:
        for node in self._find_nodes(root, "import_statement"):
            for child in node.named_children:
                if child.type == "dotted_name":
                    imports.append(
                        ImportInfo(
                            module=self._node_text(child, source),
                            line=node.start_point[0] + 1,
                        )
                    )
                elif child.type == "aliased_import":
                    name_node = child.child_by_field_name("name")
                    alias_node = child.child_by_field_name("alias")
                    if name_node:
                        imports.append(
                            ImportInfo(
                                module=self._node_text(name_node, source),
                                alias=(self._node_text(alias_node, source) if alias_node else None),
                                line=node.start_point[0] + 1,
                            )
                        )

        for node in self._find_nodes(root, "import_from_statement"):
            module_node = node.child_by_field_name("module_name")
            module = self._node_text(module_node, source) if module_node else ""
            names: list[str] = []
            bindings: dict[str, str] = {}
            for child in node.children:
                if child.type == "dotted_name" and child != module_node:
                    names.append(self._node_text(child, source))
                elif child.type == "aliased_import":
                    name_node = child.child_by_field_name("name")
                    alias_node = child.child_by_field_name("alias")
                    if name_node:
                        imported = self._node_text(name_node, source)
                        names.append(imported)
                        if alias_node:
                            bindings[self._node_text(alias_node, source)] = imported
            imports.append(
                ImportInfo(
                    module=module,
                    names=names,
                    bindings=bindings,
                    line=node.start_point[0] + 1,
                )
            )

    def _extract_functions(
        self,
        root: Node,
        source: bytes,
        file_path: str,
        functions: list[FunctionDef],
    ) -> None:
        for node in self._find_nodes(root, "function_definition"):
            # Skip methods (they'll be captured via class extraction)
            parent = node.parent
            if parent and parent.type == "decorated_definition":
                parent = parent.parent
            if (
                parent
                and parent.type == "block"
                and parent.parent
                and parent.parent.type == "class_definition"
            ):
                continue

            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            name = self._node_text(name_node, source)

            params, kinds = self._extract_params(node, source)
            decorators = self._extract_decorators(node, source)

            functions.append(
                FunctionDef(
                    name=name,
                    qualified_name=name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    parameters=params,
                    python_parameter_kinds=kinds,
                    decorators=decorators,
                )
            )

    def _extract_classes(
        self,
        root: Node,
        source: bytes,
        file_path: str,
        classes: list[ClassDef],
        all_functions: list[FunctionDef],
    ) -> None:
        for node in self._find_nodes(root, "class_definition"):
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            class_name = self._node_text(name_node, source)

            bases: list[str] = []
            args_node = node.child_by_field_name("superclasses")
            if args_node:
                for child in args_node.children:
                    if child.type in ("identifier", "attribute"):
                        bases.append(self._node_text(child, source))

            decorators = self._extract_decorators(node, source)

            methods: list[FunctionDef] = []
            body = node.child_by_field_name("body")
            for member in body.named_children if body else []:
                method_node = (
                    member.child_by_field_name("definition")
                    if member.type == "decorated_definition"
                    else member
                )
                if method_node is None or method_node.type != "function_definition":
                    continue
                mn = method_node.child_by_field_name("name")
                if not mn:
                    continue
                method_name = self._node_text(mn, source)
                params, kinds = self._extract_params(method_node, source)
                method_decorators = self._extract_decorators(method_node, source)

                method = FunctionDef(
                    name=method_name,
                    qualified_name=f"{class_name}.{method_name}",
                    file_path=file_path,
                    line_start=method_node.start_point[0] + 1,
                    line_end=method_node.end_point[0] + 1,
                    parameters=params,
                    python_parameter_kinds=kinds,
                    decorators=method_decorators,
                    is_method=True,
                    class_name=class_name,
                )
                methods.append(method)
                all_functions.append(method)

            classes.append(
                ClassDef(
                    name=class_name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    base_classes=bases,
                    methods=methods,
                    decorators=decorators,
                )
            )

    def _extract_calls(
        self, root: Node, source: bytes, file_path: str, calls: list[CallSite]
    ) -> tuple[list[str], dict[str, str]]:
        code_inputs = python_code.code_inputs(source)
        processes = python_process.process_calls(source)
        decoders, extensions = python_deserialization.decode_calls(source)
        factories, searches = python_ldap.search_facts(source)
        regex_patterns = python_regex.regex_patterns(source)
        redirects = python_redirect.redirect_calls(source)
        templates = python_templates.template_sources(source)
        downloads = python_requests.download_urls(source)
        xml = python_xml.xml_calls(source)
        buffers = python_buffers.buffer_writes(source)
        dict_gets = python_storage.dict_get_calls(source)
        stdin = python_code.stdin_calls(source)
        files = python_files.file_calls(source)
        sanitizers = python_scope.assigned_sanitizers(source)
        for node in self._find_nodes(root, "call"):
            func_node = node.child_by_field_name("function")
            if not func_node:
                continue

            callee = self._node_text(func_node, source)
            receiver: str | None = None

            if func_node.type == "attribute":
                obj_node = func_node.child_by_field_name("object")
                attr_node = func_node.child_by_field_name("attribute")
                if obj_node and attr_node:
                    receiver = self._node_text(obj_node, source)
                    callee = self._node_text(attr_node, source)

            args: list[str] = []
            args_node = node.child_by_field_name("arguments")
            if args_node:
                for child in args_node.children:
                    if child.type not in ("(", ")", ",", "comment"):
                        args.append(self._node_text(child, source))

            enclosing = self._find_enclosing_function(node, source, ("function_definition",))
            location = (
                node.start_point[0] + 1,
                node.start_point[1],
                node.end_point[0] + 1,
                node.end_point[1],
            )

            calls.append(
                CallSite(
                    callee=callee,
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    arguments=args,
                    xml_invocation=xml.get(location),
                    python_deserialization=decoders.get(location),
                    python_file_access=files.get(location),
                    resolved_source="builtins.input" if location in stdin else "",
                    python_ldap_search=searches.get(location),
                    python_redirect=redirects.get(location),
                    python_template_source=templates.get(location),
                    python_download_url=downloads.get(location),
                    python_regex_pattern=regex_patterns.get(location),
                    python_code_input=code_inputs.get(location),
                    python_process_input=processes.get(location),
                    python_assigned_sanitizer=sanitizers.get(location, ""),
                    python_buffer_write=(node.start_point[0] + 1, node.start_point[1]) in buffers,
                    receiver_type="builtins.dict" if location in dict_gets else "",
                    receiver=receiver,
                    in_function=enclosing,
                )
            )

        return extensions, factories

    def _extract_params(
        self, func_node: Node, source: bytes
    ) -> tuple[list[str], list[PythonParameterKind]]:
        names: list[str] = []
        kinds: list[PythonParameterKind] = []
        parameters = func_node.child_by_field_name("parameters")
        kind: PythonParameterKind = "regular"
        for child in parameters.named_children if parameters else []:
            if child.type == "positional_separator":
                kinds = ["positional_only"] * len(names)
                continue
            if child.type == "keyword_separator":
                kind = "keyword_only"
                continue
            if child.type == "typed_parameter" and child.named_children:
                # The grammar names the annotation field, but not the parameter.
                child = child.named_children[0]
            name = child.child_by_field_name("name") or child
            current = kind
            if (
                name.type in {"list_splat_pattern", "dictionary_splat_pattern"}
                and name.named_children
            ):
                current = "varargs" if name.type == "list_splat_pattern" else "kwargs"
                kind = "keyword_only"
                name = name.named_children[0]
            if name.type == "identifier":
                names.append(self._node_text(name, source))
                kinds.append(current)
        return names, kinds

    def _extract_decorators(self, node: Node, source: bytes) -> list[str]:
        decorators: list[str] = []
        # In tree-sitter Python, decorators are children of function_definition
        for child in node.children:
            if child.type == "decorator":
                text = self._node_text(child, source).strip()
                decorators.append(text)
        # Also check parent decorated_definition node
        if not decorators and node.parent and node.parent.type == "decorated_definition":
            for child in node.parent.children:
                if child.type == "decorator":
                    text = self._node_text(child, source).strip()
                    decorators.append(text)
        return decorators


class _JavaScriptExtractor(_BaseExtractor):
    """Extract JavaScript/TypeScript AST information."""

    def extract(self, root: Node, source: bytes, file_path: str, lang: Lang) -> FileAST:
        functions: list[FunctionDef] = []
        classes: list[ClassDef] = []
        imports: list[ImportInfo] = []
        calls: list[CallSite] = []

        self._extract_imports(root, source, imports)
        names = self._extract_functions(root, source, file_path, functions)
        self._extract_classes(root, source, file_path, classes, functions)
        self._extract_calls(root, source, file_path, calls, names)

        return FileAST(
            file_path=file_path,
            language=lang,
            functions=functions,
            classes=classes,
            imports=imports,
            calls=calls,
            session_expiry=session_expiry.javascript_settings(root, source),
            javascript_session_mutations=javascript_session.concurrent_writes(root, source),
        )

    def _extract_imports(self, root: Node, source: bytes, imports: list[ImportInfo]) -> None:
        for node in self._find_nodes(root, "import_statement"):
            source_node = node.child_by_field_name("source")
            module = ""
            if source_node:
                module = self._node_text(source_node, source).strip("'\"")
            names: list[str] = []
            bindings: dict[str, str] = {}
            for child in self._find_nodes(node, "import_specifier"):
                name_node = child.child_by_field_name("name")
                if name_node:
                    imported = self._node_text(name_node, source)
                    names.append(imported)
                    alias_node = child.child_by_field_name("alias")
                    if alias_node:
                        bindings[self._node_text(alias_node, source)] = imported
            statement = self._node_text(node, source)
            namespace = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", statement)
            default = re.match(r"\s*import\s+([A-Za-z_$][\w$]*)", statement)
            alias = namespace.group(1) if namespace else (default.group(1) if default else None)
            imports.append(
                ImportInfo(
                    module=module,
                    names=names,
                    alias=alias,
                    bindings=bindings,
                    line=node.start_point[0] + 1,
                )
            )

    def _extract_functions(
        self, root: Node, source: bytes, file_path: str, functions: list[FunctionDef]
    ) -> dict[Node, str]:
        names: dict[Node, str] = {}
        pending = [(root, "", root)]
        while pending:
            node, owner, scope = pending.pop()
            if node.type == "method_definition":
                method_name = node.child_by_field_name("name")
                owner = self._node_text(method_name, source) if method_name else ""
                class_node = node.parent.parent if node.parent else None
                if class_node and (name_node := class_node.child_by_field_name("name")):
                    owner = f"{self._node_text(name_node, source)}.{owner}"
            elif node.type in {"function_declaration", "arrow_function", "function_expression"}:
                name_node = node.child_by_field_name("name")
                parent = node.parent
                assigned = parent is not None and parent.type == "variable_declarator"
                if assigned and parent is not None:
                    name_node = parent.child_by_field_name("name")
                line, col = node.start_point
                name = self._node_text(name_node, source) if name_node else "<anonymous>"
                segment = name if name_node else f"<anonymous@{line + 1}:{col}>"
                # Local binding names can repeat in disjoint blocks of the same function.
                local = scope != root or (not assigned and node.type == "function_expression")
                if local and name_node:
                    segment += f"@{line + 1}:{col}"
                qualified = f"{owner}.{segment}" if owner else segment
                visible = scope
                if (
                    assigned
                    and parent is not None
                    and parent.parent is not None
                    and parent.parent.type == "variable_declaration"
                ):
                    while (
                        visible.parent is not None
                        and visible.type not in javascript_functions.CALLABLES
                    ):
                        visible = visible.parent
                if not assigned and node.type == "function_expression":
                    visible = node  # The expression's own name is private to its body.
                returned = javascript_functions.single_return(node)
                functions.append(
                    FunctionDef(
                        name=name,
                        qualified_name=qualified,
                        file_path=file_path,
                        line_start=line + 1,
                        line_end=node.end_point[0] + 1,
                        source_columns=(col, node.end_point[1]),
                        javascript_scope=(
                            (
                                visible.start_point[0] + 1,
                                visible.start_point[1],
                                visible.end_point[0] + 1,
                                visible.end_point[1],
                            )
                            if visible != root
                            else None
                        ),
                        parameters=self._extract_params(node, source),
                        javascript_constant_return=returned is not None
                        and returned.type in {"string", "number", "true", "false", "null"},
                        javascript_regex_replacement=javascript_regex.escaping_replacement(
                            returned
                        ),
                    )
                )
                names[node] = qualified
                owner = qualified
            if node.type == "statement_block":
                scope = node
            pending.extend((child, owner, scope) for child in reversed(node.named_children))
        return names

    def _extract_classes(
        self,
        root: Node,
        source: bytes,
        file_path: str,
        classes: list[ClassDef],
        all_functions: list[FunctionDef],
    ) -> None:
        for node in self._find_nodes(root, "class_declaration"):
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            class_name = self._node_text(name_node, source)

            bases: list[str] = []
            heritage = node.child_by_field_name("heritage")
            if heritage:
                for child in heritage.children:
                    if child.type == "identifier":
                        bases.append(self._node_text(child, source))

            methods: list[FunctionDef] = []
            for method_node in self._find_nodes(node, "method_definition"):
                mn = method_node.child_by_field_name("name")
                if not mn:
                    continue
                method_name = self._node_text(mn, source)
                params = self._extract_params(method_node, source)
                method = FunctionDef(
                    name=method_name,
                    qualified_name=f"{class_name}.{method_name}",
                    file_path=file_path,
                    line_start=method_node.start_point[0] + 1,
                    line_end=method_node.end_point[0] + 1,
                    source_columns=(method_node.start_point[1], method_node.end_point[1]),
                    parameters=params,
                    is_method=True,
                    class_name=class_name,
                )
                methods.append(method)
                all_functions.append(method)

            classes.append(
                ClassDef(
                    name=class_name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    base_classes=bases,
                    methods=methods,
                )
            )

    def _extract_calls(
        self,
        root: Node,
        source: bytes,
        file_path: str,
        calls: list[CallSite],
        names: dict[Node, str],
    ) -> None:
        regex_calls = javascript_regex.pattern_calls(root, source)
        dynamic_calls = javascript_functions.dynamic_calls(root, source)
        nodes = self._find_nodes(root, "call_expression")
        nodes.extend(
            sorted(
                (call for call in regex_calls if call.type == "new_expression"),
                key=lambda call: call.start_byte,
            )
        )
        for node in nodes:
            field = "constructor" if node.type == "new_expression" else "function"
            func_node = node.child_by_field_name(field)
            if not func_node:
                continue

            callee = self._node_text(func_node, source)
            receiver: str | None = None
            receiver_type = ""

            if func_node.type == "member_expression":
                obj_node = func_node.child_by_field_name("object")
                prop_node = func_node.child_by_field_name("property")
                if obj_node and prop_node:
                    receiver = self._node_text(obj_node, source)
                    callee = self._node_text(prop_node, source)
                    while (
                        obj_node.type == "parenthesized_expression"
                        and len(obj_node.named_children) == 1
                    ):
                        obj_node = obj_node.named_children[0]
                    if obj_node.type == "regex":
                        receiver_type = "RegExp"

            args: list[str] = []
            eager_args: dict[int, str] = {}
            argument_calls: dict[int, tuple[int, int]] = {}
            args_node = node.child_by_field_name("arguments")
            if args_node:
                for child in args_node.named_children:
                    if child.type == "comment":
                        continue
                    if (
                        child.type == "call_expression"
                        and (inner := child.child_by_field_name("function")) is not None
                        and inner.type == "identifier"
                    ):
                        argument_calls[len(args)] = (child.start_point[0] + 1, child.start_point[1])
                    raw = self._node_text(child, source)
                    value = javascript_functions.eager_text(child, source)
                    if value != raw:
                        eager_args[len(args)] = value
                    args.append(raw)

            handler = None
            if (
                receiver in {"app", "router"}
                and callee in {"get", "post", "put", "patch", "delete", "head", "options", "all"}
                and args_node
            ):
                operands = [arg for arg in args_node.named_children if arg.type != "comment"]
                if len(operands) >= 2:
                    last = operands[-1]
                    handler = names.get(last) or (
                        self._node_text(last, source) if last.type == "identifier" else ""
                    )

            calls.append(
                CallSite(
                    callee=callee,
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    arguments=args,
                    receiver=receiver,
                    receiver_type=receiver_type,
                    javascript_regex_pattern=node in regex_calls if callee == "RegExp" else None,
                    javascript_regex_rewritten_operand=node in regex_calls
                    and javascript_regex.rewritten_operand(node),
                    javascript_handler=handler,
                    javascript_dynamic_call=node in dynamic_calls,
                    javascript_eager_arguments=eager_args,
                    javascript_argument_calls=argument_calls,
                )
            )

    def _extract_params(self, node: Node, source: bytes) -> list[str]:
        params: list[str] = []
        params_node = node.child_by_field_name("parameters")
        if not params_node:
            parameter = node.child_by_field_name("parameter")
            if parameter is not None and parameter.type == "identifier":
                return [self._node_text(parameter, source)]
        if params_node:
            for child in params_node.children:
                if child.type == "identifier":
                    params.append(self._node_text(child, source))
                elif child.type in ("required_parameter", "optional_parameter"):
                    pn = child.child_by_field_name("pattern") or child.child_by_field_name("name")
                    if pn:
                        params.append(self._node_text(pn, source))
        return params


class _JavaExtractor(_BaseExtractor):
    """Extract Java AST information."""

    def extract(self, root: Node, source: bytes, file_path: str, lang: Lang) -> FileAST:
        functions: list[FunctionDef] = []
        classes: list[ClassDef] = []
        imports: list[ImportInfo] = []
        calls: list[CallSite] = []

        # Imports
        for node in self._find_nodes(root, "import_declaration"):
            text = self._node_text(node, source).replace("import ", "").rstrip(";").strip()
            imports.append(ImportInfo(module=text, line=node.start_point[0] + 1))

        # Classes, interfaces, and methods. Interfaces are types in the JVM
        # dispatch graph and cannot be discarded if CHA/RTA is expected to
        # resolve calls through an interface-typed receiver.
        type_nodes = self._find_nodes(root, "class_declaration")
        type_nodes.extend(self._find_nodes(root, "interface_declaration"))
        for node in type_nodes:
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            class_name = self._node_text(name_node, source)

            class_annotations = self._extract_java_annotations(node, source)

            methods: list[FunctionDef] = []
            for method_node in self._find_nodes(node, "method_declaration"):
                mn = method_node.child_by_field_name("name")
                if not mn:
                    continue
                method_name = self._node_text(mn, source)
                params, parameter_types, defaults, variadic = self._extract_java_param_details(
                    method_node, source
                )
                formal = method_node.child_by_field_name("parameters")
                parameter_lines = (
                    {
                        self._node_text(name, source): name.start_point[0] + 1
                        for param in formal.named_children
                        if (name := param.child_by_field_name("name")) is not None
                    }
                    if formal is not None
                    else {}
                )
                method_annotations = self._extract_java_annotations(method_node, source)
                return_node = method_node.child_by_field_name("type")
                method = FunctionDef(
                    name=method_name,
                    qualified_name=f"{class_name}.{method_name}",
                    file_path=file_path,
                    line_start=method_node.start_point[0] + 1,
                    line_end=method_node.end_point[0] + 1,
                    parameters=params,
                    parameter_types=parameter_types,
                    parameter_defaults=defaults,
                    variadic=variadic,
                    return_type=(self._node_text(return_node, source) if return_node else ""),
                    parameter_lines=parameter_lines,
                    decorators=method_annotations,
                    is_method=True,
                    class_name=class_name,
                )
                methods.append(method)
                functions.append(method)

            bases: list[str] = []
            superclass = node.child_by_field_name("superclass")
            if superclass:
                for child in self._find_nodes(superclass, "type_identifier"):
                    bases.append(self._node_text(child, source))
            interfaces = node.child_by_field_name("interfaces")
            if interfaces:
                for child in self._find_nodes(interfaces, "type_identifier"):
                    bases.append(self._node_text(child, source))
            # tree-sitter-java does not expose the interface-declaration
            # `extends_interfaces` node as a named field.
            for child in node.children:
                if child.type == "extends_interfaces":
                    for base in self._find_nodes(child, "type_identifier"):
                        bases.append(self._node_text(base, source))

            classes.append(
                ClassDef(
                    name=class_name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    base_classes=bases,
                    methods=methods,
                    decorators=class_annotations,
                )
            )

        check_randomness = (
            b"setAttribute" in source or (b"Session" in source and b"put" in source)
        ) and (b"Random" in source or b"random" in source)
        known_types = (
            java_types.known_types(root, imports)
            if b"addCookie" in source or b"setMaxInactiveInterval" in source or check_randomness
            else {}
        )
        timeouts: list[SessionExpiry] = []
        for node, enclosing_node, scope_types in self._java_call_scopes(root, source):
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            callee = self._node_text(name_node, source)
            if callee == "setMaxInactiveInterval" and session_expiry.servlet_setting(
                node, enclosing_node, known_types
            ):
                timeouts.append(SessionExpiry(line=node.start_point[0] + 1, api="servlet"))
            obj_node = node.child_by_field_name("object")
            receiver = self._node_text(obj_node, source) if obj_node else None

            args: list[str] = []
            args_node = node.child_by_field_name("arguments")
            if args_node:
                for child in args_node.named_children:
                    args.append(self._node_text(child, source))

            name = enclosing_node.child_by_field_name("name") if enclosing_node else None
            enclosing = self._node_text(name, source) if name else None
            receiver_type = scope_types.get(receiver or "", "")
            argument_types = [
                self._infer_expression_type(argument, scope_types, kotlin=False)
                for argument in args
            ]
            calls.append(
                CallSite(
                    callee=callee,
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    arguments=args,
                    argument_types=argument_types,
                    receiver=receiver,
                    receiver_type=receiver_type,
                    structured_arguments=(
                        servlet_cookies.cookie_arguments(node, enclosing_node, known_types)
                        if callee == "addCookie"
                        else None
                    ),
                    in_function=enclosing,
                )
            )

        return FileAST(
            file_path=file_path,
            language=lang,
            functions=functions,
            classes=classes,
            imports=imports,
            calls=calls,
            session_expiry=timeouts,
            credential_randomness=(
                java_randomness.credential_uses(
                    self._find_nodes(root, "method_declaration"), known_types
                )
                if check_randomness and known_types
                else []
            ),
        )

    def _extract_java_param_details(
        self,
        node: Node,
        source: bytes,
    ) -> tuple[list[str], list[str], list[bool], bool]:
        params: list[str] = []
        types: list[str] = []
        defaults: list[bool] = []
        variadic = False
        params_node = node.child_by_field_name("parameters")
        if params_node:
            parameter_nodes = self._find_nodes(params_node, "formal_parameter")
            parameter_nodes.extend(self._find_nodes(params_node, "spread_parameter"))
            parameter_nodes.sort(key=lambda item: item.start_byte)
            for child in parameter_nodes:
                name_node = child.child_by_field_name("name")
                if name_node:
                    params.append(self._node_text(name_node, source))
                    type_node = child.child_by_field_name("type")
                    types.append(self._node_text(type_node, source) if type_node else "?")
                    defaults.append(False)
                    variadic = variadic or child.type == "spread_parameter"
        return params, types, defaults, variadic

    def _java_declared_types(self, declaration: Node, source: bytes) -> Iterator[tuple[str, str]]:
        type_node = declaration.child_by_field_name("type")
        if type_node is None or not (declared_type := self._node_text(type_node, source)):
            return
        for variable in self._find_nodes(declaration, "variable_declarator"):
            name = variable.child_by_field_name("name")
            if name is not None:
                yield self._node_text(name, source), declared_type

    def _java_call_scopes(
        self, root: Node, source: bytes
    ) -> Iterator[tuple[Node, Node | None, dict[str, str]]]:
        # Calls arrive in source order. Advance each method's declaration cursor
        # once, keeping its receiver and argument types available for this call.
        fields: dict[Node, dict[str, str]] = {}
        active: list[tuple[Node, dict[str, str], deque[tuple[int, str, str]]]] = []
        for call in self._find_nodes(root, "method_invocation"):
            while active and active[-1][0].end_byte <= call.start_byte:
                active.pop()
            method = self._find_enclosing_node(call, ("method_declaration",))
            if method is None:
                yield call, None, {}
                continue
            if not active or active[-1][0] != method:
                owner = self._find_enclosing_node(
                    method, ("class_declaration", "interface_declaration")
                )
                if owner is not None and owner not in fields:
                    class_fields: dict[str, str] = {}
                    for declaration in self._find_nodes(owner, "field_declaration"):
                        for name, typ in self._java_declared_types(declaration, source):
                            class_fields.setdefault(name, typ)
                    fields[owner] = class_fields
                types = fields[owner].copy() if owner is not None else {}
                names, param_types, _, _ = self._extract_java_param_details(method, source)
                types.update(zip(names, param_types, strict=True))
                locals_in_order = deque(
                    (declaration.start_byte, name, typ)
                    for declaration in self._find_nodes(method, "local_variable_declaration")
                    for name, typ in self._java_declared_types(declaration, source)
                )
                active.append((method, types, locals_in_order))
            _, types, locals_in_order = active[-1]
            while locals_in_order and locals_in_order[0][0] <= call.start_byte:
                _offset, name, typ = locals_in_order.popleft()
                types[name] = typ
            yield call, method, types

    def _extract_java_annotations(self, node: Node, source: bytes) -> list[str]:
        """Extract Java annotations (e.g., @GetMapping, @PreAuthorize)."""
        annotations: list[str] = []
        for child in node.children:
            if child.type in ("marker_annotation", "annotation"):
                text = self._node_text(child, source).strip()
                annotations.append(text)
            elif child.type == "modifiers":
                for mod in child.children:
                    if mod.type in ("marker_annotation", "annotation"):
                        text = self._node_text(mod, source).strip()
                        annotations.append(text)
        return annotations


class _GoExtractor(_BaseExtractor):
    """Extract Go AST information."""

    def extract(self, root: Node, source: bytes, file_path: str, lang: Lang) -> FileAST:
        functions: list[FunctionDef] = []
        imports: list[ImportInfo] = []
        calls: list[CallSite] = []

        # Imports
        for node in self._find_nodes(root, "import_spec"):
            path_node = node.child_by_field_name("path")
            if path_node:
                module = self._node_text(path_node, source).strip('"`')
                alias_node = node.child_by_field_name("name")
                alias = self._node_text(alias_node, source) if alias_node else None
                imports.append(ImportInfo(module=module, alias=alias, line=node.start_point[0] + 1))

        # Functions
        for node in self._find_nodes(root, "function_declaration"):
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            name = self._node_text(name_node, source)
            functions.append(
                FunctionDef(
                    name=name,
                    qualified_name=name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                )
            )

        # Method declarations
        for node in self._find_nodes(root, "method_declaration"):
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            name = self._node_text(name_node, source)
            receiver_node = node.child_by_field_name("receiver")
            class_name = ""
            if receiver_node:
                for child in receiver_node.children:
                    if child.type == "type_identifier":
                        class_name = self._node_text(child, source)
                    elif child.type == "pointer_type":
                        class_name = self._node_text(child, source).lstrip("*")

            functions.append(
                FunctionDef(
                    name=name,
                    qualified_name=f"{class_name}.{name}" if class_name else name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    is_method=bool(class_name),
                    class_name=class_name or None,
                )
            )

        # Calls
        for node in self._find_nodes(root, "call_expression"):
            func_node = node.child_by_field_name("function")
            if not func_node:
                continue
            callee = self._node_text(func_node, source)
            receiver: str | None = None

            if func_node.type == "selector_expression":
                operand = func_node.child_by_field_name("operand")
                field = func_node.child_by_field_name("field")
                if operand and field:
                    receiver = self._node_text(operand, source)
                    callee = self._node_text(field, source)

            enclosing = self._find_enclosing_function(
                node, source, ("function_declaration", "method_declaration")
            )
            args_node = node.child_by_field_name("arguments")
            args = (
                [
                    self._node_text(child, source)
                    for child in args_node.named_children
                    if child.type != "comment"
                ]
                if args_node
                else []
            )
            calls.append(
                CallSite(
                    callee=callee,
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    arguments=args,
                    receiver=receiver,
                    in_function=enclosing,
                )
            )

        return FileAST(
            file_path=file_path,
            language=lang,
            functions=functions,
            imports=imports,
            calls=calls,
            go_package_declares_true=b"true" in source and go_tls.package_declares_true(root),
            go_tls_options=go_tls.client_options(root, imports)
            if b"InsecureSkipVerify" in source
            else [],
        )


class _RustExtractor(_BaseExtractor):
    """Extract Rust AST information."""

    def extract(self, root: Node, source: bytes, file_path: str, lang: Lang) -> FileAST:
        functions: list[FunctionDef] = []
        classes: list[ClassDef] = []
        imports: list[ImportInfo] = []
        calls: list[CallSite] = []

        # Imports (use declarations)
        for node in self._find_nodes(root, "use_declaration"):
            text = self._node_text(node, source).removeprefix("use ").rstrip(";").strip()
            imports.append(ImportInfo(module=text, line=node.start_point[0] + 1))

        # Top-level functions
        for node in self._find_nodes(root, "function_item"):
            # Skip methods inside impl blocks (handled separately)
            if node.parent and node.parent.type == "declaration_list":
                continue
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            name = self._node_text(name_node, source)
            params = self._extract_rust_params(node, source)
            functions.append(
                FunctionDef(
                    name=name,
                    qualified_name=name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    parameters=params,
                )
            )

        # Impl blocks (struct methods)
        for impl_node in self._find_nodes(root, "impl_item"):
            # Get the struct/type name
            type_node = None
            for child in impl_node.children:
                if child.type == "type_identifier":
                    type_node = child
                    break
            struct_name = self._node_text(type_node, source) if type_node else ""

            methods: list[FunctionDef] = []
            decl_list = None
            for child in impl_node.children:
                if child.type == "declaration_list":
                    decl_list = child
                    break
            if decl_list:
                for method_node in self._find_nodes(decl_list, "function_item"):
                    mn = method_node.child_by_field_name("name")
                    if not mn:
                        continue
                    method_name = self._node_text(mn, source)
                    params = self._extract_rust_params(method_node, source)
                    method = FunctionDef(
                        name=method_name,
                        qualified_name=(
                            f"{struct_name}.{method_name}" if struct_name else method_name
                        ),
                        file_path=file_path,
                        line_start=method_node.start_point[0] + 1,
                        line_end=method_node.end_point[0] + 1,
                        parameters=params,
                        is_method=bool(struct_name),
                        class_name=struct_name or None,
                    )
                    methods.append(method)
                    functions.append(method)

            if struct_name:
                classes.append(
                    ClassDef(
                        name=struct_name,
                        file_path=file_path,
                        line_start=impl_node.start_point[0] + 1,
                        line_end=impl_node.end_point[0] + 1,
                        methods=methods,
                    )
                )

        # Call expressions
        for node in self._find_nodes(root, "call_expression"):
            func_node = node.child_by_field_name("function")
            if not func_node:
                # tree-sitter-rust: first child is the function expression
                if node.child_count > 0:
                    func_node = node.children[0]
                else:
                    continue

            callee = self._node_text(func_node, source)
            receiver: str | None = None

            # field_expression: obj.method(...)
            if func_node.type == "field_expression":
                value_node = func_node.child_by_field_name("value")
                field_node = func_node.child_by_field_name("field")
                if value_node and field_node:
                    receiver = self._node_text(value_node, source)
                    callee = self._node_text(field_node, source)
            # scoped_identifier: Type::method(...)
            elif func_node.type == "scoped_identifier":
                parts = callee.split("::")
                if len(parts) >= 2:
                    receiver = "::".join(parts[:-1])
                    callee = parts[-1]

            args: list[str] = []
            for child in node.children:
                if child.type == "arguments":
                    for arg_child in child.children:
                        if arg_child.type not in ("(", ")", ","):
                            args.append(self._node_text(arg_child, source))

            enclosing = self._find_enclosing_function(node, source, ("function_item",))
            calls.append(
                CallSite(
                    callee=callee,
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    arguments=args,
                    receiver=receiver,
                    in_function=enclosing,
                )
            )

        return FileAST(
            file_path=file_path,
            language=lang,
            functions=functions,
            classes=classes,
            imports=imports,
            calls=calls,
        )

    def _extract_rust_params(self, node: Node, source: bytes) -> list[str]:
        params: list[str] = []
        params_node = node.child_by_field_name("parameters")
        if params_node:
            for child in params_node.children:
                if child.type == "parameter":
                    pattern = child.child_by_field_name("pattern")
                    if pattern:
                        params.append(self._node_text(pattern, source))
                elif child.type == "self_parameter":
                    params.append("self")
        return params


class _SwiftExtractor(_BaseExtractor):
    """Extract Swift AST information."""

    def extract(self, root: Node, source: bytes, file_path: str, lang: Lang) -> FileAST:
        functions: list[FunctionDef] = []
        classes: list[ClassDef] = []
        imports: list[ImportInfo] = []
        calls: list[CallSite] = []

        # Imports
        for node in self._find_nodes(root, "import_declaration"):
            text = self._node_text(node, source).removeprefix("import ").strip()
            imports.append(ImportInfo(module=text, line=node.start_point[0] + 1))

        # Top-level functions (not inside class)
        for node in self._find_nodes(root, "function_declaration"):
            if self._is_inside_class(node):
                continue
            name = self._swift_func_name(node, source)
            if not name:
                continue
            params = self._extract_swift_params(node, source)
            functions.append(
                FunctionDef(
                    name=name,
                    qualified_name=name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    parameters=params,
                )
            )

        # Classes
        for node in self._find_nodes(root, "class_declaration"):
            class_name = ""
            for child in node.children:
                if child.type == "type_identifier":
                    class_name = self._node_text(child, source)
                    break

            if not class_name:
                continue

            methods: list[FunctionDef] = []
            for method_node in self._find_nodes(node, "function_declaration"):
                method_name = self._swift_func_name(method_node, source)
                if not method_name:
                    continue
                params = self._extract_swift_params(method_node, source)
                method = FunctionDef(
                    name=method_name,
                    qualified_name=f"{class_name}.{method_name}",
                    file_path=file_path,
                    line_start=method_node.start_point[0] + 1,
                    line_end=method_node.end_point[0] + 1,
                    parameters=params,
                    is_method=True,
                    class_name=class_name,
                )
                methods.append(method)
                functions.append(method)

            bases: list[str] = []
            for child in node.children:
                if child.type == "inheritance_specifier":
                    for inherit_child in child.children:
                        if inherit_child.type in ("type_identifier", "user_type"):
                            bases.append(self._node_text(inherit_child, source))

            classes.append(
                ClassDef(
                    name=class_name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    base_classes=bases,
                    methods=methods,
                )
            )

        # Call expressions
        for node in self._find_nodes(root, "call_expression"):
            callee = ""
            receiver: str | None = None

            for child in node.children:
                if child.type == "navigation_expression":
                    # e.g., process.run or URLSession.shared.dataTask
                    text = self._node_text(child, source)
                    parts = text.rsplit(".", 1)
                    if len(parts) == 2:
                        receiver = parts[0]
                        callee = parts[1]
                    else:
                        callee = text
                    break
                elif child.type == "simple_identifier":
                    callee = self._node_text(child, source)
                    break

            if not callee:
                continue

            args: list[str] = []
            for child in node.children:
                if child.type == "call_suffix":
                    for arg_child in child.children:
                        if arg_child.type == "value_argument":
                            args.append(self._node_text(arg_child, source))
                        elif arg_child.type not in ("(", ")", ","):
                            text = self._node_text(arg_child, source).strip("()")
                            if text:
                                args.append(text)

            enclosing = self._find_enclosing_function(node, source, ("function_declaration",))
            calls.append(
                CallSite(
                    callee=callee,
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    arguments=args,
                    receiver=receiver,
                    in_function=enclosing,
                )
            )

        return FileAST(
            file_path=file_path,
            language=lang,
            functions=functions,
            classes=classes,
            imports=imports,
            calls=calls,
        )

    def _swift_func_name(self, node: Node, source: bytes) -> str | None:
        for child in node.children:
            if child.type == "simple_identifier":
                return self._node_text(child, source)
        return None

    def _is_inside_class(self, node: Node) -> bool:
        current = node.parent
        while current:
            if current.type in ("class_body", "class_declaration"):
                return True
            current = current.parent
        return False

    def _extract_swift_params(self, node: Node, source: bytes) -> list[str]:
        params: list[str] = []
        for child in node.children:
            if child.type == "parameter":
                for param_child in child.children:
                    if param_child.type == "simple_identifier":
                        params.append(self._node_text(param_child, source))
                        break
        return params


class _KotlinExtractor(_BaseExtractor):
    """Extract Kotlin AST information."""

    def extract(self, root: Node, source: bytes, file_path: str, lang: Lang) -> FileAST:
        functions: list[FunctionDef] = []
        classes: list[ClassDef] = []
        imports: list[ImportInfo] = []
        calls: list[CallSite] = []

        # Imports
        for node in self._find_nodes(root, "import"):
            for child in node.children:
                if child.type == "qualified_identifier":
                    module = self._node_text(child, source)
                    imports.append(ImportInfo(module=module, line=node.start_point[0] + 1))
                    break

        # Top-level functions
        for node in self._find_nodes(root, "function_declaration"):
            if self._is_inside_class(node):
                continue
            name_node = self._kotlin_func_name_node(node, source)
            if not name_node:
                continue
            name = self._node_text(name_node, source)
            params, parameter_types, defaults, variadic = self._extract_kotlin_param_details(
                node, source
            )
            decorators = self._extract_kotlin_annotations(node, source)
            functions.append(
                FunctionDef(
                    name=name,
                    qualified_name=name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    parameters=params,
                    parameter_types=parameter_types,
                    parameter_defaults=defaults,
                    variadic=variadic,
                    decorators=decorators,
                )
            )

        # Classes
        for node in self._find_nodes(root, "class_declaration"):
            class_name = ""
            for child in node.children:
                if child.type == "identifier":
                    class_name = self._node_text(child, source)
                    break

            if not class_name:
                continue

            class_decorators = self._extract_kotlin_annotations(node, source)

            methods: list[FunctionDef] = []
            for method_node in self._find_nodes(node, "function_declaration"):
                mn = self._kotlin_func_name_node(method_node, source)
                if not mn:
                    continue
                method_name = self._node_text(mn, source)
                params, parameter_types, defaults, variadic = self._extract_kotlin_param_details(
                    method_node, source
                )
                method_decorators = self._extract_kotlin_annotations(method_node, source)
                method = FunctionDef(
                    name=method_name,
                    qualified_name=f"{class_name}.{method_name}",
                    file_path=file_path,
                    line_start=method_node.start_point[0] + 1,
                    line_end=method_node.end_point[0] + 1,
                    parameters=params,
                    parameter_types=parameter_types,
                    parameter_defaults=defaults,
                    variadic=variadic,
                    decorators=method_decorators,
                    is_method=True,
                    class_name=class_name,
                )
                methods.append(method)
                functions.append(method)

            bases: list[str] = []
            for child in node.children:
                if child.type == "delegation_specifiers":
                    for spec in child.children:
                        if spec.type in ("user_type", "delegation_specifier"):
                            bases.append(self._node_text(spec, source))

            classes.append(
                ClassDef(
                    name=class_name,
                    file_path=file_path,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    base_classes=bases,
                    methods=methods,
                    decorators=class_decorators,
                )
            )

        # Call expressions
        for node in self._find_nodes(root, "call_expression"):
            callee = ""
            receiver: str | None = None

            for child in node.children:
                if child.type == "navigation_expression":
                    text = self._node_text(child, source)
                    parts = text.rsplit(".", 1)
                    if len(parts) == 2:
                        receiver = parts[0]
                        callee = parts[1]
                    else:
                        callee = text
                    break
                elif child.type == "identifier" or child.type == "simple_identifier":
                    callee = self._node_text(child, source)
                    break

            if not callee:
                continue

            args: list[str] = []
            for child in node.children:
                if child.type == "value_arguments":
                    for arg_child in child.children:
                        if arg_child.type == "value_argument":
                            args.append(self._node_text(arg_child, source))
                        elif arg_child.type not in ("(", ")", ","):
                            text = self._node_text(arg_child, source).strip()
                            if text:
                                args.append(text)

            enclosing = self._find_enclosing_function(node, source, ("function_declaration",))
            enclosing_node = self._find_enclosing_node(node, ("function_declaration",))
            scope_types = self._kotlin_scope_types(enclosing_node, node, source)
            receiver_type = scope_types.get(receiver or "", "")
            argument_types = [
                self._infer_expression_type(argument, scope_types, kotlin=True) for argument in args
            ]
            calls.append(
                CallSite(
                    callee=callee,
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    arguments=args,
                    argument_types=argument_types,
                    receiver=receiver,
                    receiver_type=receiver_type,
                    in_function=enclosing,
                )
            )

        self._extract_kotlin_fallback_member_calls(
            functions,
            source,
            file_path,
            calls,
        )

        return FileAST(
            file_path=file_path,
            language=lang,
            functions=functions,
            classes=classes,
            imports=imports,
            calls=calls,
        )

    def _extract_kotlin_fallback_member_calls(
        self,
        functions: list[FunctionDef],
        source: bytes,
        file_path: str,
        calls: list[CallSite],
    ) -> None:
        """Recover member calls represented as ERROR/user_type by the grammar.

        The pinned tree-sitter-kotlin grammar can recover a valid expression
        such as ``port.run(value)`` without a ``call_expression`` node.  Keep
        the fallback function-bounded and deduplicate it against structural
        calls instead of silently losing Spring/Kotlin dispatch evidence.
        """

        text = source.decode("utf-8", errors="replace")
        lines = text.splitlines(keepends=True)
        existing = {(call.line, call.column, call.receiver, call.callee) for call in calls}
        member_call = re.compile(
            r"(?P<receiver>[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)*)"
            r"\s*\.\s*(?P<callee>[a-zA-Z_$][\w$]*)\s*"
            r"\((?P<arguments>[^()]*?)\)"
        )
        for function in functions:
            start = max(function.line_start - 1, 0)
            snippet = "".join(lines[start : function.line_end])
            scope_types = dict(zip(function.parameters, function.parameter_types, strict=False))
            for match in member_call.finditer(snippet):
                prefix = snippet[: match.start()]
                line = function.line_start + prefix.count("\n")
                line_prefix = prefix.rsplit("\n", 1)[-1]
                column = len(line_prefix)
                receiver = match.group("receiver")
                callee = match.group("callee")
                identity = (line, column, receiver, callee)
                if identity in existing:
                    continue
                arguments = self._split_kotlin_call_arguments(match.group("arguments"))
                calls.append(
                    CallSite(
                        callee=callee,
                        file_path=file_path,
                        line=line,
                        column=column,
                        arguments=arguments,
                        argument_types=[
                            self._infer_expression_type(
                                argument,
                                scope_types,
                                kotlin=True,
                            )
                            for argument in arguments
                        ],
                        receiver=receiver,
                        receiver_type=scope_types.get(receiver, ""),
                        in_function=function.name,
                    )
                )
                existing.add(identity)

    @staticmethod
    def _split_kotlin_call_arguments(value: str) -> list[str]:
        if not value.strip():
            return []
        result: list[str] = []
        start = 0
        depth = 0
        for index, character in enumerate(value):
            if character in "<[{":
                depth += 1
            elif character in ">]}" and depth:
                depth -= 1
            elif character == "," and depth == 0:
                result.append(value[start:index].strip())
                start = index + 1
        result.append(value[start:].strip())
        return [item for item in result if item]

    def _kotlin_func_name_node(self, node: Node, source: bytes) -> Node | None:
        for child in node.children:
            if child.type == "identifier":
                return child
        return None

    def _is_inside_class(self, node: Node) -> bool:
        current = node.parent
        while current:
            if current.type in ("class_body", "class_declaration"):
                return True
            current = current.parent
        return False

    def _extract_kotlin_param_details(
        self,
        node: Node,
        source: bytes,
    ) -> tuple[list[str], list[str], list[bool], bool]:
        params: list[str] = []
        types: list[str] = []
        defaults: list[bool] = []
        variadic = False
        for child in node.children:
            if child.type == "function_value_parameters":
                pending_vararg = False
                children = list(child.children)
                for index, param_child in enumerate(children):
                    if param_child.type == "parameter_modifiers":
                        pending_vararg = "vararg" in self._node_text(param_child, source)
                        continue
                    if param_child.type == "parameter":
                        text = self._node_text(param_child, source).strip()
                        match = re.search(
                            r"(?P<name>[A-Za-z_$][\w$]*)\s*:\s*"
                            r"(?P<type>[^=]+?)(?:\s*=|$)",
                            text,
                        )
                        if not match:
                            continue
                        params.append(match.group("name"))
                        types.append(match.group("type").strip())
                        defaults.append(
                            index + 1 < len(children) and children[index + 1].type == "="
                        )
                        variadic = variadic or pending_vararg
                        pending_vararg = False
        return params, types, defaults, variadic

    def _kotlin_scope_types(
        self,
        function: Node | None,
        call: Node,
        source: bytes,
    ) -> dict[str, str]:
        if function is None:
            return {}
        names, types, _, _ = self._extract_kotlin_param_details(function, source)
        scope = dict(zip(names, types, strict=True))
        for declaration in self._find_nodes(function, "property_declaration"):
            if declaration.start_byte > call.start_byte:
                continue
            text = self._node_text(declaration, source).strip()
            explicit = re.search(
                r"\b(?:val|var)\s+([A-Za-z_$][\w$]*)\s*:\s*"
                r"([^=\n]+)",
                text,
            )
            if explicit:
                scope[explicit.group(1)] = explicit.group(2).strip()
                continue
            inferred = re.search(
                r"\b(?:val|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)",
                text,
                re.DOTALL,
            )
            if inferred:
                inferred_type = self._infer_expression_type(inferred.group(2), scope, kotlin=True)
                if inferred_type:
                    scope[inferred.group(1)] = inferred_type
        return scope

    def _extract_kotlin_annotations(self, node: Node, source: bytes) -> list[str]:
        """Extract Kotlin annotations (e.g., @GetMapping, @PreAuthorize)."""
        annotations: list[str] = []
        # Kotlin tree-sitter: annotations are in modifiers child
        for child in node.children:
            if child.type == "modifiers":
                for mod in child.children:
                    if mod.type == "annotation":
                        text = self._node_text(mod, source).strip()
                        annotations.append(text)
        # Also check direct annotation children (varies by tree-sitter version)
        for child in node.children:
            if child.type == "annotation":
                text = self._node_text(child, source).strip()
                annotations.append(text)
        return annotations


# Extractor registry
_EXTRACTORS: dict[Lang, _BaseExtractor] = {}


def _get_extractor(lang: Lang) -> _BaseExtractor:
    if lang not in _EXTRACTORS:
        match lang:
            case Lang.PYTHON:
                _EXTRACTORS[lang] = _PythonExtractor()
            case Lang.JAVASCRIPT | Lang.TYPESCRIPT:
                _EXTRACTORS[lang] = _JavaScriptExtractor()
            case Lang.JAVA:
                _EXTRACTORS[lang] = _JavaExtractor()
            case Lang.GO:
                _EXTRACTORS[lang] = _GoExtractor()
            case Lang.RUST:
                _EXTRACTORS[lang] = _RustExtractor()
            case Lang.SWIFT:
                _EXTRACTORS[lang] = _SwiftExtractor()
            case Lang.KOTLIN:
                _EXTRACTORS[lang] = _KotlinExtractor()
    return _EXTRACTORS[lang]
