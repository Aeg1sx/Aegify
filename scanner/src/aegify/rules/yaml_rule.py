"""YAML-based custom rule loader and evaluator."""

from __future__ import annotations

import logging
import math
import re
from pathlib import Path
from typing import Any

import yaml

from aegify.graph_types import CodeGraph
from aegify.models import (
    EvidenceState,
    FileAST,
    Finding,
    FindingDisposition,
    Language,
    Severity,
    TaintFlow,
)
from aegify.rules.base import RuleDefinition, SecurityRule, register_rule
from aegify.rules.call_options import BooleanOptionSpec
from aegify.rules.cookie_credentials import matches_cookie_credentials
from aegify.scanner.python_deserialization import extended_loaders, reader
from aegify.scanner.python_process import process_input
from aegify.scanner.python_scope import PythonModules
from aegify.scanner.python_signing_keys import REDACTED_SIGNING_KEY, protected_lines

logger = logging.getLogger(__name__)

_FIXED_HTTP_ORIGIN_RE = re.compile(
    r"""(?ix)
    ^\s*[rubf]*[\"'`]
    https?://
    (?:\[[0-9a-f:.]+\]|[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)
    (?::\d{1,5})?
    [/?#]
    """
)

# Map string language names to Language enum
LANG_MAP: dict[str, Language] = {
    "python": Language.PYTHON,
    "javascript": Language.JAVASCRIPT,
    "typescript": Language.TYPESCRIPT,
    "java": Language.JAVA,
    "go": Language.GO,
    "rust": Language.RUST,
    "swift": Language.SWIFT,
    "kotlin": Language.KOTLIN,
}

SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}


class YAMLRule(SecurityRule):
    """A security rule loaded from a YAML definition."""

    def __init__(self, definition: RuleDefinition, spec: YAMLRuleSpec, raw_yaml: str = "") -> None:
        self.definition = definition
        self.spec = spec
        self.raw_yaml = raw_yaml
        # Authoring previews must not treat an early return at a detector's
        # internal cap as exhaustive evaluation. Reset for every evaluation.
        self.evaluation_limited = False

    def evaluate(
        self,
        file_asts: list[FileAST],
        call_graph: CodeGraph,
        taint_flows: list[TaintFlow],
    ) -> list[Finding]:
        self.evaluation_limited = False
        findings: list[Finding] = []

        # Taint-based detection
        if self.spec.taint:
            findings.extend(self._eval_taint(taint_flows, file_asts))

        # Pattern-based detection
        if self.spec.patterns:
            findings.extend(self._eval_patterns(file_asts))

        # Structured semantic detection. Broad lexical fallbacks for the same
        # rule may remain advisory while this evidence is CI-blocking.
        if self.spec.semantic:
            findings.extend(self._eval_semantic(file_asts))

        return findings

    def _eval_semantic(self, file_asts: list[FileAST]) -> list[Finding]:
        """Evaluate normalized same-function semantic evidence."""
        semantic = self.spec.semantic
        if semantic is not None and semantic.kind == "client_verify_option":
            return self._eval_tls(file_asts, http_only=True) + self._eval_go_client_options(
                file_asts
            )
        if semantic is not None and semantic.kind in {
            "python_tls_verification",
            "python_http_verify_option",
        }:
            return self._eval_tls(file_asts, http_only=semantic.kind == "python_http_verify_option")
        if semantic is not None and semantic.kind == "session_expiry":
            return self._eval_session_expiry(file_asts)
        if semantic is not None and semantic.kind == "javascript_session_mutation":
            session_findings: list[Finding] = []
            for ast in file_asts:
                if ast.language not in {Language.JAVASCRIPT, Language.TYPESCRIPT}:
                    continue
                mutations = ast.javascript_session_mutations
                if len(mutations) > self._MAX_REGEX_FINDINGS_PER_FILE:
                    self.evaluation_limited = True
                for line, snippet in mutations[: self._MAX_REGEX_FINDINGS_PER_FILE]:
                    session_findings.append(
                        self._create_finding(
                            file_path=ast.file_path,
                            line_start=line,
                            line_end=line,
                            code_snippet=snippet,
                            message=self.spec.message,
                            evidence_state=EvidenceState.CANDIDATE,
                            disposition=FindingDisposition.ADVISORY,
                        )
                    )
            return session_findings
        if semantic is not None and semantic.kind == "conditional_database_write":
            return self._eval_conditional_writes(file_asts)
        if semantic is not None and semantic.kind == "python_jinja_autoescape":
            return self._eval_jinja_autoescape(file_asts)
        if semantic is not None and semantic.kind == "python_jwt_signing_key":
            return self._eval_signing_keys(file_asts)
        if semantic is not None and semantic.kind == "credential_randomness":
            return self._eval_credential_randomness(file_asts)
        if semantic is not None and semantic.kind in {"python_yaml_loader", "python_pickle_input"}:
            return self._eval_deserialization(file_asts, semantic.kind)
        if semantic is not None and semantic.kind == "python_xml_configuration":
            return self._eval_xml_configuration(file_asts)
        if semantic is None or semantic.kind != "database_race":
            return []

        findings: list[Finding] = []
        for ast in file_asts:
            if self.definition.languages and ast.language not in self.definition.languages:
                continue
            try:
                source_lines = Path(ast.file_path).read_text(errors="replace").splitlines()
            except OSError:
                continue

            seen_functions: set[tuple[int, int]] = set()
            for function in ast.functions:
                bounds = (function.line_start, function.line_end)
                if bounds in seen_functions:
                    continue
                seen_functions.add(bounds)
                function_source = "\n".join(
                    source_lines[max(function.line_start - 1, 0) : function.line_end]
                )
                if semantic._defense_re.search(function_source):
                    continue

                calls = sorted(
                    (
                        call
                        for call in ast.calls
                        if function.line_start <= call.line <= function.line_end
                        and call.receiver
                        and semantic._receiver_re.search(call.receiver)
                    ),
                    key=lambda call: (call.line, call.column),
                )
                reads = [call for call in calls if semantic._read_callee_re.fullmatch(call.callee)]
                writes = [
                    call for call in calls if semantic._write_callee_re.fullmatch(call.callee)
                ]
                matched = False
                for read in reads:
                    for write in writes:
                        if write.line <= read.line:
                            continue
                        if write.line - read.line > semantic.max_lines_between:
                            continue
                        if semantic.same_receiver and write.receiver != read.receiver:
                            continue
                        segment = "\n".join(source_lines[read.line - 1 : write.line])
                        if not semantic._required_between_re.search(segment):
                            continue
                        message = self._safe_format(
                            self.spec.message,
                            source=f"{read.receiver}.{read.callee}",
                            source_line=read.line,
                            sink=f"{write.receiver}.{write.callee}",
                            sink_line=write.line,
                            source_type="database_read",
                            sink_type="database_write",
                            line=write.line,
                            file=ast.file_path,
                        )
                        findings.append(
                            self._create_finding(
                                file_path=ast.file_path,
                                line_start=write.line,
                                line_end=write.line,
                                code_snippet=segment,
                                message=message,
                                evidence_state=EvidenceState.REACHABLE,
                                disposition=FindingDisposition.BLOCKING,
                            )
                        )
                        matched = True
                        break
                    if matched:
                        break
                if len(findings) >= self._MAX_FINDINGS_PER_FILE:
                    self.evaluation_limited = True
                    break
        return findings

    def _eval_session_expiry(self, files: list[FileAST]) -> list[Finding]:
        messages = {
            "starlette": (
                "Starlette's session middleware is configured with max_age=None. The "
                "signer checks no maximum age on incoming session data."
            ),
            "express": (
                "express-session selects its built-in MemoryStore with no cookie expiry. "
                "This configuration supplies no expiry for stored session records."
            ),
            "servlet": (
                "This servlet call sets a non-positive inactivity interval. The session "
                "will not expire due to inactivity under this setting."
            ),
        }
        modules = PythonModules(files)
        findings = []
        for file in files:
            if self.definition.languages and file.language not in self.definition.languages:
                continue
            count = 0
            for item in file.session_expiry:
                if item.api == "starlette" and not all(
                    modules.external(file, pkg) for pkg in {"starlette", item.owner} if pkg
                ):
                    continue
                if count >= self._MAX_FINDINGS_PER_FILE:
                    self.evaluation_limited = True
                    break
                findings.append(
                    self._create_finding(
                        file_path=file.file_path,
                        line_start=item.line,
                        line_end=item.line,
                        code_snippet="",
                        message=messages[item.api],
                        omit_source_snippets=True,
                        evidence_state=EvidenceState.CANDIDATE,
                        disposition=FindingDisposition.ADVISORY,
                    )
                )
                count += 1
        return findings

    def _eval_conditional_writes(self, files: list[FileAST]) -> list[Finding]:
        findings = []
        for file in files:
            if self.definition.languages and file.language not in self.definition.languages:
                continue
            for idx, item in enumerate(file.conditional_writes):
                if idx >= self._MAX_FINDINGS_PER_FILE:
                    self.evaluation_limited = True
                    break
                target = "SQL table" if item.sql else "repository receiver"
                findings.append(
                    self._create_finding(
                        file_path=file.file_path,
                        line_start=item.line,
                        line_end=item.line,
                        code_snippet="",
                        message=(
                            f"The condition on line {item.condition_line} checks the result of the "
                            f"read on line {item.read_line}. The write on line {item.line} uses "
                            f"the same {target}. Verify transaction isolation or an atomic update."
                        ),
                        evidence_state=EvidenceState.REACHABLE
                        if item.saves_read_value
                        else EvidenceState.CANDIDATE,
                        disposition=FindingDisposition.BLOCKING
                        if item.saves_read_value
                        else FindingDisposition.ADVISORY,
                    )
                )
        return findings

    def _eval_deserialization(self, files: list[FileAST], kind: str) -> list[Finding]:
        findings = []
        extensions = extended_loaders(files)
        for file in files:
            if file.language != Language.PYTHON or (
                self.definition.languages and file.language not in self.definition.languages
            ):
                continue
            count = 0
            for call in file.calls:
                fact = reader(call, file)
                if not fact or (kind == "python_pickle_input") != (fact.mode == "pickle"):
                    continue
                registrations = extensions[file.repository_id]
                changed = fact.mode != "pickle" and (
                    fact.loader in registrations or "*" in registrations
                )
                if changed:
                    detail = (
                        "This repository extends the loader. "
                        "Review the registered constructors and resolvers."
                    )
                elif fact.mode == "restricted" or (fact.passive_input and fact.mode != "unknown"):
                    continue
                elif fact.mode == "unknown":
                    detail = (
                        "The loader could not be established. "
                        "Check the installed version and the loader supplied here."
                    )
                elif fact.mode == "full":
                    detail = (
                        "FullLoader supports additional Python types. "
                        "Review whether the input and enabled types are appropriate."
                    )
                elif fact.mode == "object":
                    detail = (
                        f"{fact.loader} permits Python object construction. "
                        "Verify the source of the input."
                    )
                else:
                    detail = (
                        "Pickle can reconstruct Python objects. "
                        "Verify the source and integrity of the input."
                    )
                if fact.deferred:
                    detail += " The stream is read when the returned iterator is consumed."
                if count >= self._MAX_FINDINGS_PER_FILE:
                    self.evaluation_limited = True
                    break
                findings.append(
                    self._create_finding(
                        file_path=file.file_path,
                        line_start=call.line,
                        line_end=call.line,
                        code_snippet="",
                        message=f"{fact.api} on line {call.line}. {detail}",
                        evidence_state=EvidenceState.CANDIDATE,
                        disposition=FindingDisposition.ADVISORY,
                    )
                )
                count += 1
        return findings

    def _eval_jinja_autoescape(self, files: list[FileAST]) -> list[Finding]:
        modules = PythonModules(files)
        findings = []
        for file in files:
            if (
                file.language != Language.PYTHON
                or (self.definition.languages and file.language not in self.definition.languages)
                or not modules.external(file, "jinja2")
            ):
                continue
            count = 0
            for fact in file.jinja_environments:
                if fact.use == "web_settings":
                    if not modules.external(file, "tornado"):
                        continue
                    context = "supplies the template environment in the web application's settings"
                else:
                    context = "loads an HTML template"
                if count >= self._MAX_FINDINGS_PER_FILE:
                    self.evaluation_limited = True
                    break
                condition = " when the caller omits its options" if fact.optional_options else ""
                finding = self._create_finding(
                    file.file_path,
                    fact.line,
                    fact.line,
                    "",
                    f"This Jinja environment leaves automatic HTML escaping off{condition} and "
                    f"{context} on line {fact.use_line}. Check how template values are supplied.",
                    evidence_state=EvidenceState.CANDIDATE,
                    disposition=FindingDisposition.ADVISORY,
                )
                finding.remediation = (
                    "Use select_autoescape or autoescape=True when rendering HTML templates."
                )
                findings.append(finding)
                count += 1
        return findings

    def _eval_signing_keys(self, file_asts: list[FileAST]) -> list[Finding]:
        modules = PythonModules(file_asts)
        findings = []
        for file in file_asts:
            seen = set()
            for key in file.python_signing_keys:
                if key.line in seen or not modules.external(file, key.api):
                    continue
                seen.add(key.line)
                findings.append(
                    self._create_finding(
                        file.file_path,
                        key.line,
                        key.end_line,
                        "",
                        f"A literal in source supplies the {key.algorithm} signing key for "
                        f"{key.api} on line {key.use_line}. Load the key from secret storage "
                        "and plan rotation if it was distributed.",
                        evidence_state=EvidenceState.REACHABLE,
                        disposition=FindingDisposition.ADVISORY,
                    )
                )
        return findings

    def _eval_go_client_options(self, files: list[FileAST]) -> list[Finding]:
        if self.definition.languages and Language.GO not in self.definition.languages:
            return []
        go_files = [file for file in files if file.language == Language.GO]
        shadowed = {
            Path(file.file_path).parent for file in go_files if file.go_package_declares_true
        }
        findings = []
        for file in go_files:
            if not file.go_tls_options or Path(file.file_path).parent in shadowed:
                continue
            if len(file.go_tls_options) > self._MAX_FINDINGS_PER_FILE:
                self.evaluation_limited = True
            for option in file.go_tls_options[: self._MAX_FINDINGS_PER_FILE]:
                finding = self._create_finding(
                    file.file_path,
                    option.line,
                    option.line,
                    "",
                    f"The inline crypto/tls.Config for {option.client} sets InsecureSkipVerify "
                    "to true and declares no custom verifier. This disables the client's "
                    "built-in certificate and hostname checks.",
                    evidence_state=EvidenceState.CANDIDATE,
                    disposition=FindingDisposition.ADVISORY,
                )
                finding.remediation = (
                    "Keep InsecureSkipVerify false. Configure RootCAs for a private CA."
                )
                findings.append(finding)
        return findings

    def _eval_tls(self, files: list[FileAST], *, http_only: bool) -> list[Finding]:
        modules = PythonModules(files)
        findings = []
        for file in files:
            if file.language != Language.PYTHON or (
                self.definition.languages and file.language not in self.definition.languages
            ):
                continue
            count = 0
            for fact in file.tls_settings:
                if http_only and (fact.mode != "http_option" or fact.option != "verify"):
                    continue
                if not modules.external(file, fact.api) or (
                    fact.mode == "unverified_context" and not modules.external(file, "ssl")
                ):
                    continue
                if count >= self._MAX_FINDINGS_PER_FILE:
                    self.evaluation_limited = True
                    break
                if fact.mode == "https_default":
                    message = (
                        "The standard library's default HTTPS context factory is assigned "
                        "ssl._create_unverified_context."
                    )
                    fix = "Remove the global override so HTTPS clients use the verified default."
                elif fact.mode == "http_option":
                    message = (
                        f"{fact.api} sets {fact.option}=False, disabling certificate "
                        "verification for HTTPS."
                    )
                    fix = (
                        f"Remove the explicit `{fact.option}=False` override. For a private "
                        "certificate authority, configure the client to trust its CA certificate."
                    )
                else:
                    message = (
                        f"{fact.api} receives an explicitly unverified TLS context."
                        if fact.mode == "unverified_context"
                        else f"{fact.api} uses the standard library's implicit mail-client "
                        "TLS context, which leaves the server certificate unverified."
                    )
                    fix = (
                        "Pass `context=ssl.create_default_context()` to validate the mail "
                        "server's certificate and hostname. Supply your CA file if required."
                    )
                finding = self._create_finding(
                    file_path=file.file_path,
                    line_start=fact.line,
                    line_end=fact.line,
                    code_snippet="",
                    message=message,
                    evidence_state=EvidenceState.CANDIDATE,
                    disposition=FindingDisposition.ADVISORY,
                )
                finding.remediation = fix
                findings.append(finding)
                count += 1
        return findings

    def _eval_xml_configuration(self, file_asts: list[FileAST]) -> list[Finding]:
        findings = []
        for file in file_asts:
            if file.language != Language.PYTHON or (
                self.definition.languages and file.language not in self.definition.languages
            ):
                continue
            count = 0
            for call in file.calls:
                xml = call.xml_invocation
                if (
                    not xml
                    or xml.fixed_input
                    or xml.mode not in {"entities_enabled", "parser_unknown"}
                ):
                    continue
                if count >= self._MAX_FINDINGS_PER_FILE:
                    self.evaluation_limited = True
                    break
                if xml.mode == "entities_enabled":
                    detail = (
                        f"External general entities were enabled on line {xml.configuration_line}."
                    )
                else:
                    detail = (
                        "The supplied parser's external-entity configuration could not be resolved."
                    )
                findings.append(
                    self._create_finding(
                        file_path=file.file_path,
                        line_start=call.line,
                        line_end=call.line,
                        code_snippet="",
                        message=(
                            f"{xml.api} on line {call.line} consumes XML. {detail} "
                            "Review the input and parser configuration."
                        ),
                        evidence_state=EvidenceState.CANDIDATE,
                        disposition=FindingDisposition.ADVISORY,
                    )
                )
                count += 1
        return findings

    def _eval_credential_randomness(self, file_asts: list[FileAST]) -> list[Finding]:
        findings = []
        for file in file_asts:
            if file.language not in {Language.PYTHON, Language.JAVA} or (
                self.definition.languages and file.language not in self.definition.languages
            ):
                continue
            generator_api = (
                "java.security.SecureRandom"
                if file.language == Language.JAVA
                else "the secrets module"
            )
            facts = file.credential_randomness
            if len(facts) > self._MAX_FINDINGS_PER_FILE:
                self.evaluation_limited = True
            for fact in facts[: self._MAX_FINDINGS_PER_FILE]:
                comparison = (
                    f" The comparison is on line {fact.comparison_line}."
                    if fact.comparison_line
                    else ""
                )
                findings.append(
                    self._create_finding(
                        file_path=file.file_path,
                        line_start=fact.use_line,
                        line_end=fact.use_line,
                        code_snippet="",
                        message=(
                            f"{fact.generator} on line {fact.generator_line} supplies the "
                            f"{fact.use} on line {fact.use_line}.{comparison} "
                            + (
                                f"The byte array is encoded on line {fact.encoding_line}. "
                                if fact.encoding_line
                                else ""
                            )
                            + f"Use {generator_api} for credential values."
                        ),
                        evidence_state=EvidenceState.REACHABLE,
                        disposition=FindingDisposition.ADVISORY,
                    )
                )
        return findings

    def _eval_taint(self, taint_flows: list[TaintFlow], file_asts: list[FileAST]) -> list[Finding]:
        """Evaluate taint-based rules."""
        findings: list[Finding] = []
        taint = self.spec.taint
        if not taint:
            return findings

        shell_states: dict[tuple[str, int, str], set[bool | None]] = {}
        if taint.subprocess_shell:
            modules = PythonModules(file_asts)
            for file in file_asts:
                if file.language == Language.PYTHON:
                    for call in file.calls:
                        if fact := process_input(call, file, modules):
                            key = (file.file_path, call.line, fact.api)
                            # An explicit interpreter can consume command text with shell=False.
                            mode = True if fact.command_parts else fact.shell
                            shell_states.setdefault(key, set()).add(mode)

        # Build file_path -> FileAST index for O(1) lookup (replaces O(n) linear scan)
        fp_index: dict[str, FileAST] = {a.file_path: a for a in file_asts}

        # Use pre-built sets for O(1) lookup
        sink_types = taint._sink_types_set
        source_types = taint._source_types_set

        # Pre-build language set for fast membership test
        rule_languages = set(self.definition.languages) if self.definition.languages else None

        for flow in taint_flows:
            # Filter by sink type (O(1) set lookup)
            if sink_types and flow.sink.sink_type not in sink_types:
                continue

            # Filter by source type (O(1) set lookup)
            if source_types and flow.source.source_type not in source_types:
                continue

            # Skip sanitized flows
            if flow.sanitized and not taint.ignore_sanitizers:
                continue

            # Filter by language using O(1) index lookup
            if rule_languages:
                file_ast = fp_index.get(flow.sink.file_path)
                if file_ast is None or file_ast.language not in rule_languages:
                    continue

            # Check sink function pattern (pre-compiled regex)
            if taint._sink_pattern_re:
                if not taint._sink_pattern_re.search(flow.sink.function):
                    continue

            # Only suppress when every matching invocation on this line proves shell=False.
            if taint.subprocess_shell and shell_states.get(
                (flow.sink.file_path, flow.sink.line, flow.sink.function)
            ) == {False}:
                continue

            # Check source pattern (pre-compiled regex)
            if taint._source_pattern_re:
                if not taint._source_pattern_re.search(flow.source.variable):
                    continue

            # A tainted path or query component on a statically fixed HTTP(S)
            # origin is not, by itself, SSRF. Keep authority-controlled URLs
            # blocking, but do not turn ordinary REST resource identifiers
            # into CWE-918 findings merely because they reach fetch().
            if self.definition.cwe_id == 918 and self._has_fixed_http_origin(flow, fp_index):
                continue

            replacement_review = (
                taint.review_regex_replacement and flow.sink.regex_replacement_review
            )
            findings.append(
                self._create_finding(
                    file_path=flow.sink.file_path,
                    line_start=flow.sink.line,
                    line_end=flow.sink.line,
                    code_snippet="",
                    message=self._safe_format(
                        self.spec.message,
                        source=flow.source.variable,
                        source_line=flow.source.line,
                        sink=flow.sink.function,
                        sink_line=flow.sink.line,
                        source_type=flow.source.source_type,
                        sink_type=flow.sink.sink_type,
                        line=flow.sink.line,
                        file=flow.sink.file_path,
                    )
                    + (
                        " A global replacement processes the regex metacharacters."
                        " Review its output before treating the pattern as unsafe."
                        if replacement_review
                        else ""
                    ),
                    taint_flow=flow,
                    evidence_state=EvidenceState.REACHABLE,
                    disposition=FindingDisposition.ADVISORY
                    if replacement_review
                    else taint.disposition,
                )
            )

        return findings

    @staticmethod
    def _has_fixed_http_origin(flow: TaintFlow, fp_index: dict[str, FileAST]) -> bool:
        """Return true when every matching sink on the line has a literal origin."""
        ast = fp_index.get(flow.sink.file_path)
        if ast is None or flow.sink.argument_index < 0:
            return False

        matching_calls = []
        for call in ast.calls:
            call_text = f"{call.receiver}.{call.callee}" if call.receiver else call.callee
            if call.line == flow.sink.line and call_text == flow.sink.function:
                matching_calls.append(call)
        if not matching_calls:
            return False

        argument_index = flow.sink.argument_index
        return all(
            len(call.arguments) > argument_index
            and _FIXED_HTTP_ORIGIN_RE.match(call.arguments[argument_index]) is not None
            for call in matching_calls
        )

    @staticmethod
    def _safe_format(template: str, **kwargs: Any) -> str:
        """Format message template, gracefully handling missing keys and brace literals."""
        try:
            return template.format(**kwargs)
        except KeyError, ValueError, IndexError:
            # Fallback: replace known placeholders manually
            result = template
            for key, val in kwargs.items():
                result = result.replace(f"{{{key}}}", str(val))
            return result

    # Maximum findings per rule per file to prevent explosion from broad patterns
    _MAX_FINDINGS_PER_FILE = 5
    # Regex patterns are noisier (secrets, logging), use a tighter cap
    _MAX_REGEX_FINDINGS_PER_FILE = 2

    def _eval_patterns(self, file_asts: list[FileAST]) -> list[Finding]:
        """Evaluate call and source pattern rules against parsed files."""
        findings: list[Finding] = []

        for ast in file_asts:
            # Filter by language
            if self.definition.languages and ast.language not in self.definition.languages:
                continue

            file_findings: list[Finding] = []
            source: str | None = None
            cap = self._MAX_FINDINGS_PER_FILE

            for pattern_spec in self.spec.patterns:
                # Skip empty patterns that would match everything
                if pattern_spec._is_empty_pattern:
                    continue
                if (
                    pattern_spec.has_language_constraint
                    and ast.language not in pattern_spec.languages
                ):
                    continue

                if pattern_spec.source_mode:
                    if source is None:
                        try:
                            source = Path(ast.file_path).read_text(errors="replace")
                        except OSError:
                            source = ""
                    file_findings.extend(self._match_source_pattern(ast, pattern_spec, source))
                    cap = min(cap, self._MAX_REGEX_FINDINGS_PER_FILE)
                else:
                    file_findings.extend(self._match_pattern(ast, pattern_spec))
                if len(file_findings) >= cap:
                    self.evaluation_limited = True
                    break

            findings.extend(file_findings[:cap])

        return findings

    def _match_source_pattern(
        self, ast: FileAST, pattern: PatternSpec, source: str
    ) -> list[Finding]:
        """Evaluate normalized source, sequence, negative, and lexical-taint rules."""
        if not source:
            return []
        if pattern._file_re and not pattern._file_re.search(ast.file_path):
            return []

        findings: list[Finding] = []
        lines = source.splitlines()
        hidden = protected_lines(ast.python_signing_keys)
        for base_line, segment in self._source_segments(ast, source, pattern.scope):
            matches = pattern.find_source_matches(segment)
            for start, matched_text in matches:
                line_num = base_line + segment.count("\n", 0, start)
                snippet = lines[max(0, line_num - 1 - 5) : min(len(lines), line_num + 5)]
                if hidden and any(
                    line_num <= n <= line_num + matched_text.count("\n") for n in hidden
                ):
                    matched_text = REDACTED_SIGNING_KEY
                msg = self._safe_format(
                    self.spec.message,
                    callee=matched_text[:80],
                    line=line_num,
                    file=ast.file_path,
                    source=matched_text[:80],
                    source_line=line_num,
                    sink=matched_text[:80],
                    sink_line=line_num,
                    source_type="lexical",
                    sink_type=pattern.pattern_type,
                )
                findings.append(
                    self._create_finding(
                        file_path=ast.file_path,
                        line_start=line_num,
                        line_end=line_num,
                        code_snippet="\n".join(snippet),
                        message=msg,
                        evidence_state=EvidenceState.CANDIDATE,
                        disposition=pattern.disposition,
                    )
                )
                if len(findings) >= self._MAX_REGEX_FINDINGS_PER_FILE:
                    self.evaluation_limited = True
                    return findings
        return findings

    @staticmethod
    def _source_segments(ast: FileAST, source: str, scope: str) -> list[tuple[int, str]]:
        """Return 1-based line offsets and text for file/function scoped rules."""
        if scope != "function" or not ast.functions:
            return [(1, source)]
        source_lines = source.splitlines(keepends=True)
        segments: list[tuple[int, str]] = []
        seen: set[tuple[int, int]] = set()
        for function in ast.functions:
            bounds = (function.line_start, function.line_end)
            if bounds in seen:
                continue
            seen.add(bounds)
            start = max(function.line_start - 1, 0)
            end = max(function.line_end, function.line_start)
            segments.append((function.line_start, "".join(source_lines[start:end])))
        return segments or [(1, source)]

    def _match_pattern(self, ast: FileAST, pattern: PatternSpec) -> list[Finding]:
        """Match a single pattern against a file AST."""
        findings: list[Finding] = []
        # Pre-check: if pattern requires args but no calls have args, skip early
        needs_args = pattern._args_match_re is not None or pattern._args_exclude_re is not None
        needs_context = bool(
            pattern._call_context_required_res or pattern._call_context_excluded_res
        )
        source = ""
        if needs_context:
            try:
                source = Path(ast.file_path).read_text(errors="replace")
            except OSError:
                return []

        for call in ast.calls:
            # Early termination when file cap reached
            if len(findings) >= self._MAX_FINDINGS_PER_FILE:
                self.evaluation_limited = True
                break

            # Early skip: if args pattern required but call has no arguments
            if needs_args and not call.arguments:
                continue

            callee_full = f"{call.receiver}.{call.callee}" if call.receiver else call.callee

            # Match function name (skip if match-all, use pre-compiled regex otherwise)
            if not pattern._callee_match_all and pattern._callee_re:
                matcher = (
                    pattern._callee_re.fullmatch
                    if pattern.callee_match_mode == "full"
                    else pattern._callee_re.search
                )
                if not matcher(callee_full) and not matcher(f"{callee_full}("):
                    continue

            if pattern.fetch_query_keys is not None and pattern.fetch_query_keys.isdisjoint(
                call.fetch_query_keys or ()
            ):
                continue

            args_text = " ".join(call.arguments)
            option_state = "unmodeled"
            if pattern.boolean_option is not None:
                option_state = pattern.boolean_option.state(call)
                if option_state not in pattern.boolean_option.states:
                    continue
            if pattern.args_match_index is not None:
                if pattern.args_match_index >= len(call.arguments):
                    continue
                args_text = call.arguments[pattern.args_match_index]

            # Match arguments (pre-compiled regex)
            if pattern._args_match_re:
                if pattern.cookie_credentials:
                    if not matches_cookie_credentials(
                        call.arguments, args_text, ast.language, call.callee, pattern._args_match_re
                    ):
                        continue
                elif not pattern._args_match_re.search(args_text):
                    continue

            if pattern._missing_args_res:
                if all(regex.search(args_text) for regex in pattern._missing_args_res):
                    continue

            # Negative match (pre-compiled regex)
            if pattern._args_exclude_re:
                if pattern._args_exclude_re.search(args_text):
                    continue

            # Match receiver (pre-compiled regex)
            if pattern._receiver_re:
                if not call.receiver or not pattern._receiver_re.search(call.receiver):
                    continue

            if needs_context:
                context = self._call_context_source(ast, source, call.line)
                if any(not regex.search(context) for regex in pattern._call_context_required_res):
                    continue
                if any(regex.search(context) for regex in pattern._call_context_excluded_res):
                    continue

            msg = self._safe_format(
                self.spec.message,
                callee=callee_full,
                line=call.line,
                file=ast.file_path,
                source=(
                    REDACTED_SIGNING_KEY
                    if ast.python_signing_keys
                    else " ".join(call.arguments)[:80] or callee_full
                ),
                source_line=call.line,
                sink=callee_full,
                sink_line=call.line,
                source_type="call_argument",
                sink_type="call",
                option_state=option_state,
            )

            findings.append(
                self._create_finding(
                    file_path=ast.file_path,
                    line_start=call.line,
                    line_end=call.line,
                    code_snippet="",
                    message=msg,
                    evidence_state=EvidenceState.CANDIDATE,
                    disposition=pattern.disposition,
                )
            )

        return findings

    @staticmethod
    def _call_context_source(ast: FileAST, source: str, line: int) -> str:
        """Return the smallest parsed function containing a call, or the file."""
        candidates = [
            function
            for function in ast.functions
            if function.line_start <= line <= function.line_end
        ]
        if not candidates:
            return source
        function = min(candidates, key=lambda item: item.line_end - item.line_start)
        lines = source.splitlines(keepends=True)
        start = max(function.line_start - 1, 0)
        end = max(function.line_end, function.line_start)
        return "".join(lines[start:end])


# --- YAML Spec Data Classes ---


class PatternSpec:
    """Normalized executable pattern from the compatibility YAML rule DSL."""

    _SOURCE_PRIMARY_FIELDS = (
        "regex_match",
        "annotation_match",
        "attribute_match",
        "class_match",
        "decorator_match",
        "import_match",
        "config_match",
        "content_match",
        "assignment_match",
    )
    _SOURCE_REQUIRED_FIELDS = (
        "must_contain",
        "context",
        "context_match",
        "context_check",
        "class_context",
        "method_match",
        "value_match",
        "param_type_match",
        "taint_source",
    )
    _SOURCE_EXCLUDED_FIELDS = (
        "negative_match",
        "exclude_match",
        "exclude_context",
        "missing_match",
        "missing_pattern",
        "missing_context",
        "missing_annotation",
        "missing_filter",
        "missing_attribute",
        "missing_sibling",
        "missing_header",
        "missing_validation",
        "block_missing",
    )
    _CALL_CONTEXT_REQUIRED_FIELDS = (
        "context",
        "context_match",
        "context_check",
        "class_context",
        "method_match",
        "value_match",
        "param_type_match",
        "taint_source",
    )
    _CALL_CONTEXT_EXCLUDED_FIELDS = (
        "exclude_context",
        "missing_match",
        "missing_pattern",
        "missing_context",
        "missing_annotation",
        "missing_filter",
        "missing_attribute",
        "missing_sibling",
        "missing_header",
        "missing_validation",
        "missing_check",
        "missing_transform",
        "missing_guard",
        "block_missing",
    )
    _SOURCE_ONLY_FIELDS = frozenset(
        _SOURCE_PRIMARY_FIELDS
        + _SOURCE_REQUIRED_FIELDS
        + _SOURCE_EXCLUDED_FIELDS
        + (
            "argument_check",
            "block_match",
            "decorator_absent",
            "entropy_threshold",
            "file_match",
            "multi_match",
            "sequence_match",
            "steps",
            "taint",
            "version_match",
        )
    )

    def __init__(self, data: dict[str, Any]) -> None:
        self.raw = dict(data)
        legacy_pattern = data.get("pattern")
        force_call_mode = False
        if (
            legacy_pattern
            and "pattern_type" not in data
            and "callee" not in data
            and "callee_match" not in data
        ):
            # A pattern paired with argument constraints describes one parsed
            # call. File-wide matching can otherwise combine a callee and an
            # argument expression from unrelated statements or functions.
            if any(
                field in data
                for field in (
                    "args_match",
                    "args_exclude",
                    "fetch_query_keys",
                    "missing_args",
                    "boolean_option",
                    *self._CALL_CONTEXT_REQUIRED_FIELDS,
                    *self._CALL_CONTEXT_EXCLUDED_FIELDS,
                )
            ):
                force_call_mode = True
                data = {**data, "pattern_type": "call", "callee": legacy_pattern}
            else:
                data = {**data, "pattern_type": "regex", "match": legacy_pattern}
        if "callee_chain" in data and not (data.get("callee") or data.get("callee_match")):
            chain = data["callee_chain"]
            if isinstance(chain, list) and len(chain) >= 2:
                data = {**data, "receiver": chain[0], "callee": chain[1]}
        if "receiver_match" in data and "receiver" not in data:
            data = {**data, "receiver": data["receiver_match"]}

        self.pattern_type = str(data.get("pattern_type") or "call")
        self.callee_match_mode = str(data.get("callee_match_mode") or "search")
        raw_disposition = str(data.get("disposition") or FindingDisposition.ADVISORY.value)
        try:
            self.disposition = FindingDisposition(raw_disposition)
        except ValueError:
            logger.warning(
                "Unsupported pattern disposition %r; using advisory",
                raw_disposition,
            )
            self.disposition = FindingDisposition.ADVISORY
        relational_source_pattern = bool(
            data.get("multi_match")
            or data.get("sequence_match")
            or data.get("steps")
            or isinstance(data.get("taint"), dict)
            or self.pattern_type in {"negative_check", "sequence", "taint"}
        )
        self.scope = str(data.get("scope") or ("function" if relational_source_pattern else "file"))
        self.max_lines_between = int(data.get("max_lines_between") or 50)
        self.entropy_threshold = float(data.get("entropy_threshold") or 0.0)
        self.callee: str | None = data.get("callee") or data.get("callee_match")
        self.receiver: str | None = data.get("receiver")
        keys = data.get("fetch_query_keys")
        self.fetch_query_keys: frozenset[str] | None = None
        if "fetch_query_keys" in data:
            if (
                not isinstance(keys, list)
                or not 1 <= len(keys) <= 128
                or not all(
                    isinstance(key, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", key)
                    for key in keys
                )
            ):
                raise ValueError("fetch_query_keys requires a bounded list of parameter names")
            self.fetch_query_keys = frozenset(key.lower() for key in keys)
        self.args_match: str | None = data.get("args_match")
        self.cookie_credentials = data.get("cookie_credentials", False)
        if not isinstance(self.cookie_credentials, bool) or (
            self.cookie_credentials and (not self.args_match or "args_match_index" in data)
        ):
            raise ValueError("cookie_credentials requires a boolean and an unindexed args_match")
        self.args_exclude: str | None = data.get("args_exclude")
        self.boolean_option = (
            BooleanOptionSpec.parse(data["boolean_option"]) if "boolean_option" in data else None
        )
        raw_args_match_index = data.get("args_match_index")
        self.args_match_index: int | None = None
        if raw_args_match_index is not None:
            try:
                parsed_index = int(raw_args_match_index)
            except TypeError, ValueError:
                logger.warning(
                    "Unsupported args_match_index %r; matching all arguments",
                    raw_args_match_index,
                )
            else:
                if parsed_index < 0:
                    logger.warning(
                        "Unsupported args_match_index %r; matching all arguments",
                        raw_args_match_index,
                    )
                else:
                    self.args_match_index = parsed_index
        declared_languages = self._string_values(data.get("languages"))
        self.has_language_constraint = bool(declared_languages)
        self.languages = [LANG_MAP[name] for name in declared_languages if name in LANG_MAP]

        explicit_source_type = self.pattern_type in {
            "regex",
            "negative_check",
            "sequence",
            "taint",
            "entropy",
        }
        has_structural_source_fields = any(
            field in data
            for field in (
                *self._SOURCE_PRIMARY_FIELDS,
                "argument_check",
                "block_match",
                "decorator_absent",
                "entropy_threshold",
                "file_match",
                "multi_match",
                "sequence_match",
                "steps",
                "taint",
                "version_match",
            )
        )
        has_source_fields = has_structural_source_fields or (
            not self.callee and any(field in data for field in self._SOURCE_ONLY_FIELDS)
        )
        callee_is_source_regex = bool(self.callee and "\\(" in self.callee and not force_call_mode)
        self.source_mode = explicit_source_type or has_source_fields or callee_is_source_regex

        regex_flags = re.IGNORECASE | re.MULTILINE
        flag_value = str(data.get("flags") or "")
        if data.get("multiline") or "s" in flag_value:
            regex_flags |= re.DOTALL
        self._regex_flags = regex_flags

        self._file_re = self._compile(data.get("file_match"))
        self._primary_res: list[re.Pattern[str]] = []
        self._required_res: list[re.Pattern[str]] = []
        self._excluded_res: list[re.Pattern[str]] = []
        self._sequence_res: list[re.Pattern[str]] = []
        self._block: tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]] | None = None
        self._decorator_absent: tuple[re.Pattern[str], re.Pattern[str]] | None = None
        self._argument_limit: int | None = None

        if self.source_mode:
            self._configure_source(data)

        self._call_context_required_res = (
            self._compile_many(
                [
                    value
                    for field in self._CALL_CONTEXT_REQUIRED_FIELDS
                    for value in self._string_values(data.get(field))
                ]
            )
            if not self.source_mode
            else []
        )
        self._call_context_excluded_res = (
            self._compile_many(
                [
                    value
                    for field in self._CALL_CONTEXT_EXCLUDED_FIELDS
                    for value in self._string_values(data.get(field))
                ]
            )
            if not self.source_mode
            else []
        )

        self._callee_match_all = self.callee in (".*", ".+", "^.*$", None)
        self._callee_re = (
            self._compile(self.callee)
            if self.callee and not self._callee_match_all and not self.source_mode
            else None
        )
        self._receiver_re = self._compile(self.receiver) if self.receiver else None
        self._args_match_re = self._compile(self.args_match) if self.args_match else None
        self._args_exclude_re = self._compile(self.args_exclude) if self.args_exclude else None
        self._missing_args_res = [
            regex
            for value in self._string_values(data.get("missing_args"))
            if (regex := self._compile(value)) is not None
        ]

        self._is_empty_pattern = not self.is_executable
        if self.callee_match_mode not in {"search", "full"}:
            logger.warning(
                "Unsupported callee_match_mode %r; using search",
                self.callee_match_mode,
            )
            self.callee_match_mode = "search"

    @property
    def is_executable(self) -> bool:
        if self.source_mode:
            if self.boolean_option is not None or self.fetch_query_keys is not None:
                return False
            return bool(
                self._primary_res
                or self._sequence_res
                or self._block
                or self._decorator_absent
                or (self._file_re and self._excluded_res)
            )
        return bool(
            (self.callee and not self._callee_match_all)
            or self.receiver
            or self.args_match
            or self.fetch_query_keys
            or self.args_exclude
            or self._missing_args_res
            or self.boolean_option is not None
        )

    def _configure_source(self, data: dict[str, Any]) -> None:
        primary_values: list[str] = []
        if self.pattern_type in {"regex", "negative_check", "entropy"}:
            primary_values.extend(self._string_values(data.get("match") or data.get("pattern")))
        if self.callee:
            primary_values.append(self.callee)
        if self.receiver:
            primary_values.append(self.receiver)
        for field in self._SOURCE_PRIMARY_FIELDS:
            primary_values.extend(self._string_values(data.get(field)))

        required_values: list[str] = []
        for field in self._SOURCE_REQUIRED_FIELDS:
            if field == "must_contain" and self.pattern_type == "negative_check":
                continue
            required_values.extend(self._string_values(data.get(field)))
        version = data.get("version_match")
        if version:
            required_values.extend(
                re.sub(r"(^|\|)[<>~=^]+", r"\1", value) for value in self._string_values(version)
            )
        if self.args_match:
            required_values.append(self.args_match)

        excluded_values: list[str] = []
        for field in self._SOURCE_EXCLUDED_FIELDS:
            excluded_values.extend(self._string_values(data.get(field)))
        excluded_values.extend(self._string_values(self.args_exclude))
        excluded_values.extend(self._string_values(data.get("missing_args")))
        excluded_values.extend(self._string_values(data.get("sanitizers")))
        if self.pattern_type == "negative_check":
            excluded_values.extend(self._string_values(data.get("must_contain")))

        multi = self._string_values(data.get("multi_match"))
        if multi:
            if not primary_values:
                primary_values.append(multi[0])
                multi = multi[1:]
            required_values.extend(multi)

        sequence = self._string_values(data.get("sequence_match"))
        if data.get("steps"):
            sequence.extend(
                value
                for step in data["steps"]
                if isinstance(step, dict)
                for value in self._string_values(step.get("match"))
            )

        raw_taint = data.get("taint")
        taint: dict[str, Any] = raw_taint if isinstance(raw_taint, dict) else data
        if self.pattern_type == "taint" or isinstance(raw_taint, dict):
            source_values = self._string_values(taint.get("source"))
            sink_values = self._string_values(taint.get("sink"))
            sequence = [*source_values, *sink_values]
            excluded_values.extend(self._string_values(taint.get("missing_sanitizer")))
            excluded_values.extend(self._string_values(taint.get("sanitizers")))

        block = data.get("block_match")
        if isinstance(block, dict):
            start = self._compile(block.get("start"))
            end = self._compile(block.get("end"))
            missing = self._compile(block.get("missing"))
            if start and end and missing:
                self._block = (start, end, missing)

        absent = data.get("decorator_absent")
        if isinstance(absent, dict):
            function = self._compile(absent.get("function_pattern"))
            decorator = self._compile(absent.get("expected_decorator"))
            if function and decorator:
                self._decorator_absent = (function, decorator)

        argument_check = data.get("argument_check")
        if isinstance(argument_check, dict) and "iterations_below" in argument_check:
            self._argument_limit = int(argument_check["iterations_below"])

        self._primary_res = self._compile_many(primary_values)
        self._required_res = self._compile_many(required_values)
        self._excluded_res = self._compile_many(excluded_values)
        self._sequence_res = self._compile_many(sequence)

    def find_source_matches(self, source: str) -> list[tuple[int, str]]:
        """Return source offsets and evidence text for this pattern."""
        if self._block:
            start_re, end_re, missing_re = self._block
            start = start_re.search(source)
            if not start:
                return []
            end = end_re.search(source, start.end())
            block = source[start.start() : end.end() if end else len(source)]
            if missing_re.search(block):
                return []
            return [(start.start(), start.group(0))]

        if self._decorator_absent:
            function_re, decorator_re = self._decorator_absent
            matches: list[tuple[int, str]] = []
            for match in function_re.finditer(source):
                prefix_start = max(0, source.rfind("\n", 0, match.start() - 1) - 500)
                prefix = source[prefix_start : match.start()]
                if not decorator_re.search(prefix):
                    matches.append((match.start(), match.group(0)))
            return matches[:2]

        if self._sequence_res:
            position = 0
            first: re.Match[str] | None = None
            previous_line = 1
            for regex in self._sequence_res:
                sequence_match = regex.search(source, position)
                if not sequence_match:
                    return []
                line = source.count("\n", 0, sequence_match.start()) + 1
                if first is not None and line - previous_line > self.max_lines_between:
                    return []
                first = first or sequence_match
                previous_line = line
                position = sequence_match.end()
            assert first is not None
            if any(regex.search(source) for regex in self._excluded_res):
                return []
            return [(first.start(), first.group(0))]

        if any(not regex.search(source) for regex in self._required_res):
            return []
        if any(regex.search(source) for regex in self._excluded_res):
            return []

        if self._primary_res:
            candidates = list(self._primary_res[0].finditer(source))
            for required_primary in self._primary_res[1:]:
                if not required_primary.search(source):
                    return []
        elif self._file_re:
            return [(0, "file")]
        else:
            return []

        results: list[tuple[int, str]] = []
        for match in candidates:
            evidence = match.group(0)
            if self._argument_limit is not None:
                line_end = source.find("\n", match.start())
                line_text = source[match.start() : line_end if line_end >= 0 else len(source)]
                numbers = [int(value) for value in re.findall(r"\b\d[\d_]*\b", line_text)]
                if not numbers or min(numbers) >= self._argument_limit:
                    continue
            if self.entropy_threshold and self._entropy(evidence) < self.entropy_threshold:
                continue
            results.append((match.start(), evidence))
            if len(results) >= 2:
                break
        return results

    @staticmethod
    def _entropy(value: str) -> float:
        if not value:
            return 0.0
        counts = {char: value.count(char) for char in set(value)}
        length = len(value)
        return -sum((count / length) * math.log2(count / length) for count in counts.values())

    @staticmethod
    def _string_values(value: Any) -> list[str]:
        if isinstance(value, str):
            return [value]
        if isinstance(value, list):
            return [str(item) for item in value if isinstance(item, (str, int, float))]
        return []

    def _compile(self, value: Any) -> re.Pattern[str] | None:
        if not isinstance(value, str) or not value:
            return None
        try:
            return re.compile(value, self._regex_flags)
        except re.error as error:
            logger.warning("Invalid rule regex %r: %s", value, error)
            return None

    def _compile_many(self, values: list[str]) -> list[re.Pattern[str]]:
        return [regex for value in values if (regex := self._compile(value)) is not None]


class TaintSpec:
    """Specification for taint-based matching."""

    def __init__(self, data: dict[str, Any]) -> None:
        if errors := self.validation_errors(data):
            raise ValueError("; ".join(errors))
        self.sink_types: list[str] = data.get("sink_types", [])
        self.source_types: list[str] = data.get("source_types", [])
        self.sink_pattern: str | None = data.get("sink_pattern")
        self.source_pattern: str | None = data.get("source_pattern")
        self.subprocess_shell: bool = data.get("subprocess_shell", False)
        self.review_regex_replacement: bool = data.get("review_regex_replacement", False)
        self.ignore_sanitizers: bool = data.get("ignore_sanitizers", False)
        self.disposition = FindingDisposition(data.get("disposition", "blocking"))
        # Pre-compile regex patterns for performance
        self._sink_pattern_re: re.Pattern[str] | None = (
            re.compile(self.sink_pattern, re.IGNORECASE) if self.sink_pattern else None
        )
        self._source_pattern_re: re.Pattern[str] | None = (
            re.compile(self.source_pattern, re.IGNORECASE) if self.source_pattern else None
        )
        # Pre-build sets for O(1) lookup
        self._sink_types_set: set[str] = set(self.sink_types)
        self._source_types_set: set[str] = set(self.source_types)

    @staticmethod
    def validation_errors(data: object) -> list[str]:
        if not isinstance(data, dict):
            return ["taint must be a mapping"]
        supported = {
            "sink_types",
            "source_types",
            "sink_pattern",
            "source_pattern",
            "ignore_sanitizers",
            "subprocess_shell",
            "review_regex_replacement",
            "disposition",
        }
        errors = []
        if any(key not in supported for key in data):
            errors.append(
                "unsupported taint field; use source_types/sink_types "
                "or source_pattern/sink_pattern"
            )
        selectors = False
        for key in ("sink_types", "source_types"):
            if key not in data:
                continue
            value = data[key]
            if (
                not isinstance(value, list)
                or len(value) > 100
                or any(
                    not isinstance(item, str) or not item.strip() or len(item) > 256
                    for item in value
                )
            ):
                errors.append(f"{key} must be a bounded list of nonempty type names")
            else:
                selectors = selectors or bool(value)
        for key in ("sink_pattern", "source_pattern"):
            if key not in data:
                continue
            value = data[key]
            if not isinstance(value, str) or not value or len(value) > 4096:
                errors.append(f"{key} must be a nonempty pattern of at most 4096 characters")
                continue
            try:
                re.compile(value)
            except re.error, OverflowError, RecursionError:
                errors.append(f"{key} is not a valid regular expression")
            else:
                selectors = True
        for option in ("subprocess_shell", "review_regex_replacement"):
            if option in data and type(data[option]) is not bool:
                errors.append(f"{option} must be a boolean")
        if "ignore_sanitizers" in data and type(data["ignore_sanitizers"]) is not bool:
            errors.append("ignore_sanitizers must be a YAML boolean")
        if data.get("disposition", "blocking") not in ("blocking", "advisory"):
            errors.append("taint disposition must be advisory or blocking")
        if not selectors:
            errors.append("taint needs at least one source or sink selector")
        return errors


class SemanticSpec:
    """Normalized structured evidence detector configuration."""

    FIXED_KINDS = {
        "client_verify_option",
        "session_expiry",
        "javascript_session_mutation",
        "conditional_database_write",
        "python_tls_verification",
        "python_http_verify_option",
        "credential_randomness",
        "python_jwt_signing_key",
        "python_jinja_autoescape",
        "python_xml_configuration",
        "python_yaml_loader",
        "python_pickle_input",
    }

    def __init__(self, data: dict[str, Any]) -> None:
        self.kind = str(data.get("kind") or "")
        self._fixed_spec = self.kind in self.FIXED_KINDS and set(data) == {"kind"}
        self.same_receiver = bool(data.get("same_receiver", True))
        self.max_lines_between = int(data.get("max_lines_between") or 20)
        self.read_callee = str(data.get("read_callee") or "")
        self.write_callee = str(data.get("write_callee") or "")
        self.receiver_match = str(data.get("receiver_match") or "")
        self.required_between = str(data.get("required_between") or "")
        self.defense_match = str(data.get("defense_match") or "")
        self._read_callee_re = re.compile(self.read_callee, re.IGNORECASE)
        self._write_callee_re = re.compile(self.write_callee, re.IGNORECASE)
        self._receiver_re = re.compile(self.receiver_match, re.IGNORECASE)
        self._required_between_re = re.compile(self.required_between, re.IGNORECASE)
        self._defense_re = re.compile(self.defense_match, re.IGNORECASE)

    @property
    def is_executable(self) -> bool:
        return self._fixed_spec or bool(
            self.kind == "database_race"
            and self.read_callee
            and self.write_callee
            and self.receiver_match
            and self.required_between
            and self.defense_match
            and self.max_lines_between > 0
        )


class YAMLRuleSpec:
    """Full specification parsed from a YAML rule definition."""

    def __init__(self, data: dict[str, Any]) -> None:
        default_msg = "Security finding detected at {sink} (line {sink_line})"
        self.message: str = data.get("message", default_msg)
        self.taint: TaintSpec | None = None
        self.semantic: SemanticSpec | None = None
        self.patterns: list[PatternSpec] = []

        if "taint" in data:
            self.taint = TaintSpec(data["taint"])
        if isinstance(data.get("semantic"), dict):
            semantic = SemanticSpec(data["semantic"])
            if semantic.is_executable:
                self.semantic = semantic
            else:
                logger.warning("Rule %s has a non-executable semantic detector", data.get("id"))

        rule_id = data.get("id", "<unknown>")
        for p in data.get("patterns", []):
            spec = PatternSpec(p)
            if spec._is_empty_pattern:
                logger.warning(
                    "Rule %s has a match-all pattern with no filters (callee=%r) - "
                    "skipping to prevent false positive explosion",
                    rule_id,
                    spec.callee,
                )
            self.patterns.append(spec)


# --- Loader ---


def load_yaml_rules(path: Path) -> list[YAMLRule]:
    """Load rules from a YAML file or directory of YAML files."""
    rules: list[YAMLRule] = []

    if path.is_file():
        rules.extend(_load_rules_from_file(path))
    elif path.is_dir():
        for f in sorted(path.glob("**/*.yml")):
            rules.extend(_load_rules_from_file(f))
        for f in sorted(path.glob("**/*.yaml")):
            rules.extend(_load_rules_from_file(f))

    logger.info("Loaded %d YAML rules from %s", len(rules), path)
    return rules


def _load_rules_from_file(path: Path) -> list[YAMLRule]:
    """Load rules from a single YAML file."""
    rules: list[YAMLRule] = []

    try:
        with open(path) as f:
            data = yaml.safe_load(f)
    except Exception as e:
        logger.error("Failed to load YAML rules from %s: %s", path, e)
        return rules

    if not data:
        return rules

    # Support single rule or list of rules
    rule_list: list[dict[str, Any]] = []
    if isinstance(data, list):
        rule_list = data
    elif isinstance(data, dict):
        if "rules" in data:
            rule_list = data["rules"]
        else:
            rule_list = [data]

    for rule_data in rule_list:
        try:
            rule = _parse_rule(rule_data)
            if rule is not None:
                rules.append(rule)
        except Exception as e:
            logger.error("Failed to parse YAML rule in %s: %s", path, e)

    return rules


def _parse_rule(data: dict[str, Any]) -> YAMLRule | None:
    """Parse a single rule definition from YAML data.

    Returns None if the rule specifies languages that are all unsupported
    (e.g. csharp, ruby, php) — those rules cannot match any scanned file.
    """
    rule_id = data["id"]
    if data.get("enabled") is False:
        logger.info("Skipping disabled reference-only rule %s", rule_id)
        return None
    raw_languages = data.get("languages", [])
    languages = [LANG_MAP[lang] for lang in raw_languages if lang in LANG_MAP]

    # If YAML specified languages but NONE resolved, this rule can never match
    if raw_languages and not languages:
        logger.info(
            "Skipping rule %s: all specified languages %s are unsupported",
            rule_id,
            raw_languages,
        )
        return None

    severity = SEVERITY_MAP.get(data.get("severity", "medium"), Severity.MEDIUM)

    definition = RuleDefinition(
        id=rule_id,
        name=data.get("name", rule_id),
        description=data.get("description", ""),
        severity=severity,
        default_confidence=data.get("confidence", 0.7),
        languages=languages,
        cwe_id=data.get("cwe_id"),
        owasp_category=data.get("owasp_category"),
        masvs_category=data.get("masvs_category"),
        requires_taint_path=bool(data.get("taint")),
        llm_verify_threshold=data.get("llm_verify_threshold", 0.7),
        defense_patterns=data.get("defense_patterns", []),
    )

    spec = YAMLRuleSpec(data)
    # Serialize back to YAML for dashboard display
    import yaml as _yaml

    raw_yaml = _yaml.dump(data, default_flow_style=False, allow_unicode=True, sort_keys=False)
    return YAMLRule(definition=definition, spec=spec, raw_yaml=raw_yaml)


def load_and_register_yaml_rules(path: Path) -> int:
    """Load YAML rules and register them in the global registry."""
    rules = load_yaml_rules(path)
    for rule in rules:
        register_rule(rule)
    return len(rules)
