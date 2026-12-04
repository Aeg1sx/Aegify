"""Core data models for Aegify."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, ClassVar, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from aegify.gateway_coordinates import MAX_PATHS, retained_host, retained_path


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(StrEnum):
    NEW = "new"
    CONFIRMED = "confirmed"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    VERIFIED = "verified"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


class EvidenceState(StrEnum):
    """Strength of the evidence attached to a finding."""

    CANDIDATE = "candidate"
    REACHABLE = "reachable"
    OBSERVED = "observed"
    IMPACT_PROVEN = "impact_proven"


class FindingDisposition(StrEnum):
    """Whether a finding may fail a CI security gate."""

    ADVISORY = "advisory"
    BLOCKING = "blocking"


class AIReviewVerdict(StrEnum):
    """Non-authoritative AI recommendation for a finding."""

    LIKELY_TRUE_POSITIVE = "likely_true_positive"
    LIKELY_FALSE_POSITIVE = "likely_false_positive"
    NEEDS_REVIEW = "needs_review"


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class Language(StrEnum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    JAVA = "java"
    GO = "go"
    RUST = "rust"
    SWIFT = "swift"
    KOTLIN = "kotlin"
    WRANGLER = "wrangler"


# --- AST / Call Graph Models ---


class ParseDiagnostic(BaseModel):
    """Source locations where the parser recovered incomplete structure."""

    file_path: str
    kind: Literal["error", "missing", "invalid_encoding"]
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)


class SessionWrite(BaseModel):
    """A Flask session subscript write resolved to its lexical import."""

    function_line: int
    line: int
    expression: str
    field: Literal["key", "identity"]


class PythonRequestBodyRead(BaseModel):
    function_line: int
    line: int
    expression: str
    pattern: str


class FlaskBodyPart(BaseModel):
    """A selected body operand at the statement where Python reads its value."""

    line: int
    expression: str
    text_context: bool = True
    request_source: str = ""
    source_line: int = 0
    html_text_filter_line: int = 0
    substitution_lines: list[int] = Field(default_factory=list)


class FlaskResponse(BaseModel):
    """A potentially HTML-producing view return and its contributing operands."""

    function_line: int
    return_line: int
    construction_line: int = 0
    binding: Literal["declared", "imported", "injected"]
    router: str = ""
    parts: list[FlaskBodyPart]


class GoClientTLSOption(BaseModel):
    client: str
    line: int = Field(ge=1)


class PythonTLSSetting(BaseModel):
    """A statically identified client or process-wide TLS configuration."""

    api: str
    mode: Literal["http_option", "implicit_context", "unverified_context", "https_default"]
    line: int
    option: str = ""


class PythonSigningKey(BaseModel):
    """Literal source and signing call coordinates, without the key material."""

    api: str
    algorithm: str
    line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    column: int = Field(ge=0)
    end_column: int = Field(ge=0)
    use_line: int = Field(ge=1)


class CredentialRandomness(BaseModel):
    """Source and use of a standard-library PRNG value in a credential operation."""

    generator: str
    generator_line: int
    use: str
    use_line: int
    comparison_line: int | None = None
    encoding_line: int | None = None


type WranglerStorageCollection = Literal["kv_namespaces", "d1_databases", "r2_buckets"]
type WranglerPreviewCollection = WranglerStorageCollection | Literal["queues.producers"]
type WranglerRuleKind = Literal[
    "plaintext_binding", "version_urls", "shared_remote_storage", "shared_preview_resource"
]
WRANGLER_STORAGE_FIELDS: dict[WranglerStorageCollection, tuple[str, str]] = {
    "kv_namespaces": ("id", "preview_id"),
    "d1_databases": ("database_id", "preview_database_id"),
    "r2_buckets": ("bucket_name", "preview_bucket_name"),
}
WRANGLER_PREVIEW_FIELDS: dict[WranglerPreviewCollection, str] = {
    **{collection: names[0] for collection, names in WRANGLER_STORAGE_FIELDS.items()},
    "queues.producers": "queue",
}


class WranglerStorageMatch(BaseModel):
    """Locations of a development selector and a matching deployment declaration."""

    collection: WranglerStorageCollection
    index: int = Field(ge=0)
    uses_preview: bool
    selector_line: int = Field(gt=0)
    peer_scope: str
    peer_index: int = Field(ge=0)
    peer_line: int = Field(gt=0)


class WranglerPreviewMatch(BaseModel):
    """Primary fields in a Worker Preview and its selected Worker's deployment."""

    collection: WranglerPreviewCollection
    index: int = Field(ge=0)
    peer_scope: str
    peer_index: int = Field(ge=0)
    peer_line: int = Field(gt=0)


class WranglerSetting(BaseModel):
    """A configuration observation containing only setting names and source locations."""

    kind: WranglerRuleKind
    scope: str
    line: int = Field(ge=1)
    binding: str = ""
    workers_dev_line: int | None = None
    preview_urls_line: int | None = None
    storage_match: WranglerStorageMatch | None = None
    preview_match: WranglerPreviewMatch | None = None


class PythonHostCheck(BaseModel):
    parser: str
    component: str
    comparison: str
    line: int
    end_line: int


class PythonDirectoryCheck(BaseModel):
    api: str
    line: int
    end_line: int
    comparison_line: int


class ConditionalWrite(BaseModel):
    read_line: int = Field(gt=0)
    condition_line: int = Field(gt=0)
    line: int = Field(gt=0)
    sql: bool
    saves_read_value: bool = False


class SessionExpiry(BaseModel):
    line: int = Field(gt=0)
    api: Literal["starlette", "express", "servlet"]
    owner: Literal["starlette", "fastapi", ""] = ""


class JinjaEnvironment(BaseModel):
    line: int
    use_line: int
    use: Literal["html_template", "web_settings"]
    optional_options: bool = False


class PythonReadLimit(BaseModel):
    method: str
    line: int
    end_line: int
    guard_line: int


class FileAST(BaseModel):
    """Parsed AST for a single file."""

    file_path: str
    language: Language
    functions: list[FunctionDef] = Field(default_factory=list)
    classes: list[ClassDef] = Field(default_factory=list)
    imports: list[ImportInfo] = Field(default_factory=list)
    calls: list[CallSite] = Field(default_factory=list)
    python_request_body_reads: list[PythonRequestBodyRead] | None = None
    python_host_checks: list[PythonHostCheck] = Field(default_factory=list)
    python_directory_checks: list[PythonDirectoryCheck] = Field(default_factory=list)
    python_read_limits: list[PythonReadLimit] = Field(default_factory=list)
    python_ldap_factories: dict[str, str] = Field(default_factory=dict)
    python_regex_resolved: bool = False
    python_redirect_resolved: bool = False
    python_process_resolved: bool = False
    python_custom_request_data: bool = False
    python_stdin_resolved: bool = False
    python_file_access_resolved: bool = False
    python_deserialization_resolved: bool = False
    python_yaml_extensions: list[str] = Field(default_factory=list)
    python_stored_reads: list[PythonStoredRead] = Field(default_factory=list)
    session_writes: list[SessionWrite] = Field(default_factory=list)
    javascript_session_mutations: list[tuple[int, str]] = Field(default_factory=list)
    flask_routers: list[str] = Field(default_factory=list)
    flask_responses: list[FlaskResponse] = Field(default_factory=list)
    conditional_writes: list[ConditionalWrite] = Field(default_factory=list)
    session_expiry: list[SessionExpiry] = Field(default_factory=list)
    jinja_environments: list[JinjaEnvironment] = Field(default_factory=list)
    python_signing_keys: list[PythonSigningKey] = Field(default_factory=list)
    credential_randomness: list[CredentialRandomness] = Field(default_factory=list)
    go_package_declares_true: bool = False
    go_tls_options: list[GoClientTLSOption] = Field(default_factory=list)
    tls_settings: list[PythonTLSSetting] = Field(default_factory=list)
    wrangler_settings: list[WranglerSetting] = Field(default_factory=list)
    repository_id: str = ""
    module_path: str = ""
    source_digest: str = ""
    parser_grammar: str = ""
    parse_error_count: int = 0
    parse_diagnostics: list[ParseDiagnostic] = Field(default_factory=list)
    query_expression_limit_count: int = 0


type PythonParameterKind = Literal[
    "positional_only", "regular", "varargs", "keyword_only", "kwargs"
]


class FunctionDef(BaseModel):
    """Function/method definition extracted from AST."""

    name: str
    qualified_name: str  # module.class.method
    file_path: str
    line_start: int
    line_end: int
    parameters: list[str] = Field(default_factory=list)
    source_columns: tuple[int, int] | None = None
    javascript_scope: tuple[int, int, int, int] | None = None
    javascript_constant_return: bool = False
    javascript_regex_replacement: bool = False
    parameter_lines: dict[str, int] = Field(default_factory=dict)
    python_parameter_kinds: list[PythonParameterKind] = Field(default_factory=list)
    parameter_types: list[str] = Field(default_factory=list)
    parameter_defaults: list[bool] = Field(default_factory=list)
    variadic: bool = False
    return_type: str = ""
    decorators: list[str] = Field(default_factory=list)
    is_method: bool = False
    class_name: str | None = None
    # Repository-aware identity is optional for backwards-compatible single-repo
    # scans. Workspace scans populate these fields so same-named symbols in
    # different repositories cannot collapse into one call-graph node.
    repository_id: str = ""
    module_path: str = ""
    symbol_id: str = ""
    language: Language | None = None

    @property
    def callable_descriptor(self) -> str:
        """Stable source descriptor used to distinguish JVM overloads."""

        types = list(self.parameter_types[: len(self.parameters)])
        types.extend("?" for _ in range(len(self.parameters) - len(types)))
        normalized = [self._normalize_type(value) for value in types]
        if self.variadic and normalized:
            normalized[-1] = normalized[-1].removesuffix("[]") + "..."
        return f"({','.join(normalized)})"

    @property
    def callable_name(self) -> str:
        return f"{self.qualified_name}{self.callable_descriptor}"

    @staticmethod
    def _normalize_type(value: str) -> str:
        candidate = re.sub(r"@[A-Za-z_$][\w$]*(?:\([^)]*\))?", "", value)
        candidate = re.sub(r"\s+", "", candidate).strip()
        return candidate or "?"


class ClassDef(BaseModel):
    """Class definition extracted from AST."""

    name: str
    file_path: str
    line_start: int
    line_end: int
    base_classes: list[str] = Field(default_factory=list)
    methods: list[FunctionDef] = Field(default_factory=list)
    decorators: list[str] = Field(default_factory=list)


class ImportInfo(BaseModel):
    """Import statement information."""

    module: str
    names: list[str] = Field(default_factory=list)
    alias: str | None = None
    # Local identifier -> exported/original identifier. This preserves
    # ``foo as bar`` semantics without changing the legacy ``names`` field.
    bindings: dict[str, str] = Field(default_factory=dict)
    line: int = 0


class BooleanOption(BaseModel):
    """One ordered literal property; an unknown name may overwrite any key."""

    name: str | None = None
    state: Literal["true", "false", "unknown"] = "unknown"


class CallArgument(BaseModel):
    """Bounded syntax facts, without executing or resolving application values."""

    kind: Literal["positional", "keyword", "spread", "keyword_spread", "unknown"]
    name: str = ""
    state: Literal["true", "false", "unknown"] = "unknown"
    options: list[BooleanOption] | None = None


class PythonStoredRead(BaseModel):
    """A snapshot of a known slot or key. An empty value name denotes a literal."""

    function_line: int
    write_line: int
    value_name: str
    read_line: int
    target: str


class XMLInvocation(BaseModel):
    """The resolved XML API, selected source argument and parser configuration."""

    api: str
    argument_index: int = Field(ge=0)
    mode: Literal["xpath", "entities_enabled", "entities_disabled", "parser_unknown"]
    configuration_line: int | None = None
    fixed_input: bool = False
    quoted_value_constrained: bool = False


class PythonFileAccess(BaseModel):
    """A filesystem API and the operands that select its paths (-1 for the receiver)."""

    api: str
    path_indices: list[int]
    sink_type: Literal["file_access", "file_metadata"] = "file_access"
    cli_path_origin_line: int | None = None


class LDAPFilterOperand(BaseModel):
    index: int = Field(ge=0)
    value_encoder: str = ""


class PythonLDAPSearch(BaseModel):
    factory: str
    ldap3_filter: LDAPFilterOperand | None = None
    python_ldap_filter: LDAPFilterOperand | None = None


class PythonCallOperand(BaseModel):
    api: str
    argument_index: int = Field(ge=0)


class PythonRegexPattern(PythonCallOperand):
    escaped_request_text: bool = False


class PythonRedirect(PythonCallOperand):
    validator: str = ""


class PythonCodeInput(BaseModel):
    """The source operand of a resolved Python built-in eval or exec call."""

    api: Literal["builtins.eval", "builtins.exec"]
    literal_constraint: Literal["", "quoted_text", "repr_text"] = ""
    runtime_text_check: bool = False


class PythonProcessPart(BaseModel):
    """An interpreter command expression at the statement that evaluates it."""

    line: int = Field(gt=0)
    expression: str


class PythonProcessInput(BaseModel):
    api: str
    argument_index: int | None = Field(default=None, ge=0)
    shell: bool | None = None
    command_parts: list[PythonProcessPart] = Field(default_factory=list)
    git_diff_revision_only: bool = False
    git_merge_base_revision_only: bool = False


class PythonDeserialization(BaseModel):
    """Resolved input, loader policy and optional proof of a passive local value."""

    api: str
    argument_index: int | None = Field(default=None, ge=0)
    mode: Literal["pickle", "object", "restricted", "full", "unknown"]
    loader: str = ""
    passive_input: bool = False
    deferred: bool = False


class CallSite(BaseModel):
    """Function call site in source code."""

    callee: str  # function being called
    file_path: str
    line: int
    column: int
    arguments: list[str] = Field(default_factory=list)
    argument_types: list[str] = Field(default_factory=list)
    structured_arguments: list[CallArgument] | None = None
    fetch_query_keys: list[str] | None = None
    jdbc_sql_argument: bool = False
    query_expression: QueryExpression | None = None
    xml_invocation: XMLInvocation | None = None
    python_file_access: PythonFileAccess | None = None
    python_ldap_search: PythonLDAPSearch | None = None
    python_redirect: PythonRedirect | None = None
    python_code_input: PythonCodeInput | None = None
    python_template_source: PythonCallOperand | None = None
    javascript_handler: str | None = None
    javascript_dynamic_call: bool = False
    javascript_argument_calls: dict[int, tuple[int, int]] = Field(default_factory=dict)
    javascript_eager_arguments: dict[int, str] = Field(default_factory=dict)
    javascript_regex_pattern: bool | None = None
    javascript_regex_rewritten_operand: bool = False
    python_regex_pattern: PythonRegexPattern | None = None
    python_download_url: PythonCallOperand | None = None
    python_process_input: PythonProcessInput | None = None
    python_deserialization: PythonDeserialization | None = None
    python_assigned_sanitizer: str = ""
    python_buffer_write: bool = False
    resolved_source: str = ""
    receiver: str | None = None  # object.method() -> receiver = object
    receiver_type: str = ""
    in_function: str | None = None  # enclosing function
    caller_symbol_id: str = ""
    repository_id: str = ""

    @property
    def evaluated_arguments(self) -> list[str]:
        if not self.javascript_eager_arguments:
            return self.arguments
        return [self.javascript_eager_arguments.get(i, arg) for i, arg in enumerate(self.arguments)]


class QueryExpression(BaseModel):
    """Versioned, bounded syntax evidence for the selected SQL text argument."""

    version: Literal[1] = 1
    state: Literal["constant", "constructed", "unknown"] = "unknown"
    has_sql: bool = False
    selection: str = ""
    constructions: list[str] = Field(default_factory=list)
    origin_lines: list[int] = Field(default_factory=list)
    text_parameters: list[str] = Field(default_factory=list)
    bound_parameters: list[str] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)


# --- Taint / Dataflow Models ---


class TaintSource(BaseModel):
    """A source of tainted (user-controlled) data."""

    variable: str
    file_path: str
    line: int
    source_type: str  # e.g., "request.args", "sys.argv"
    in_function: str | None = None


class TaintSink(BaseModel):
    """A dangerous operation that should not receive tainted data."""

    function: str  # e.g., "cursor.execute"
    file_path: str
    line: int
    sink_type: str  # e.g., "sql_query", "os_command"
    argument_index: int = 0  # dangerous argument; -1 denotes the call receiver
    regex_replacement_review: bool = False
    cli_path_origin_line: int | None = None
    in_function: str | None = None


def inferred_process_field(
    source: TaintSource, path: list[TaintPropagation] | tuple[TaintPropagation, ...]
) -> bool:
    """A process input taints a receiver without a write to the selected field."""
    return source.source_type in {"environment_variable", "stdin", "cli_arg"} and any(
        step.propagation_type == "receiver-field-summary" for step in path
    )


class TaintFlow(BaseModel):
    """A complete taint flow from source to sink."""

    source: TaintSource
    sink: TaintSink
    path: list[TaintPropagation] = Field(default_factory=list)
    sanitized: bool = False
    sanitizer: str | None = None


class TaintPropagation(BaseModel):
    """A step in taint propagation."""

    variable: str
    file_path: str
    line: int
    propagation_type: str  # "assignment", "argument", "return"
    function: str | None = None
    call_context: list[str] = Field(default_factory=list)


# --- Defense Context ---


class DefenseContext(BaseModel):
    """Defense mechanisms detected in the call chain."""

    auth_present: bool = False
    auth_decorator: str | None = None
    sanitizer_present: bool = False
    sanitizer_function: str | None = None
    input_validation: bool = False
    parameterized_query: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


# --- Findings ---


class CallChainStep(BaseModel):
    """A step in a call chain leading to a vulnerability."""

    file_path: str
    function: str
    line: int
    code_snippet: str = ""
    symbol_id: str = ""
    repository_id: str = ""
    line_end: int | None = Field(default=None, ge=1)
    next_symbol_id: str = ""


class EvidenceProvenance(BaseModel):
    """Reproducible producer and snapshot identity for static evidence."""

    contract_version: int = 1
    producer: str = ""
    producer_version: str = ""
    analysis_kind: str = "static-analysis"
    fidelity: str = "heuristic"
    repository_id: str = ""
    module_path: str = ""
    workspace_snapshot: str = ""
    rule_digest: str = ""
    evidence_id: str = ""


class AIToolEvidence(BaseModel):
    """Bounded, auditable output from an allowlisted analysis tool."""

    tool: str
    request_id: str = ""
    summary: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    truncated: bool = False
    ok: bool = True
    arguments: dict[str, Any] = Field(default_factory=dict)
    input_digest: str = ""
    output_digest: str = ""
    duration_ms: float = Field(default=0.0, ge=0.0)
    round: int = Field(default=0, ge=0)
    cached: bool = False


class AISourceCitation(BaseModel):
    """Executor-issued source reference; the model selects an ID, never a location."""

    citation_id: str
    request_id: str
    repository_id: str
    path: str
    source_digest: str
    excerpt_digest: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)


class AIReviewTrace(BaseModel):
    model_calls: int = Field(default=0, ge=0)
    tool_calls: int = Field(default=0, ge=0)
    cached_calls: int = Field(default=0, ge=0)
    prompt_bytes: int = Field(default=0, ge=0)
    stop_reason: str = ""
    source_manifest: str = ""


class ProofGuidance(BaseModel):
    """Safe validation guidance. This is never proof that impact occurred."""

    safety: str = "owned_fixture_only"
    requires_approval: bool = True
    preconditions: list[str] = Field(default_factory=list)
    request_template: str = ""
    payload_template: str = ""
    expected_signal: str = ""
    negative_control: str = ""
    harness_plan: dict[str, Any] = Field(default_factory=dict)


class AIReview(BaseModel):
    """Evidence-bound AI suggestion; humans and deterministic gates stay authoritative."""

    verdict: AIReviewVerdict = AIReviewVerdict.NEEDS_REVIEW
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    reasoning: str = ""
    evidence_for: list[str] = Field(default_factory=list)
    evidence_against: list[str] = Field(default_factory=list)
    evidence_gaps: list[str] = Field(default_factory=list)
    attack_scenario: str = ""
    remediation_summary: str = ""
    fixed_code: str = ""
    remediation_steps: list[str] = Field(default_factory=list)
    proof: ProofGuidance = Field(default_factory=ProofGuidance)
    tools_used: list[AIToolEvidence] = Field(default_factory=list)
    citations: list[AISourceCitation] = Field(default_factory=list)
    trace: AIReviewTrace = Field(default_factory=AIReviewTrace)
    model: str = ""
    prompt_digest: str = ""
    reviewed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class Finding(BaseModel):
    """A detected security vulnerability."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    rule_id: str
    rule_name: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    status: FindingStatus = FindingStatus.NEW
    evidence_state: EvidenceState = EvidenceState.CANDIDATE
    disposition: FindingDisposition = FindingDisposition.ADVISORY
    file_path: str
    line_start: int
    line_end: int
    omit_source_snippets: bool = False
    code_snippet: str = ""
    code_snippet_start_line: int | None = Field(default=None, ge=1)
    message: str = ""
    call_chain: list[CallChainStep] = Field(default_factory=list)
    taint_flow: TaintFlow | None = None
    defense_context: DefenseContext = Field(default_factory=DefenseContext)
    cwe_id: int | None = None
    owasp_category: str | None = None
    llm_analysis: str | None = None
    ai_review: AIReview | None = None
    remediation: str | None = None
    provenance: EvidenceProvenance = Field(default_factory=EvidenceProvenance)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def fingerprint(self) -> str:
        """V2 identity survives checkout movement and separates repository namespaces."""
        from aegify.identity import finding_fingerprint_v2

        return finding_fingerprint_v2(
            self.rule_id,
            self.provenance.repository_id,
            self.provenance.module_path,
            self.file_path,
            self.code_snippet or self.message,
        )

    @property
    def legacy_fingerprint(self) -> str:
        """Retain the v1 value for older importers and guarded migration."""
        evidence = re.sub(r"\s+", " ", self.code_snippet or self.message).strip()
        path = self.file_path.replace("\\", "/").removeprefix("./")
        key = f"aegify-finding/v1\n{self.rule_id.lower()}\n{path}\n{evidence}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    @property
    def blocks_ci(self) -> bool:
        """Return whether this result participates in the CI exit-code gate."""
        return self.disposition == FindingDisposition.BLOCKING


# --- Scan Result ---


class EndpointParam(BaseModel):
    """A parameter accepted by an endpoint."""

    name: str
    location: str = "unknown"  # path, query, body, header
    param_type: str = ""


class EndpointInfo(BaseModel):
    """A detected API endpoint."""

    path: str
    method: str
    handler_function: str
    file_path: str
    line_start: int = 0
    line_end: int = 0
    framework: str = ""
    auth_required: bool = False
    parameters: list[EndpointParam] = Field(default_factory=list)
    middleware: list[str] = Field(default_factory=list)
    repository_id: str = ""
    called_by_frontend: bool = False
    frontend_call_count: int = 0
    exposed_via_gateway: bool = False
    gateway_route_ids: list[str] = Field(default_factory=list)
    runtime_observed: bool = False
    runtime_observation_count: int = 0


class FrontendCall(BaseModel):
    """An HTTP call found in JavaScript or TypeScript client code."""

    id: str
    path: str
    method: str
    file_path: str
    line: int
    client: str
    repository_id: str = ""
    dynamic: bool = False
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)


class GatewayRoute(BaseModel):
    """A Spring Cloud Gateway route and the public path it exposes."""

    id: str
    uri: str
    path_patterns: list[str] = Field(default_factory=list)
    methods: list[str] = Field(default_factory=list)
    filters: list[str] = Field(default_factory=list)
    file_path: str
    line: int = 0
    repository_id: str = ""


class AttackSurfaceLink(BaseModel):
    """Evidence-backed relation between a client/gateway and a backend endpoint."""

    source_kind: str  # frontend_call | gateway_route
    source_id: str
    endpoint_path: str
    endpoint_method: str
    endpoint_file_path: str
    endpoint_repository_id: str = ""
    match_kind: str  # exact | template | gateway_pattern | gateway_transform
    confidence: float = Field(ge=0.0, le=1.0)
    provenance: EvidenceProvenance = Field(default_factory=EvidenceProvenance)


class SemanticRelationship(BaseModel):
    """A typed relationship emitted by a semantic-analysis provider."""

    source: str
    target: str
    kind: str
    repository_id: str = ""
    file_path: str = ""
    line: int = 0
    bytecode_offset: int = -1
    dispatch: str = ""
    bootstrap_method: str = ""
    qualifier: str = ""
    condition: str = ""
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    provider: str = ""
    fidelity: str = "heuristic"


class JvmBuildProject(BaseModel):
    """A discovered Maven or Gradle build boundary."""

    repository_id: str
    root: str
    build_system: str
    descriptors: list[str] = Field(default_factory=list)
    modules: list[str] = Field(default_factory=list)
    source_roots: list[str] = Field(default_factory=list)
    dependency_lockfiles: list[str] = Field(default_factory=list)


class SemanticAnalysisSummary(BaseModel):
    """Compact, serializable summary of the layered semantic graph."""

    enabled: bool = False
    fidelity: str = "none"
    providers: list[str] = Field(default_factory=list)
    node_count: int = 0
    edge_count: int = 0
    relationships_emitted: int = 0
    relationships_truncated: bool = False
    scip_documents: int = 0
    scip_symbols: int = 0
    scip_occurrences: int = 0
    scip_packages: int = 0
    scip_exact_external_resolutions: int = 0
    scip_unresolved_external_symbols: int = 0
    scip_package_version_conflicts: int = 0
    scip_cache_hits: int = 0
    scip_cache_misses: int = 0
    jvm_types: int = 0
    jvm_cha_edges: int = 0
    jvm_rta_edges: int = 0
    jvm_points_to_contexts: int = 0
    jvm_points_to_iterations: int = 0
    jvm_points_to_allocations: int = 0
    jvm_points_to_edges: int = 0
    jvm_points_to_alias_edges: int = 0
    jvm_points_to_argument_edges: int = 0
    jvm_points_to_return_edges: int = 0
    jvm_points_to_receiver_calls: int = 0
    jvm_points_to_direct_calls: int = 0
    jvm_points_to_truncated: bool = False
    jvm_modules: int = 0
    jvm_module_edges: int = 0
    jvm_artifacts: int = 0
    jvm_published_artifacts: int = 0
    jvm_declared_dependencies: int = 0
    jvm_locked_dependencies: int = 0
    jvm_dynamic_dependencies: int = 0
    jvm_dependency_lockfiles: int = 0
    jvm_version_catalogs: int = 0
    jvm_catalog_dependencies: int = 0
    jvm_exact_external_resolutions: int = 0
    jvm_ambiguous_external_resolutions: int = 0
    jvm_unresolved_workspace_dependencies: int = 0
    jvm_dependency_version_conflicts: int = 0
    jvm_classpath_snapshots: int = 0
    jvm_classpath_entries: int = 0
    jvm_classpath_entries_verified: int = 0
    jvm_classpath_entries_rejected: int = 0
    jvm_bytecode_classes: int = 0
    jvm_bytecode_methods: int = 0
    jvm_bytecode_invokes: int = 0
    jvm_bytecode_declared_exceptions: int = 0
    jvm_bytecode_unresolved_invokes: int = 0
    jvm_bytecode_ambiguous_invokes: int = 0
    jvm_bytecode_virtual_invokes: int = 0
    jvm_bytecode_virtual_single_target: int = 0
    jvm_bytecode_virtual_ambiguous: int = 0
    jvm_bytecode_allocation_sites: int = 0
    jvm_bytecode_rta_invokes: int = 0
    jvm_bytecode_rta_targets: int = 0
    jvm_bytecode_invokedynamic_sites: int = 0
    jvm_bytecode_lambda_targets: int = 0
    jvm_bytecode_unresolved_bootstraps: int = 0
    jvm_bytecode_source_calls_resolved: int = 0
    jvm_bytecode_source_calls_ambiguous: int = 0
    build_projects: list[JvmBuildProject] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ProgramGraphSummary(BaseModel):
    """Coverage counters for the normalized security program graph."""

    enabled: bool = False
    provider: str = "aegify-program-ir"
    fidelity: str = "source-structured"
    context_balanced_query_available: bool = True
    context_query_default_max_call_depth: int = 32
    context_query_default_max_states: int = 100_000
    functions: int = 0
    cfg_nodes: int = 0
    cfg_edges: int = 0
    branch_edges: int = 0
    exception_edges: int = 0
    finally_edges: int = 0
    switch_edges: int = 0
    dfg_edges: int = 0
    ssa_phi_nodes: int = 0
    points_to_edges: int = 0
    alias_edges: int = 0
    data_state_nodes: int = 0
    transformation_edges: int = 0
    interprocedural_callsites: int = 0
    interprocedural_call_edges: int = 0
    interprocedural_return_edges: int = 0
    interprocedural_bytecode_call_edges: int = 0
    interprocedural_bytecode_return_edges: int = 0
    interprocedural_bytecode_throw_edges: int = 0
    interprocedural_taint_edges: int = 0
    callable_descriptors: int = 0
    overload_calls_resolved: int = 0
    overload_calls_ambiguous: int = 0
    warnings: list[str] = Field(default_factory=list)


class TaintAnalysisSummary(BaseModel):
    """Coverage and precision counters for the bounded global taint solver."""

    enabled: bool = False
    provider: str = "aegify-taint-v2"
    fidelity: str = "flow-field-object-call-string-sensitive-bounded"
    context_depth: int = 0
    contexts_analyzed: int = 0
    contexts_admitted: int = 0
    context_limit: int = 0
    iteration_limit: int = 0
    limits_reached: list[Literal["contexts", "iterations"]] = Field(default_factory=list)
    library_model_pack: str | None = None
    library_models_loaded: int = 0
    library_summary_applications: int = 0
    iterations: int = 0
    sources: int = 0
    sinks: int = 0
    flows: int = 0
    argument_propagations: int = 0
    return_propagations: int = 0
    object_return_propagations: int = 0
    field_reads: int = 0
    field_writes: int = 0
    heap_strong_updates: int = 0
    heap_objects: int = 0
    truncated: bool = False
    warnings: list[str] = Field(default_factory=list)

    def limit_message(self) -> str:
        messages = []
        if "contexts" in self.limits_reached:
            unit = "context" if self.context_limit == 1 else "contexts"
            messages.append(
                f"Data flow reached its limit of {self.context_limit:,} call {unit}. "
                "Additional call contexts could not be analyzed."
            )
        if "iterations" in self.limits_reached:
            passes = "pass" if self.iterations == 1 else "passes"
            messages.append(
                f"Data flow stopped after {self.iterations:,} {passes} "
                "while results were still changing."
            )
        return " ".join(messages) or "Data flow reached an analysis limit."


class FrameworkAnalysisSummary(BaseModel):
    """Spring/JVM framework edges recovered beyond ordinary syntax calls."""

    enabled: bool = False
    spring_components: int = 0
    bean_bindings: int = 0
    bean_factories: int = 0
    qualified_bindings: int = 0
    primary_resolutions: int = 0
    conditional_candidates: int = 0
    ambiguous_bindings: int = 0
    cross_repository_di_edges: int = 0
    di_call_edges: int = 0
    security_guards: int = 0
    transaction_boundaries: int = 0
    coroutine_edges: int = 0
    reactive_edges: int = 0
    warnings: list[str] = Field(default_factory=list)


class ExternalAnalysisSummary(BaseModel):
    """Bounded provenance summary for imported analysis artifacts."""

    enabled: bool = False
    artifacts: int = 0
    findings_imported: int = 0
    graph_edges_imported: int = 0
    tools: list[str] = Field(default_factory=list)
    truncated: bool = False
    warnings: list[str] = Field(default_factory=list)


class RuntimeObservation(BaseModel):
    """Redacted HTTP or trace fact imported from an isolated runtime artifact."""

    id: str
    kind: str
    method: str = ""
    path: str = ""
    status_code: int | None = None
    duration_ms: float | None = None
    trace_id: str = ""
    span_id: str = ""
    parent_span_id: str = ""
    repository_id: str = ""
    passed: bool | None = None
    provenance: EvidenceProvenance = Field(default_factory=EvidenceProvenance)


class RuntimeEvidenceSummary(BaseModel):
    """Coverage and bounds for imported HTTP/browser/proxy/trace evidence."""

    enabled: bool = False
    artifacts: int = 0
    observations: int = 0
    trace_edges: int = 0
    endpoint_links: int = 0
    tools: list[str] = Field(default_factory=list)
    truncated: bool = False
    warnings: list[str] = Field(default_factory=list)


class AnalysisGap(BaseModel):
    """A bounded, machine-readable explanation of incomplete analysis."""

    code: str
    stage: str
    message: str
    affected_count: int = Field(default=1, ge=0)


class RepositorySourceCoverage(BaseModel):
    """Source discovery and parsing counts for a declared workspace repository."""

    repository_id: str
    analyzed_files: int = Field(default=0, ge=0)
    discovery_errors: int = Field(default=0, ge=0)


class AnalyzedSource(BaseModel):
    """A parsed source's logical identity, independent of its physical checkout."""

    repository_id: str = ""
    module_path: str
    file_path: str
    # Empty on legacy artifacts; such files cannot be reopened as bound AI evidence.
    source_digest: str = Field(default="", pattern=r"^(?:[a-f0-9]{64})?$")
    language: Language | None = None


class GatewayHandler(BaseModel):
    path: str
    method: str
    module_path: str = Field(max_length=256)
    line: int = Field(ge=1)


class GatewayRouteCoordinates(BaseModel):
    """Narrow, bounded declaration evidence. Full URLs and predicate operands stay private."""

    external_hosts: list[str] = Field(default_factory=list, max_length=MAX_PATHS)
    methods: list[str] = Field(default_factory=list, max_length=MAX_PATHS)
    upstream_paths: list[str] = Field(default_factory=list, max_length=MAX_PATHS)
    pool_targets: list[str] = Field(default_factory=list, max_length=MAX_PATHS)
    handlers: list[GatewayHandler] = Field(default_factory=list, max_length=MAX_PATHS)
    upstream_host: str | None = None
    host_status: Literal["recorded", "unavailable", "withheld"]
    api_paths: list[str] = Field(default_factory=list, max_length=MAX_PATHS)
    withheld_paths: int = Field(default=0, ge=0)
    truncated_paths: int = Field(default=0, ge=0)


class GatewayOwnership(BaseModel):
    """A declared route and its manifest-based service ownership."""

    schema_path: str
    document: int
    line: int
    route_name: str | None = None
    status: Literal["resolved", "unresolved", "ambiguous"]
    reason: str
    repository_ids: list[str] = Field(default_factory=list)
    coordinates: GatewayRouteCoordinates | None = None

    @model_validator(mode="after")
    def validate_coordinates(self) -> GatewayOwnership:
        info = self.coordinates
        if info is None:
            return self
        known_host = self.reason in {
            "manifest_service_name",
            "multiple_manifest_owners",
            "no_manifest_owner",
            "pool_manifest_owner",
            "pool_multiple_owners",
        }
        host = info.upstream_host
        if (
            (host is not None) != (info.host_status == "recorded")
            or known_host != (info.host_status != "unavailable")
            or (host is not None and not retained_host(host))
        ):
            raise ValueError("Invalid gateway host evidence")
        if len(set(info.api_paths)) != len(info.api_paths) or not all(
            retained_path(path, spring=self.schema_path.startswith("spring."))
            for path in info.api_paths
        ):
            raise ValueError("Invalid gateway path evidence")
        return self


class GatewayConfigReview(BaseModel):
    repository_id: str
    path: str
    sha256: str | None = None
    routes: list[GatewayOwnership] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)


class GatewayInventory(BaseModel):
    """Source declarations for review, independent of executable reachability."""

    version: Literal[1] = 1
    input_status: Literal["processed", "partial"] = "processed"
    digest: str = ""
    files: list[GatewayConfigReview] = Field(default_factory=list)
    omitted_files: int = 0
    omitted_routes: int = 0


class ReportingScope(BaseModel):
    """Remember which executed rules lost candidates when producing a report."""

    PAIR_LIMIT: ClassVar[int] = 4096
    withheld_rules: set[str] = Field(default_factory=set)
    withheld: set[tuple[str, str]] | None = Field(default_factory=set, max_length=PAIR_LIMIT)

    @field_serializer("withheld_rules", when_used="json")
    def _sorted_rules(self, value: set[str]) -> list[str]:
        return sorted(value)

    @field_serializer("withheld", when_used="json")
    def _sorted_pairs(self, value: set[tuple[str, str]] | None) -> list[tuple[str, str]] | None:
        return None if value is None else sorted(value)

    def record(self, finding: Finding, executed: set[str], files: set[str]) -> None:
        if finding.rule_id not in executed:
            return  # An external rule cannot authorize closure of a scanner finding.
        self.withheld_rules.add(finding.rule_id)
        if self.withheld is None:
            return
        pair = (finding.rule_id, finding.file_path)
        if finding.file_path not in files or (
            len(self.withheld) >= self.PAIR_LIMIT and pair not in self.withheld
        ):
            self.withheld = None
        else:
            self.withheld.add(pair)


class ScanResult(BaseModel):
    """Complete result of a security scan."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    repository: str = ""
    branch: str = ""
    commit_sha: str = ""
    workspace_snapshot: str = ""
    status: ScanStatus = ScanStatus.COMPLETED
    analysis_gaps: list[AnalysisGap] = Field(default_factory=list)
    analysis_scope: Literal["repository", "workspace", "files", "unknown"] = "unknown"
    evaluated_rules: list[str] = Field(default_factory=list)
    reporting_scope: ReportingScope | None = None
    analyzed_files: list[str] = Field(default_factory=list)
    analyzed_sources: list[AnalyzedSource] = Field(default_factory=list)
    unsupported_languages: dict[str, int] = Field(default_factory=dict)
    parse_diagnostics: list[ParseDiagnostic] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    endpoints: list[EndpointInfo] = Field(default_factory=list)
    frontend_calls: list[FrontendCall] = Field(default_factory=list)
    repository_coverage: list[RepositorySourceCoverage] = Field(default_factory=list)
    gateway_inventory: GatewayInventory | None = None
    gateway_routes: list[GatewayRoute] = Field(default_factory=list)
    attack_surface_links: list[AttackSurfaceLink] = Field(default_factory=list)
    semantic_analysis: SemanticAnalysisSummary = Field(default_factory=SemanticAnalysisSummary)
    semantic_relationships: list[SemanticRelationship] = Field(default_factory=list)
    program_graph: ProgramGraphSummary = Field(default_factory=ProgramGraphSummary)
    taint_analysis: TaintAnalysisSummary = Field(default_factory=TaintAnalysisSummary)
    framework_analysis: FrameworkAnalysisSummary = Field(default_factory=FrameworkAnalysisSummary)
    external_analysis: ExternalAnalysisSummary = Field(default_factory=ExternalAnalysisSummary)
    runtime_observations: list[RuntimeObservation] = Field(default_factory=list)
    runtime_evidence: RuntimeEvidenceSummary = Field(default_factory=RuntimeEvidenceSummary)
    files_scanned: int = 0
    duration_seconds: float = 0.0
    token_usage: TokenUsage = Field(default_factory=lambda: TokenUsage())
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def add_gap(self, code: str, stage: str, message: str, affected_count: int = 1) -> None:
        """Aggregate known gap categories without retaining unbounded source paths."""
        for gap in self.analysis_gaps:
            if gap.code == code and gap.stage == stage:
                gap.affected_count += affected_count
                break
        else:
            self.analysis_gaps.append(
                AnalysisGap(code=code, stage=stage, message=message, affected_count=affected_count)
            )
        if self.status != ScanStatus.FAILED:
            self.status = ScanStatus.PARTIAL

    @property
    def findings_count(self) -> dict[str, int]:
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def disposition_count(self) -> dict[str, int]:
        counts = {disposition.value: 0 for disposition in FindingDisposition}
        for finding in self.findings:
            counts[finding.disposition.value] += 1
        return counts


ModelCallPhase = Literal[
    "verification",
    "remediation",
    "additional_search",
    "agent:surface",
    "agent:static",
    "agent:dynamic",
    "agent:synthesis",
    "agent:cve",
    "agent:steward",
]
NATIVE_TOKEN_COUNTERS = (
    "input_tokens",
    "output_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
)


class ModelCallReceipt(BaseModel):
    """Source-free call accounting; a provider report is not a billing invoice."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1, max_length=64)
    provider: Literal["anthropic-messages"] = "anthropic-messages"
    model: str = Field(min_length=1, max_length=256)
    phase: ModelCallPhase
    state: Literal["dispatched", "completed", "rejected", "unknown"] = "dispatched"
    usage_status: Literal["reported", "partial", "unknown"] = "unknown"
    reported_usage: dict[str, int] = Field(default_factory=dict)
    estimated_input_tokens: int = Field(ge=0, le=1_000_000_000_000, strict=True)
    requested_output_tokens: int = Field(ge=1, le=32_768, strict=True)
    prompt_bytes: int = Field(ge=1, le=262_144, strict=True)
    request_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    response_digest: str = Field(default="", pattern=r"^(sha256:[0-9a-f]{64})?$")
    response_model: str = Field(default="", max_length=256)
    response_id: str = Field(default="", max_length=256)
    stop_reason: str = Field(default="", max_length=80)
    http_status: int | None = Field(default=None, ge=100, le=599, strict=True)
    error_code: str = Field(default="", max_length=80)
    elapsed_ms: int = Field(default=0, ge=0, strict=True)

    @field_validator("reported_usage", mode="before")
    @classmethod
    def validate_native_counters(cls, value: Any) -> dict[str, int]:
        if not isinstance(value, dict) or any(
            key not in NATIVE_TOKEN_COUNTERS
            or type(count) is not int
            or not 0 <= count <= 1_000_000_000_000
            for key, count in value.items()
        ):
            raise ValueError("invalid native token counters")
        return value

    @model_validator(mode="after")
    def validate_usage_state(self) -> ModelCallReceipt:
        if (
            self.usage_status == "reported"
            and not {"input_tokens", "output_tokens"} <= self.reported_usage.keys()
        ):
            raise ValueError("reported usage needs input and output counters")
        if (self.usage_status == "unknown") != (not self.reported_usage):
            raise ValueError("usage status must agree with available counters")
        if self.state == "dispatched" and self.usage_status != "unknown":
            raise ValueError("an unsettled call cannot have reported usage")
        return self


class TokenUsage(BaseModel):
    """Reported counters, uncertain reservations and explicitly unverified costs."""

    input_tokens: int = Field(default=0, ge=0, strict=True)
    output_tokens: int = Field(default=0, ge=0, strict=True)
    cache_creation_input_tokens: int = Field(default=0, ge=0, strict=True)
    cache_read_input_tokens: int = Field(default=0, ge=0, strict=True)
    total_cost_usd: float | None = Field(default=0.0, ge=0, allow_inf_nan=False, strict=True)
    cost_status: Literal["not_used", "unavailable", "legacy_estimate"] = "not_used"
    usage_status: Literal["not_used", "reported", "partial", "unknown", "legacy"] = "not_used"
    calls_started: int = Field(default=0, ge=0, le=250, strict=True)
    calls_rejected_before_dispatch: int = Field(default=0, ge=0, strict=True)
    calls_with_unknown_usage: int = Field(default=0, ge=0, le=250, strict=True)
    reserved_tokens: int = Field(default=0, ge=0, strict=True)
    prompt_bytes: int = Field(default=0, ge=0, strict=True)
    output_tokens_requested: int = Field(default=0, ge=0, strict=True)
    last_error_code: str = Field(default="", max_length=80)
    calls: list[ModelCallReceipt] = Field(default_factory=list, max_length=250)

    @model_validator(mode="after")
    def retain_legacy_estimate_without_treating_it_as_billing(self) -> TokenUsage:
        active = bool(
            self.reported_tokens
            or self.calls_started
            or self.calls
            or self.reserved_tokens
            or self.calls_with_unknown_usage
            or self.prompt_bytes
            or self.output_tokens_requested
        )
        legacy_activity = active or self.total_cost_usd is None or self.total_cost_usd > 0
        if "usage_status" not in self.model_fields_set and legacy_activity:
            self.usage_status = "legacy"
        if "cost_status" not in self.model_fields_set:
            if self.total_cost_usd is not None and self.total_cost_usd > 0:
                self.cost_status = "legacy_estimate"
            elif active or self.usage_status != "not_used":
                self.cost_status = "unavailable"
                self.total_cost_usd = None
        if self.cost_status == "unavailable" and self.total_cost_usd is not None:
            raise ValueError("unavailable cost must be null")
        if self.cost_status == "legacy_estimate" and self.total_cost_usd is None:
            raise ValueError("a legacy estimate needs its original numeric value")
        if self.cost_status == "not_used" and (
            active or self.usage_status != "not_used" or self.total_cost_usd != 0
        ):
            raise ValueError("an attempted model call cannot claim no model use")
        if self.calls and (
            self.calls_started != len(self.calls)
            or self.calls_with_unknown_usage
            != sum(call.usage_status != "reported" for call in self.calls)
        ):
            raise ValueError("call counts must agree with retained receipts")
        return self

    @property
    def reported_tokens(self) -> int:
        # These four Anthropic input/output categories do not overlap. Reasoning
        # and cache-TTL subdivisions are intentionally not summed again.
        return (
            self.input_tokens
            + self.output_tokens
            + self.cache_creation_input_tokens
            + self.cache_read_input_tokens
        )


class ScanProgress(BaseModel):
    """Real-time scan progress update."""

    phase: int = 1
    phase_name: str = ""
    phase_total: int = 7
    progress: float = 0.0  # 0.0 - 1.0 within current phase
    overall_progress: float = 0.0  # 0.0 - 1.0 across all phases
    message: str = ""
    items_processed: int = 0
    items_total: int = 0
    elapsed_seconds: float = 0.0
    eta_seconds: float | None = None  # Estimated time remaining


# Type alias for progress callback
ScanProgressCallback = Any  # Callable[[ScanProgress], None]


# Forward reference updates
FileAST.model_rebuild()
