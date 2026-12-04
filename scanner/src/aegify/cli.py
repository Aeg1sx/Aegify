"""Aegify CLI powered by Typer."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from aegify import __version__
from aegify.config import AegifyConfig
from aegify.llm.reporting import format_token_usage, has_model_activity
from aegify.models import ScanProgress, ScanResult, ScanStatus, Severity

app = typer.Typer(
    name="aegify",
    help="Aegify - Next-gen static application security testing",
    no_args_is_help=True,
)
console = Console()

SEVERITY_COLORS: dict[str, str] = {
    "critical": "red",
    "high": "dark_orange",
    "medium": "yellow",
    "low": "blue",
}


def _has_blocking_high_findings(result: ScanResult) -> bool:
    """Return whether a scan must fail the CI security gate."""
    return any(
        finding.blocks_ci and finding.severity in (Severity.CRITICAL, Severity.HIGH)
        for finding in result.findings
    )


def _scan_exit_code(result: ScanResult) -> int:
    """0=complete, 1=security gate, 2=failed, 3=partial analysis."""
    if result.status == ScanStatus.PARTIAL or (
        result.status == ScanStatus.COMPLETED and result.analysis_gaps
    ):
        return 3
    if result.status != ScanStatus.COMPLETED:
        return 2
    return 1 if _has_blocking_high_findings(result) else 0


def _benchmark_error(prefix: str, error: Exception) -> None:
    """Keep untrusted artifact diagnostics bounded and literal in terminal logs."""
    message = str(error)
    escaped = repr(message[:2000])[1:-1]
    if len(message) > 2000:
        escaped += " (truncated)"
    console.print(prefix, escaped, style="red", markup=False, highlight=False)


@app.command()
def scan(
    target: Annotated[
        Path,
        typer.Argument(
            help="Directory or file to scan",
            exists=True,
        ),
    ],
    output: Annotated[
        str | None,
        typer.Option("--output", "-o", help="Output format: sarif, json, github"),
    ] = None,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-f", help="Output file path"),
    ] = None,
    severity: Annotated[
        str,
        typer.Option("--severity", "-s", help="Minimum severity: critical, high, medium, low"),
    ] = "medium",
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Config file path"),
    ] = None,
    llm: Annotated[
        bool,
        typer.Option("--llm/--no-llm", help="Enable LLM verification"),
    ] = False,
    model: Annotated[
        str,
        typer.Option("--model", "-m", help="LLM model to use"),
    ] = "claude-opus-5",
    upload_defectdojo: Annotated[
        bool,
        typer.Option("--upload-defectdojo", help="Upload SARIF results to DefectDojo"),
    ] = False,
    upload_dashboard: Annotated[
        bool,
        typer.Option("--upload-dashboard", help="Upload SARIF results to Aegify dashboard"),
    ] = False,
    dashboard_url: Annotated[
        str | None,
        typer.Option("--dashboard-url", help="Dashboard URL (default: http://localhost:3000)"),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Verbose output"),
    ] = False,
) -> None:
    """Scan a directory or file for security vulnerabilities."""
    # Setup logging
    log_level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    # Load config
    if config_path:
        cfg = AegifyConfig.from_yaml(config_path)
    else:
        cfg = AegifyConfig.load(target if target.is_dir() else target.parent)

    cfg.rules.severity_threshold = severity
    cfg.llm.enabled = llm
    cfg.llm.model = model

    console.print(
        Panel(
            f"[bold]Aegify v{__version__}[/bold]\n"
            f"Target: {target}\n"
            f"Severity: >= {severity}\n"
            f"LLM: {'enabled' if llm else 'disabled'}",
            title="Scan Configuration",
        )
    )

    # Run scan with progress display
    from aegify.scanner.engine import ScanEngine

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=30),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        TextColumn("{task.fields[eta]}"),
        console=console,
    )
    task_id = progress.add_task("Initializing...", total=100, eta="")

    def on_progress(prog: ScanProgress) -> None:
        eta_str = ""
        if prog.eta_seconds is not None and prog.eta_seconds > 0:
            mins, secs = divmod(int(prog.eta_seconds), 60)
            eta_str = f"ETA {mins}m{secs:02d}s" if mins else f"ETA {secs}s"
        desc = f"[{prog.phase}/{prog.phase_total}] {prog.message}"
        progress.update(
            task_id, completed=prog.overall_progress * 100, description=desc, eta=eta_str
        )

    engine = ScanEngine(config=cfg, on_progress=on_progress)

    with progress:
        result = engine.scan(target)
        progress.update(task_id, completed=100, description=f"Scan {result.status.value}", eta="")

    # LLM verification (if enabled)
    if llm and cfg.anthropic_api_key and result.findings and result.status != ScanStatus.FAILED:
        console.print("\n[bold]Running LLM verification...[/bold]")
        from aegify.llm.verifier import LLMVerifier

        verifier = LLMVerifier(
            api_key=cfg.anthropic_api_key,
            model=cfg.llm.model,
            token_budget=cfg.llm.token_budget,
            verify_threshold=cfg.llm.verify_threshold,
            max_calls=cfg.llm.max_calls,
            batch_size=cfg.llm.batch_size,
            base_url=cfg.llm.base_url,
        )
        try:
            result.findings = verifier.verify_and_remediate(result.findings)
            result.token_usage = verifier.get_token_usage()
        finally:
            verifier.client.close()

    # Output
    if output == "sarif":
        _output_sarif(result, output_file, call_graph=engine._last_call_graph)
    elif output == "json":
        _output_json(result, output_file)
    elif output == "github":
        _output_github(result, output_file)
    else:
        _output_console(result)

    # Upload to DefectDojo
    if upload_defectdojo:
        dojo_url = cfg.reporting.defectdojo_url
        dojo_token = cfg.reporting.defectdojo_token
        if not dojo_url or not dojo_token:
            console.print(
                "[red]DefectDojo upload requires "
                "AEGIFY_REPORTING__DEFECTDOJO_URL and "
                "AEGIFY_REPORTING__DEFECTDOJO_TOKEN env vars "
                "(or .aegify.yml config)[/red]"
            )
        else:
            from aegify.reporter.defectdojo import DefectDojoReporter

            dojo = DefectDojoReporter(dojo_url, dojo_token)
            test_id = dojo.upload(
                result,
                engagement_id=cfg.reporting.defectdojo_engagement_id,
            )
            if test_id:
                console.print(f"[green]Uploaded to DefectDojo: test={test_id}[/green]")
            else:
                console.print("[red]DefectDojo upload failed[/red]")

    # Upload to Aegify Dashboard with a project CI credential from the environment.
    if upload_dashboard:
        from aegify.reporter.dashboard import DashboardUploadError, upload_sarif
        from aegify.reporter.sarif import SARIFReporter

        sarif_data = SARIFReporter().generate(result, call_graph=engine._last_call_graph)
        try:
            receipt = upload_sarif(
                json.dumps(sarif_data).encode("utf-8"),
                dashboard_url or os.environ.get("AEGIFY_DASHBOARD_URL", "http://localhost:3000"),
                os.environ.get("AEGIFY_UPLOAD_TOKEN", ""),
                project_id=os.environ.get("AEGIFY_PROJECT_ID", ""),
                repository=result.repository,
                branch=result.branch,
                commit=result.commit_sha,
            )
            console.print(f"[green]Uploaded to dashboard: scan={receipt['scanId']}[/green]")
        except DashboardUploadError as error:
            console.print(f"[red]{error}[/red]")
            raise typer.Exit(code=4) from None

    # Exit code
    if exit_code := _scan_exit_code(result):
        raise typer.Exit(code=exit_code)


@app.command()
def upload(
    report: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, help="SARIF report to upload")
    ],
    dashboard_url: Annotated[
        str,
        typer.Option(
            "--dashboard-url", envvar="AEGIFY_DASHBOARD_URL", help="Exact dashboard origin"
        ),
    ] = "http://localhost:3000",
    project_id: Annotated[str, typer.Option("--project-id", envvar="AEGIFY_PROJECT_ID")] = "",
    repository: Annotated[str, typer.Option("--repository")] = "",
    branch: Annotated[str, typer.Option("--branch")] = "",
    commit: Annotated[str, typer.Option("--commit")] = "",
    fix_for: Annotated[str, typer.Option("--fix-for", help="Default-branch finding ID")] = "",
    pull_request: Annotated[int, typer.Option("--pull-request", min=0)] = 0,
) -> None:
    """Upload existing SARIF using AEGIFY_UPLOAD_TOKEN; exit 4 on delivery failure."""
    from aegify.reporter.dashboard import MAX_REPORT_BYTES, DashboardUploadError, upload_sarif

    try:
        with report.open("rb") as stream:
            data = stream.read(MAX_REPORT_BYTES + 1)
        receipt = upload_sarif(
            data,
            dashboard_url,
            os.environ.get("AEGIFY_UPLOAD_TOKEN", ""),
            project_id=project_id,
            repository=repository,
            branch=branch,
            commit=commit,
            fix_for=fix_for,
            pull_request=pull_request,
        )
    except (DashboardUploadError, OSError) as error:
        message = (
            str(error)
            if isinstance(error, DashboardUploadError)
            else "Unable to read SARIF report."
        )
        console.print(f"[red]{message}[/red]")
        raise typer.Exit(code=4) from None
    console.print(
        f"[green]Uploaded to dashboard: scan={receipt['scanId']}, "
        f"{receipt['findingsCount']} findings[/green]"
    )
    if check := receipt.get("fixCheck"):
        typer.echo(f"Fix verification: {check['verdict']} ({check['reason']})")


@app.command("ci-fix-check")
def ci_fix_check(
    root: Annotated[Path, typer.Argument(exists=True, file_okay=False)] = Path("."),
    dashboard_url: Annotated[
        str, typer.Option("--dashboard-url", envvar="AEGIFY_DASHBOARD_URL")
    ] = "http://localhost:3000",
    project_id: Annotated[str, typer.Option("--project-id", envvar="AEGIFY_PROJECT_ID")] = "",
    repository: Annotated[
        str,
        typer.Option(
            "--repository", help="Repository identifier used by the default-branch upload"
        ),
    ] = "",
) -> None:
    """Scan the exact CI source head and check default-branch findings in changed files."""
    from aegify.reporter.ci_fix import provider_change, scan_change
    from aegify.reporter.dashboard import DashboardUploadError, upload_sarif

    try:
        change = provider_change(dict(os.environ))
        data = scan_change(root, change)
        receipt = upload_sarif(
            data,
            dashboard_url,
            os.environ.get("AEGIFY_UPLOAD_TOKEN", ""),
            project_id=project_id,
            repository=repository or change.repository,
            branch=change.branch,
            commit=change.head,
            pull_request=change.number,
            automatic=True,
        )
    except DashboardUploadError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(4) from error
    checks = receipt["fixChecks"]
    typer.echo(
        f"{change.head} PR/MR #{change.number}: {checks['detected']} detected, "
        f"{checks['not_detected']} not detected, {checks['inconclusive']} inconclusive."
    )
    if receipt.get("status") != "completed" or checks["inconclusive"]:
        raise typer.Exit(3)
    if checks["detected"]:
        raise typer.Exit(1)


@app.command()
def version() -> None:
    """Show version information."""
    console.print(f"Aegify v{__version__}")


@app.command()
def rules() -> None:
    """List all available security rules."""
    from aegify.rules.registry import load_builtin_rules

    registry = load_builtin_rules()
    all_rules = registry.get_all()

    table = Table(title="Security Rules")
    table.add_column("ID", style="cyan")
    table.add_column("Name", style="white")
    table.add_column("Severity", style="bold")
    table.add_column("Languages")
    table.add_column("CWE")

    for rule in sorted(all_rules, key=lambda r: r.definition.id):
        d = rule.definition
        sev_color = SEVERITY_COLORS.get(d.severity.value, "white")
        table.add_row(
            d.id,
            d.name,
            Text(d.severity.value.upper(), style=sev_color),
            ", ".join(lang.value for lang in d.languages),
            f"CWE-{d.cwe_id}" if d.cwe_id else "-",
        )

    console.print(table)


@app.command("benchmark-owasp")
def benchmark_owasp(
    target: Annotated[Path, typer.Argument(help="Local OWASP Benchmark tree", exists=True)],
    expected_results: Annotated[
        Path, typer.Option("--expected-results", help="Official case-label CSV", exists=True)
    ],
    output_file: Annotated[
        Path, typer.Option("--output-file", "-o", help="JSON report outside the corpus tree")
    ],
    min_precision: Annotated[float, typer.Option("--min-precision", min=0.0, max=1.0)] = 0.9,
    min_recall: Annotated[float, typer.Option("--min-recall", min=0.0, max=1.0)] = 0.9,
    blocking_only: Annotated[
        bool, typer.Option("--blocking-only", help="Apply quality thresholds to blocking findings")
    ] = False,
    language: Annotated[str, typer.Option("--language", help="python or java")] = "python",
) -> None:
    """Statically evaluate exact case/CWE labels; never run benchmark applications."""
    import csv

    from aegify.quality.artifacts import write_report
    from aegify.quality.owasp_runner import run_owasp

    try:
        if (
            output_file.resolve().is_relative_to(target.resolve())
            or output_file.resolve() == expected_results.resolve()
        ):
            raise ValueError("output report must be outside the benchmark corpus and label file")
        report = run_owasp(target, expected_results, language=language)
        write_report(output_file, json.dumps(report, indent=2))
    except (OSError, UnicodeError, ValueError, csv.Error) as error:
        _benchmark_error("Invalid or changed benchmark input:", error)
        raise typer.Exit(code=2) from error

    channel = "blocking" if blocking_only else "all_candidates"
    metrics = report["metrics"][channel]
    console.print_json(
        data={
            "channel": channel,
            "metrics": metrics,
            "scored_case_fraction": report["scored_case_fraction"],
            "unscored_reasons": report["unscored_reasons"],
            "report": str(output_file),
        }
    )
    if report["analysis_status"] == ScanStatus.FAILED:
        raise typer.Exit(code=2)
    if not report["evaluation_complete"]:
        raise typer.Exit(code=3)
    if (
        metrics["precision"] is None
        or metrics["recall"] is None
        or metrics["precision"] < min_precision
        or metrics["recall"] < min_recall
    ):
        raise typer.Exit(code=1)


@app.command("benchmark-reviews")
def benchmark_reviews(
    scan: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    labels: Annotated[Path, typer.Option("--labels", exists=True, dir_okay=False)],
    source_root: Annotated[
        list[str], typer.Option("--source-root", help="Frozen checkout as REPOSITORY_ID=PATH")
    ],
    output_file: Annotated[Path, typer.Option("--output-file")],
    max_false_dismissals: Annotated[
        int | None, typer.Option("--max-false-dismissals", min=0)
    ] = None,
    min_agreement: Annotated[float, typer.Option("--min-agreement", min=0.0, max=1.0)] = 1.0,
) -> None:
    """Grade saved AI reviews against labeled source ranges without calling a provider."""
    from aegify.quality.artifacts import write_report
    from aegify.quality.review_benchmark import evaluate_reviews

    try:
        roots: dict[str, Path] = {}
        for binding in source_root:
            name, separator, directory = binding.partition("=")
            if (
                not (name and separator and directory)
                or name in roots
                or not Path(directory).is_dir()
            ):
                raise ValueError("source roots must be unique REPOSITORY_ID=PATH directories")
            roots[name] = Path(directory).resolve()
        destination = output_file.resolve()
        if destination in {labels.resolve(), scan.resolve()} or any(
            destination.is_relative_to(root) for root in roots.values()
        ):
            raise ValueError("output must be separate from inputs and outside source roots")
        report = evaluate_reviews(scan, labels, roots)
        write_report(output_file, json.dumps(report, indent=2))
    except (OSError, ValueError) as error:
        _benchmark_error("Invalid review benchmark input:", error)
        raise typer.Exit(code=2) from error
    console.print_json(
        data={
            key: report[key]
            for key in ("label_count", "agreed", "disagreed", "unscored", "complete")
        }
    )
    if not report["complete"]:
        raise typer.Exit(code=3)
    if (
        max_false_dismissals is not None
        and report["paired"]["wrongly_dismissed_true"] > max_false_dismissals
    ):
        raise typer.Exit(code=1)
    if report["agreement_over_all_labels"] < min_agreement:
        raise typer.Exit(code=1)


@app.command("compare-owasp")
def compare_owasp(
    baseline: Annotated[Path, typer.Argument(help="Baseline OWASP JSON report", exists=True)],
    candidate: Annotated[Path, typer.Argument(help="Candidate OWASP JSON report", exists=True)],
    output_file: Annotated[
        Path, typer.Option("--output-file", "-o", help="Comparison JSON report")
    ],
    baseline_cases: Annotated[Path | None, typer.Option("--baseline-cases", exists=True)] = None,
    candidate_cases: Annotated[Path | None, typer.Option("--candidate-cases", exists=True)] = None,
    require_identical: Annotated[
        bool,
        typer.Option("--require-identical", help="Require identical implementation and outcomes"),
    ] = False,
) -> None:
    """Validate saved case evidence and gate paired regressions or repeatability."""
    import csv

    from aegify.quality.artifacts import write_report
    from aegify.quality.comparison import compare_owasp_reports, load_owasp_report

    try:
        inputs = [
            path.resolve()
            for path in (baseline, candidate, baseline_cases, candidate_cases)
            if path
        ]
        if output_file.resolve() in inputs:
            raise ValueError("comparison output must not replace an input artifact")
        report = compare_owasp_reports(
            load_owasp_report(baseline, baseline_cases),
            load_owasp_report(candidate, candidate_cases),
            require_identical=require_identical,
        )
        write_report(output_file, json.dumps(report, indent=2))
    except (OSError, UnicodeError, ValueError, csv.Error) as error:
        _benchmark_error("Invalid or incomparable benchmark evidence:", error)
        raise typer.Exit(code=2) from error
    console.print_json(
        data={
            "mode": report["mode"],
            "identical_replay": report["identical_replay"],
            "regression_free": report["regression_free"],
            "evaluation_complete": report["evaluation_complete"],
            "changed_cases": len(report["changed_cases"]),
            "coverage_lost": len(report["coverage_lost"]),
            "report": str(output_file),
        }
    )
    raise typer.Exit(code=report["exit_code"])


@app.command("benchmark")
def benchmark(
    target: Annotated[Path, typer.Argument(help="Owned benchmark source tree", exists=True)],
    ground_truth: Annotated[
        Path,
        typer.Option(
            "--ground-truth",
            help="Versioned JSON ground-truth manifest",
            exists=True,
        ),
    ],
    min_precision: Annotated[
        float, typer.Option("--min-precision", min=0.0, max=1.0, help="Fail below this precision")
    ] = 0.9,
    min_recall: Annotated[
        float, typer.Option("--min-recall", min=0.0, max=1.0, help="Fail below this recall")
    ] = 0.9,
    output_file: Annotated[
        Path | None, typer.Option("--output-file", "-o", help="Write JSON evidence report")
    ] = None,
    line_tolerance: Annotated[
        int,
        typer.Option("--line-tolerance", min=0, help="Maximum distance from a labeled source line"),
    ] = 3,
) -> None:
    """Measure precision and recall against versioned, owned ground truth."""
    from aegify.quality.artifacts import write_report
    from aegify.quality.benchmark_runner import benchmark_root, run_owned_benchmark

    try:
        if output_file and (
            output_file.resolve().is_relative_to(benchmark_root(target))
            or output_file.resolve() == ground_truth.resolve()
        ):
            raise ValueError("output must be outside the source directory and label file")
        report = run_owned_benchmark(target, ground_truth, line_tolerance=line_tolerance)
        rendered = report.model_dump_json(indent=2)
        if output_file:
            write_report(output_file, rendered)
        else:
            console.print(rendered)
    except (OSError, UnicodeError, ValueError) as error:
        _benchmark_error("Invalid or changed benchmark input:", error)
        raise typer.Exit(code=2) from error
    if report.analysis_status not in {ScanStatus.COMPLETED, ScanStatus.PARTIAL}:
        raise typer.Exit(code=2)
    if not report.evaluation_complete:
        raise typer.Exit(code=3)
    if (
        report.metrics.precision is None
        or report.metrics.recall is None
        or report.metrics.precision < min_precision
        or report.metrics.recall < min_recall
    ):
        raise typer.Exit(code=1)


@app.command("prepare-workspace")
def prepare_workspace_command(
    manifest: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    output: Annotated[Path, typer.Option("--output", "-o", help="New workspace directory")],
) -> None:
    """Prepare commit-pinned Git sources and local paths for scan-workspace."""
    console.print(str(_prepare_sources(manifest, output)), markup=False, highlight=False)


def _prepare_sources(manifest: Path, output: Path) -> Path:
    import subprocess

    from aegify.scanner.workspace_sources import prepare_workspace

    try:
        return prepare_workspace(manifest, output)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # Git diagnostics can contain credentials or remote-controlled terminal content.
        if isinstance(error, ValueError):
            _benchmark_error("Workspace preparation failed", error)
        else:
            console.print("Workspace preparation failed during file or Git transport access.")
        raise typer.Exit(code=2) from None


@app.command("scan-workspace")
def scan_workspace(
    manifest: Annotated[
        Path,
        typer.Argument(
            help="Path to a versioned Aegify workspace YAML manifest",
            exists=True,
            dir_okay=False,
        ),
    ],
    output: Annotated[
        str,
        typer.Option("--output", "-o", help="Output format: sarif or json"),
    ] = "sarif",
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-f", help="Output file path"),
    ] = None,
    severity: Annotated[
        str,
        typer.Option("--severity", "-s", help="Minimum finding severity"),
    ] = "medium",
    ai_tools: Annotated[
        bool,
        typer.Option(
            "--ai-tools/--no-ai-tools",
            help="Run evidence-bound AI review with allowlisted read-only tools",
        ),
    ] = False,
    model: Annotated[
        str,
        typer.Option("--model", "-m", help="AI model used for tool-grounded review"),
    ] = "claude-opus-5",
    max_ai_findings: Annotated[
        int,
        typer.Option("--max-ai-findings", min=1, max=1000, help="Bound AI review cost"),
    ] = 50,
    semantic_graph_file: Annotated[
        Path | None,
        typer.Option(
            "--semantic-graph-file",
            help="Write the complete semantic graph as JSONL",
        ),
    ] = None,
    program_graph_file: Annotated[
        Path | None,
        typer.Option(
            "--program-graph-file",
            help="Write the complete CFG/DFG/SSA/security graph as JSONL",
        ),
    ] = None,
    prepare_to: Annotated[
        Path | None,
        typer.Option(
            "--prepare-to", help="Fetch pinned sources into a new directory before scanning"
        ),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", exists=True, dir_okay=False, help="Scan configuration file"),
    ] = None,
) -> None:
    """Scan a multi-repository workspace with stable cross-repo identities."""
    from aegify.scanner.engine import ScanEngine

    cfg = AegifyConfig.from_yaml(config_path) if config_path else AegifyConfig.load(manifest.parent)
    if prepare_to is not None:
        manifest = _prepare_sources(manifest, prepare_to)
    cfg.rules.severity_threshold = severity
    cfg.llm.enabled = ai_tools
    cfg.llm.model = model
    engine = ScanEngine(config=cfg, capture_ai_source=ai_tools)
    result = engine.scan_workspace(manifest)

    if ai_tools and result.status == "completed" and result.findings:
        if not cfg.anthropic_api_key:
            console.print("[red]AI tool review requires ANTHROPIC_API_KEY or config key[/red]")
            raise typer.Exit(code=2)
        from aegify.llm.budget import TokenBudget
        from aegify.llm.client import LLMClient
        from aegify.llm.orchestrator import AISTASTOrchestrator
        from aegify.scanner.workspace import WorkspaceManifest

        workspace_manifest = WorkspaceManifest.load(manifest)
        budget = TokenBudget(total_budget=cfg.llm.token_budget, max_calls=cfg.llm.max_calls)
        client = LLMClient(
            api_key=cfg.anthropic_api_key,
            model=model,
            budget=budget,
            base_url=cfg.llm.base_url,
        )
        orchestrator = AISTASTOrchestrator()

        def model_call(system: str, prompt: str) -> dict[str, Any]:
            response = client.query(system, prompt, phase="verification")
            if not isinstance(response, dict):
                raise RuntimeError("Model returned no structured JSON")
            return response

        workspace_context = {
            "workspace_snapshot": result.workspace_snapshot,
            "repositories": [
                {"id": repository.id, "depends_on": repository.depends_on}
                for repository in workspace_manifest.repositories
            ],
            "semantic_summary": result.semantic_analysis.model_dump(mode="json"),
            "runtime_evidence_summary": result.runtime_evidence.model_dump(mode="json"),
            "attack_surface": [
                endpoint.model_dump(mode="json") for endpoint in result.endpoints[:500]
            ],
        }
        try:
            for finding in result.findings[:max_ai_findings]:
                finding.ai_review = orchestrator.review_finding(
                    finding,
                    model_call,
                    workspace=workspace_context,
                    model=model,
                    sources=engine.source_catalog,
                )
                finding.llm_analysis = finding.ai_review.model_dump_json()
            result.token_usage = budget.get_token_usage()
        finally:
            client.close()

    if semantic_graph_file is not None and result.status == "completed":
        engine.export_semantic_graph(semantic_graph_file)
    if program_graph_file is not None and result.status == "completed":
        engine.export_program_graph(program_graph_file)

    if output == "json":
        _output_json(result, output_file)
    elif output == "sarif":
        _output_sarif(result, output_file, call_graph=engine._last_call_graph)
    else:
        console.print(f"[red]Unsupported output format: {output}[/red]")
        raise typer.Exit(code=2)

    if exit_code := _scan_exit_code(result):
        raise typer.Exit(code=exit_code)


@app.command("index-scip-java")
def index_scip_java(
    manifest: Annotated[
        Path,
        typer.Argument(
            help="Path to a versioned Aegify workspace YAML manifest",
            exists=True,
            dir_okay=False,
        ),
    ],
    image: Annotated[
        str,
        typer.Option(
            "--image",
            help="scip-java container pinned as name@sha256:<digest>",
        ),
    ],
    execute: Annotated[
        bool,
        typer.Option(
            "--execute/--dry-run",
            help="Execute isolated index builds; default emits plans only",
        ),
    ] = False,
    approve_build: Annotated[
        bool,
        typer.Option(
            "--approve-build",
            help="Required acknowledgement for build-system execution",
        ),
    ] = False,
    artifact_directory: Annotated[
        Path | None,
        typer.Option(
            "--artifact-directory",
            help="Directory that retains generated index.scip files",
        ),
    ] = None,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-f", help="Write plan/evidence JSON"),
    ] = None,
) -> None:
    """Plan or run compiler-backed Java/Kotlin SCIP indexing per repository."""
    from aegify.harness import DockerVerificationExecutor
    from aegify.harness.docker import HarnessUnavailableError
    from aegify.semantic import ScipJavaPlanner

    if execute and not approve_build:
        console.print("[red]Index execution requires --approve-build.[/red]")
        raise typer.Exit(code=2)
    if execute and artifact_directory is None:
        console.print(
            "[red]Index execution requires --artifact-directory so outputs are retained.[/red]"
        )
        raise typer.Exit(code=2)

    try:
        workspace_plan = ScipJavaPlanner().plan(manifest, image)
        executor = DockerVerificationExecutor()
        reports: list[dict[str, Any]] = []
        failed_execution = False
        for repository in workspace_plan.repositories:
            if execute:
                assert artifact_directory is not None
                destination = artifact_directory / repository.repository_id
                report = executor.execute(
                    repository.verification_plan,
                    repository.workspace,
                    artifact_directory=destination,
                )
            else:
                report = executor.plan(
                    repository.verification_plan,
                    repository.workspace,
                )
            failed_execution = failed_execution or report.status != "passed"
            reports.append(
                {
                    "repository_id": repository.repository_id,
                    "targets": [target.model_dump(mode="json") for target in repository.targets],
                    "warnings": repository.warnings,
                    "verification": report.model_dump(mode="json"),
                }
            )
    except (ValueError, HarnessUnavailableError) as error:
        console.print(f"[red]scip-java indexing failed: {error}[/red]")
        raise typer.Exit(code=2) from error

    payload = {
        "contract_version": 1,
        "manifest": str(workspace_plan.manifest),
        "executed": execute,
        "warnings": workspace_plan.warnings,
        "repositories": reports,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True)
    if output_file is not None:
        output_file.write_text(rendered + "\n", encoding="utf-8")
        console.print(f"scip-java evidence written to {output_file}")
    else:
        console.print_json(rendered)

    if execute and failed_execution:
        raise typer.Exit(code=1)


@app.command("export-jvm-classpath")
def export_jvm_classpath(
    manifest: Annotated[
        Path,
        typer.Argument(
            help="Path to a versioned Aegify workspace YAML manifest",
            exists=True,
            dir_okay=False,
        ),
    ],
    image: Annotated[
        str,
        typer.Option(
            "--image",
            help="Exporter/build container pinned as name@sha256:<digest>",
        ),
    ],
    target_java: Annotated[
        int,
        typer.Option("--target-java", help="Highest Java release selected from JARs"),
    ] = 17,
    execute: Annotated[
        bool,
        typer.Option(
            "--execute/--dry-run",
            help="Execute isolated Maven/Gradle builds; default emits plans only",
        ),
    ] = False,
    approve_build: Annotated[
        bool,
        typer.Option(
            "--approve-build",
            help="Required acknowledgement for build-system execution",
        ),
    ] = False,
    artifact_directory: Annotated[
        Path | None,
        typer.Option(
            "--artifact-directory",
            help="Directory retaining bundles and materialized classpath snapshots",
        ),
    ] = None,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-f", help="Write plan/evidence JSON"),
    ] = None,
) -> None:
    """Plan or export SHA-verified JVM classpaths in isolated containers."""
    from aegify.harness import DockerVerificationExecutor
    from aegify.harness.docker import HarnessUnavailableError
    from aegify.semantic import (
        JvmClasspathBundleMaterializer,
        JvmClasspathPlanner,
    )

    if execute and not approve_build:
        console.print("[red]Classpath export requires --approve-build.[/red]")
        raise typer.Exit(code=2)
    if execute and artifact_directory is None:
        console.print(
            "[red]Classpath export requires --artifact-directory so outputs are retained.[/red]"
        )
        raise typer.Exit(code=2)

    try:
        workspace_plan = JvmClasspathPlanner().plan(
            manifest,
            image,
            target_java=target_java,
        )
        executor = DockerVerificationExecutor()
        materializer = JvmClasspathBundleMaterializer()
        reports: list[dict[str, Any]] = []
        failed_execution = False
        for repository in workspace_plan.repositories:
            if execute:
                assert artifact_directory is not None
                destination = artifact_directory / repository.repository_id
                report = executor.execute(
                    repository.verification_plan,
                    repository.workspace,
                    artifact_directory=destination,
                )
            else:
                report = executor.plan(
                    repository.verification_plan,
                    repository.workspace,
                )
            failed_execution = failed_execution or report.status != "passed"
            materialized: list[dict[str, Any]] = []
            materialization_errors: list[str] = []
            if execute:
                assert artifact_directory is not None
                results = {step.id: step for step in report.steps}
                for target in repository.targets:
                    step = results.get(target.step_id)
                    if step is None or step.status != "passed":
                        continue
                    artifact = next(
                        (
                            item
                            for item in step.artifacts
                            if item.relative_path == target.expected_output
                        ),
                        None,
                    )
                    if artifact is None or not artifact.retained_path:
                        materialization_errors.append(
                            f"{target.step_id}: retained classpath bundle is missing"
                        )
                        failed_execution = True
                        continue
                    snapshot_directory = (
                        artifact_directory
                        / repository.repository_id
                        / "snapshots"
                        / f"{target.step_id}-{report.id}"
                    )
                    try:
                        snapshot = materializer.materialize(
                            Path(artifact.retained_path),
                            snapshot_directory,
                            expected_repository_id=repository.repository_id,
                        )
                    except (OSError, ValueError) as error:
                        materialization_errors.append(f"{target.step_id}: {error}")
                        failed_execution = True
                        continue
                    materialized.append(snapshot.model_dump(mode="json"))
            reports.append(
                {
                    "repository_id": repository.repository_id,
                    "targets": [target.model_dump(mode="json") for target in repository.targets],
                    "warnings": repository.warnings,
                    "verification": report.model_dump(mode="json"),
                    "materialized_snapshots": materialized,
                    "materialization_errors": materialization_errors,
                }
            )
    except (ValueError, HarnessUnavailableError) as error:
        console.print(f"[red]JVM classpath export failed: {error}[/red]")
        raise typer.Exit(code=2) from error

    payload = {
        "contract_version": 1,
        "manifest": str(workspace_plan.manifest),
        "target_java": workspace_plan.target_java,
        "executed": execute,
        "warnings": workspace_plan.warnings,
        "repositories": reports,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True)
    if output_file is not None:
        output_file.write_text(rendered + "\n", encoding="utf-8")
        console.print(f"JVM classpath evidence written to {output_file}")
    else:
        console.print_json(rendered)

    if execute and failed_execution:
        raise typer.Exit(code=1)


@app.command("audit-rules")
def audit_rule_files(
    path: Annotated[
        Path,
        typer.Argument(help="Rule YAML file or directory", exists=True),
    ],
    strict: Annotated[
        bool,
        typer.Option(
            "--strict/--no-strict",
            help="Fail on unsupported fields as well as hard errors",
        ),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit the full machine-readable audit report"),
    ] = False,
) -> None:
    """Validate that YAML rules map to executable scanner semantics."""
    from aegify.rules.audit import audit_rules

    report = audit_rules(path)
    if json_output:
        console.print_json(report.model_dump_json())
    else:
        table = Table(title="Aegify Rule Audit")
        table.add_column("Metric")
        table.add_column("Count", justify="right")
        table.add_row("Files", str(report.files))
        table.add_row("Rules", str(report.rules))
        table.add_row("Loadable rules", str(report.loadable_rules))
        table.add_row("Executable rules", str(report.executable_rules))
        table.add_row("Disabled rules", str(report.disabled_rules))
        table.add_row("Patterns", str(report.patterns))
        table.add_row("Executable patterns", str(report.executable_patterns))
        table.add_row("Errors", str(report.errors))
        table.add_row("Warnings", str(report.warnings))
        console.print(table)
        if report.unsupported_fields:
            fields = ", ".join(
                f"{name}={count}" for name, count in list(report.unsupported_fields.items())[:12]
            )
            console.print(f"Unsupported fields: {fields}")
        if report.deferred_languages:
            languages = ", ".join(
                f"{name}={count}" for name, count in report.deferred_languages.items()
            )
            console.print(f"Deferred language declarations: {languages}")

    if report.errors or (strict and report.warnings):
        raise typer.Exit(code=2)


@app.command("test-rule")
def test_rule(
    rule_file: Annotated[Path, typer.Argument(help="One YAML rule; source is never executed")],
    fixtures: Annotated[Path, typer.Option("--fixtures", help="Versioned JSON fixture suite")],
    output_file: Annotated[Path | None, typer.Option("--output-file", "-o")] = None,
    timeout_seconds: Annotated[
        int, typer.Option("--timeout-seconds", min=1, max=120, help="Whole-suite wall deadline")
    ] = 30,
    json_output: Annotated[bool, typer.Option("--json", help="Emit the full JSON report")] = False,
) -> None:
    """Evaluate exact finding locations with one positive and two negative controls.

    Exit 0=passed, 1=mismatched findings, 2=invalid input/worker failure,
    3=incomplete analysis or insufficient controls. No AI or application execution.
    """
    from aegify.quality.rule_fixtures import (
        MAX_RULE_BYTES,
        MAX_SUITE_BYTES,
        FixtureReport,
        RuleFixtureSuite,
        read_input,
        run_rule_fixtures,
        strict_json,
    )

    if os.name != "posix":
        report = FixtureReport(status="error", issues=["unsupported_platform"])
    else:
        try:
            rule_yaml = read_input(rule_file, MAX_RULE_BYTES).decode("utf-8")
            suite = RuleFixtureSuite.model_validate(
                strict_json(read_input(fixtures, MAX_SUITE_BYTES))
            )
            report = run_rule_fixtures(rule_yaml, suite, timeout_seconds=timeout_seconds)
        except OSError, ValueError, UnicodeError, RecursionError:
            report = FixtureReport(status="error", issues=["invalid_input"])
    encoded = report.model_dump_json(indent=2)
    if output_file is not None:
        try:
            output_file.write_text(encoded + "\n", encoding="utf-8")
        except OSError:
            console.print("Could not write the fixture report.", style="red")
            raise typer.Exit(code=2) from None
    if json_output:
        print(encoded)
    else:
        table = Table(title=f"Rule fixtures: {report.status}")
        for label in ("Case", "Status", "TP", "FP", "FN", "Analysis gaps"):
            table.add_column(label)
        for case in report.cases:
            metrics = case.metrics
            table.add_row(
                case.id,
                case.status,
                str(metrics.true_positives) if metrics else "—",
                str(metrics.false_positives) if metrics else "—",
                str(metrics.false_negatives) if metrics else "—",
                ", ".join(case.issues),
            )
        console.print(table)
        if report.issues:
            console.print(", ".join(report.issues))
        for diagnostic in report.diagnostics:
            message = str(diagnostic.get("message", "Invalid rule"))
            console.print(Text("".join(char if char.isprintable() else " " for char in message)))
        console.print("Fixture labels measure this suite only; source code was not executed.")
    if report.exit_code:
        raise typer.Exit(code=report.exit_code)


@app.command("verify-plan")
def verify_plan(
    plan_file: Annotated[
        Path,
        typer.Argument(
            help="Versioned verification-plan YAML",
            exists=True,
            dir_okay=False,
        ),
    ],
    workspace: Annotated[
        Path,
        typer.Argument(
            help="Source workspace copied into the isolated run",
            exists=True,
            file_okay=False,
        ),
    ],
    execute: Annotated[
        bool,
        typer.Option(
            "--execute/--dry-run",
            help="Execute containers; the default only emits the resolved plan",
        ),
    ] = False,
    approve_dynamic: Annotated[
        bool,
        typer.Option(
            "--approve-dynamic",
            help="Required acknowledgement for dynamic execution",
        ),
    ] = False,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-f", help="Write evidence JSON to this path"),
    ] = None,
    artifact_directory: Annotated[
        Path | None,
        typer.Option(
            "--artifact-directory",
            help="Retain declared regular-file outputs beneath this directory",
        ),
    ] = None,
) -> None:
    """Plan or run policy-bounded verification in an isolated Docker container."""
    from aegify.harness import DockerVerificationExecutor, VerificationPlan
    from aegify.harness.docker import HarnessUnavailableError

    try:
        plan = VerificationPlan.load(plan_file)
        executor = DockerVerificationExecutor()
        if execute:
            if not approve_dynamic:
                console.print("[red]Dynamic execution requires --approve-dynamic.[/red]")
                raise typer.Exit(code=2)
            report = executor.execute(
                plan,
                workspace,
                artifact_directory=artifact_directory,
            )
        else:
            report = executor.plan(plan, workspace)
    except (ValueError, HarnessUnavailableError) as error:
        console.print(f"[red]Verification plan failed: {error}[/red]")
        raise typer.Exit(code=2) from error

    payload = report.model_dump_json(indent=2)
    if output_file is not None:
        output_file.write_text(payload + "\n", encoding="utf-8")
        console.print(f"Verification evidence written to {output_file}")
    else:
        console.print_json(payload)

    if execute and report.status != "passed":
        raise typer.Exit(code=1)


@app.command("verify-http")
def verify_http(
    plan_file: Annotated[
        Path,
        typer.Argument(
            help="Versioned loopback HTTP verification-plan YAML",
            exists=True,
            dir_okay=False,
        ),
    ],
    workspace: Annotated[
        Path,
        typer.Argument(
            help="Source workspace copied into the isolated run",
            exists=True,
            file_okay=False,
        ),
    ],
    execute: Annotated[
        bool,
        typer.Option(
            "--execute/--dry-run",
            help="Execute the service and HTTP cases; default emits the plan",
        ),
    ] = False,
    approve_dynamic: Annotated[
        bool,
        typer.Option(
            "--approve-dynamic",
            help="Required acknowledgement for service execution",
        ),
    ] = False,
    artifact_directory: Annotated[
        Path | None,
        typer.Option(
            "--artifact-directory",
            help="Retain the redacted HTTP evidence JSON beneath this directory",
        ),
    ] = None,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-f", help="Write plan/run evidence JSON"),
    ] = None,
) -> None:
    """Plan or run loopback-only HTTP verification in an isolated container."""
    from aegify.harness import HttpVerificationExecutor, HttpVerificationPlan
    from aegify.harness.docker import HarnessUnavailableError

    if execute and not approve_dynamic:
        console.print("[red]HTTP execution requires --approve-dynamic.[/red]")
        raise typer.Exit(code=2)
    if execute and artifact_directory is None:
        console.print("[red]HTTP execution requires --artifact-directory to retain evidence.[/red]")
        raise typer.Exit(code=2)
    try:
        plan = HttpVerificationPlan.load(plan_file)
        executor = HttpVerificationExecutor()
        if execute:
            assert artifact_directory is not None
            report = executor.execute(plan, workspace, artifact_directory)
        else:
            report = executor.plan(plan, workspace)
    except (ValueError, HarnessUnavailableError) as error:
        console.print(f"[red]HTTP verification failed: {error}[/red]")
        raise typer.Exit(code=2) from error

    payload = report.model_dump_json(indent=2)
    if output_file is not None:
        output_file.write_text(payload + "\n", encoding="utf-8")
        console.print(f"HTTP verification evidence written to {output_file}")
    else:
        console.print_json(payload)
    if execute and report.status != "passed":
        raise typer.Exit(code=1)


@app.command("verify-browser")
def verify_browser(
    plan_file: Annotated[
        Path,
        typer.Argument(
            help="Versioned loopback Playwright verification-plan YAML",
            exists=True,
            dir_okay=False,
        ),
    ],
    workspace: Annotated[
        Path,
        typer.Argument(
            help="Source workspace copied into the isolated browser run",
            exists=True,
            file_okay=False,
        ),
    ],
    execute: Annotated[
        bool,
        typer.Option("--execute/--dry-run", help="Run Playwright; default emits a plan"),
    ] = False,
    approve_dynamic: Annotated[
        bool,
        typer.Option(
            "--approve-dynamic",
            help="Required acknowledgement for service/browser execution",
        ),
    ] = False,
    artifact_directory: Annotated[
        Path | None,
        typer.Option(
            "--artifact-directory",
            help="Retain redacted browser evidence beneath this directory",
        ),
    ] = None,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-f", help="Write plan/run evidence JSON"),
    ] = None,
) -> None:
    """Plan or run a loopback-only Playwright journey with egress blocked."""
    from aegify.harness import BrowserVerificationExecutor, BrowserVerificationPlan
    from aegify.harness.docker import HarnessUnavailableError

    if execute and not approve_dynamic:
        console.print("[red]Browser execution requires --approve-dynamic.[/red]")
        raise typer.Exit(code=2)
    if execute and artifact_directory is None:
        console.print(
            "[red]Browser execution requires --artifact-directory to retain evidence.[/red]"
        )
        raise typer.Exit(code=2)
    try:
        plan = BrowserVerificationPlan.load(plan_file)
        executor = BrowserVerificationExecutor()
        if execute:
            assert artifact_directory is not None
            report = executor.execute(plan, workspace, artifact_directory)
        else:
            report = executor.plan(plan, workspace)
    except (ValueError, HarnessUnavailableError) as error:
        console.print(f"[red]Browser verification failed: {error}[/red]")
        raise typer.Exit(code=2) from error

    payload = report.model_dump_json(indent=2)
    if output_file is not None:
        output_file.write_text(payload + "\n", encoding="utf-8")
        console.print(f"Browser verification evidence written to {output_file}")
    else:
        console.print_json(payload)
    if execute and report.status != "passed":
        raise typer.Exit(code=1)


@app.command("verify-proxy")
def verify_proxy(
    plan_file: Annotated[
        Path,
        typer.Argument(
            help="Versioned loopback intercepting-proxy plan YAML",
            exists=True,
            dir_okay=False,
        ),
    ],
    workspace: Annotated[
        Path,
        typer.Argument(
            help="Source workspace copied into the isolated proxy run",
            exists=True,
            file_okay=False,
        ),
    ],
    execute: Annotated[
        bool,
        typer.Option(
            "--execute/--dry-run",
            help="Run proxy mutations; default emits a plan",
        ),
    ] = False,
    approve_dynamic: Annotated[
        bool,
        typer.Option(
            "--approve-dynamic",
            help="Required acknowledgement for service/proxy execution",
        ),
    ] = False,
    artifact_directory: Annotated[
        Path | None,
        typer.Option(
            "--artifact-directory",
            help="Retain redacted proxy evidence beneath this directory",
        ),
    ] = None,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-f", help="Write plan/run evidence JSON"),
    ] = None,
) -> None:
    """Plan or run loopback interception and declarative request mutation."""
    from aegify.harness import ProxyVerificationExecutor, ProxyVerificationPlan
    from aegify.harness.docker import HarnessUnavailableError

    if execute and not approve_dynamic:
        console.print("[red]Proxy execution requires --approve-dynamic.[/red]")
        raise typer.Exit(code=2)
    if execute and artifact_directory is None:
        console.print(
            "[red]Proxy execution requires --artifact-directory to retain evidence.[/red]"
        )
        raise typer.Exit(code=2)
    try:
        plan = ProxyVerificationPlan.load(plan_file)
        executor = ProxyVerificationExecutor()
        if execute:
            assert artifact_directory is not None
            report = executor.execute(plan, workspace, artifact_directory)
        else:
            report = executor.plan(plan, workspace)
    except (ValueError, HarnessUnavailableError) as error:
        console.print(f"[red]Proxy verification failed: {error}[/red]")
        raise typer.Exit(code=2) from error

    payload = report.model_dump_json(indent=2)
    if output_file is not None:
        output_file.write_text(payload + "\n", encoding="utf-8")
        console.print(f"Proxy verification evidence written to {output_file}")
    else:
        console.print_json(payload)
    if execute and report.status != "passed":
        raise typer.Exit(code=1)


@app.command("agent-run")
def agent_run(
    scan_result_file: Annotated[
        Path,
        typer.Argument(
            help="Aegify JSON scan result",
            exists=True,
            dir_okay=False,
        ),
    ],
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-o", help="Write the agent-run evidence artifact"),
    ] = None,
    mode: Annotated[
        str,
        typer.Option("--mode", help="Analysis depth: lite or deep"),
    ] = "deep",
    provider: Annotated[
        str,
        typer.Option(
            "--provider",
            help="deterministic, anthropic-api, openai-api, codex, or claude",
        ),
    ] = "deterministic",
    model: Annotated[
        str,
        typer.Option("--model", help="Provider model ID; provider default when omitted"),
    ] = "",
    workspace: Annotated[
        Path,
        typer.Option(
            "--workspace",
            help="Read-only workspace exposed to Codex or Claude Code",
            exists=True,
            file_okay=False,
        ),
    ] = Path("."),
    cve_file: Annotated[
        Path | None,
        typer.Option(
            "--cve-file",
            help="Optional JSON array of evidence-bound CVE candidates",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    source_tools: Annotated[
        bool,
        typer.Option("--source-tools", help="Let agents request bounded source reads and searches"),
    ] = False,
    source_root: Annotated[
        list[str] | None,
        typer.Option(
            "--source-root", help="Bind a scanned repository ID to a checkout: ID=PATH; repeatable"
        ),
    ] = None,
    max_agent_rounds: Annotated[
        int,
        typer.Option(
            "--max-agent-rounds", min=1, max=8, help="Model calls per role with source tools"
        ),
    ] = 4,
    max_agent_tools: Annotated[
        int,
        typer.Option(
            "--max-agent-tools", min=0, max=30, help="Tool requests per role, including cache hits"
        ),
    ] = 12,
    checkpoint: Annotated[
        Path | None,
        typer.Option("--checkpoint", help="Private durable call journal outside source roots"),
    ] = None,
    resume: Annotated[
        bool, typer.Option("--resume", help="Replay a matching checkpoint before new calls")
    ] = False,
    ignore_user_config: Annotated[
        bool,
        typer.Option(
            "--ignore-user-config",
            help="Codex only: omit user config; keep authentication and rules",
        ),
    ] = False,
) -> None:
    """Run the six-agent pipeline from an immutable Aegify scan artifact."""
    from pydantic import TypeAdapter, ValidationError

    from aegify.agents.backends import (
        AgentBackend,
        AnthropicAPIBackend,
        CommandAgentBackend,
        CommandBackendConfig,
        OpenAIResponsesBackend,
    )
    from aegify.agents.checkpoint import CheckpointBackend
    from aegify.agents.models import (
        AgentExplorationLimits,
        AgentRunMode,
        AgentRunStatus,
        CveCandidate,
    )
    from aegify.agents.pipeline import SecurityAgentPipeline
    from aegify.llm.budget import TokenBudget
    from aegify.llm.client import LLMClient
    from aegify.llm.sources import SourceCatalog
    from aegify.quality.artifacts import write_report
    from aegify.quality.provenance import _code_digest

    if mode not in {"lite", "deep"}:
        console.print("[red]--mode must be lite or deep[/red]")
        raise typer.Exit(code=2)
    if provider not in {
        "deterministic",
        "anthropic-api",
        "openai-api",
        "codex",
        "claude",
    }:
        console.print("[red]Unsupported agent provider[/red]")
        raise typer.Exit(code=2)
    if source_tools and provider == "deterministic":
        console.print("[red]--source-tools requires a model provider[/red]")
        raise typer.Exit(code=2)
    if source_root and not source_tools:
        console.print("[red]--source-root requires --source-tools[/red]")
        raise typer.Exit(code=2)
    if resume and checkpoint is None or checkpoint is not None and provider == "deterministic":
        console.print(
            "[red]--resume requires --checkpoint; checkpoint requires a model provider[/red]"
        )
        raise typer.Exit(code=2)
    if ignore_user_config and provider != "codex":
        console.print("[red]--ignore-user-config requires --provider codex[/red]")
        raise typer.Exit(code=2)
    if checkpoint is not None and provider in {"codex", "claude"} and not model:
        console.print("[red]CLI checkpoint recovery requires an explicit --model[/red]")
        raise typer.Exit(code=2)
    if checkpoint is not None:
        forbidden = [scan_result_file, cve_file, output_file]
        checkpoint_paths = {checkpoint.resolve(), Path(str(checkpoint) + ".lock").resolve()}
        source_directories = [workspace] + [
            Path(value.partition("=")[2]) for value in source_root or []
        ]
        if any(
            path is not None and path.resolve() in checkpoint_paths for path in forbidden
        ) or any(
            checkpoint.resolve().is_relative_to(path.resolve()) for path in source_directories
        ):
            console.print(
                "[red]Checkpoint must be separate from inputs, output and source roots[/red]"
            )
            raise typer.Exit(code=2)
    try:
        if scan_result_file.stat().st_size > 100_000_000:
            raise ValueError("scan result exceeds 100 MB")
        scan_result = ScanResult.model_validate_json(scan_result_file.read_text(encoding="utf-8"))
        candidates: list[CveCandidate] = []
        if cve_file is not None:
            if cve_file.stat().st_size > 5_000_000:
                raise ValueError("CVE input exceeds 5 MB")
            candidates = TypeAdapter(list[CveCandidate]).validate_json(
                cve_file.read_text(encoding="utf-8")
            )
    except (OSError, UnicodeError, ValueError, ValidationError) as error:
        console.print(f"[red]Invalid agent input: {error}[/red]")
        raise typer.Exit(code=2) from error

    backend: AgentBackend | None = None
    model_client: LLMClient | None = None
    sources: SourceCatalog | None = None
    if source_tools:
        roots: dict[str, Path] = {}
        repositories = {source.repository_id or "local" for source in scan_result.analyzed_sources}
        try:
            for value in source_root or []:
                repository, separator, directory = value.partition("=")
                if (
                    not separator
                    or not directory
                    or repository not in repositories
                    or repository in roots
                ):
                    raise ValueError(
                        "source roots must bind unique scanned repository IDs as ID=PATH"
                    )
                root = Path(directory).absolute()
                if not root.is_dir():
                    raise ValueError("source root must be an existing directory")
                roots[repository] = root
            if not roots:
                roots["local"] = workspace.absolute()
            sources = SourceCatalog.from_scan(scan_result, roots)
        except (OSError, ValueError) as error:
            console.print(f"[red]Invalid source binding: {error}[/red]")
            raise typer.Exit(code=2) from error
    config = AegifyConfig.load(workspace)
    if provider == "anthropic-api":
        api_key = config.anthropic_api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        if not api_key:
            console.print("[red]anthropic-api requires ANTHROPIC_API_KEY[/red]")
            raise typer.Exit(code=2)
        selected_model = model or config.llm.model
        model_client = LLMClient(
            api_key=api_key,
            model=selected_model,
            budget=TokenBudget(
                total_budget=config.llm.token_budget,
                max_calls=config.llm.max_calls,
            ),
            base_url=config.llm.base_url,
        )
        backend = AnthropicAPIBackend(model_client)
    elif provider == "openai-api":
        api_key = os.environ.get("OPENAI_API_KEY", "")
        if not api_key:
            console.print("[red]openai-api requires OPENAI_API_KEY[/red]")
            raise typer.Exit(code=2)
        backend = OpenAIResponsesBackend(
            api_key,
            model=model or "gpt-5.5",
        )
    elif provider in {"codex", "claude"}:
        try:
            backend = CommandAgentBackend(
                CommandBackendConfig(
                    kind=provider,
                    executable=provider,
                    model=model,
                    ignore_user_config=ignore_user_config,
                ),
                workspace,
            )
        except ValueError as error:
            console.print(f"[red]Agent provider unavailable: {error}[/red]")
            raise typer.Exit(code=2) from error

    journal: CheckpointBackend | None = None
    try:
        if checkpoint is not None:
            assert backend is not None
            executable_digest = None
            if isinstance(backend, CommandAgentBackend):
                import hashlib

                with Path(backend.executable).open("rb") as executable_file:
                    executable_digest = hashlib.file_digest(executable_file, "sha256").hexdigest()
            identity = {
                "scan": scan_result.model_dump(mode="json"),
                "cves": [candidate.model_dump(mode="json") for candidate in candidates],
                "provider": provider,
                "model": getattr(backend, "model", model_client.model if model_client else model),
                "command": backend.config.model_dump()
                if isinstance(backend, CommandAgentBackend)
                else None,
                "executable_digest": executable_digest,
                "workspace": str(workspace.resolve()),
                "source_catalog": sources.summary() if sources else None,
                "mode": mode,
                "source_tools": source_tools,
                "max_rounds": max_agent_rounds,
                "max_tools": max_agent_tools,
                "configuration": config.model_dump(mode="json", exclude={"anthropic_api_key"}),
                "implementation": _code_digest(Path(__file__).parent, {".py", ".yaml", ".yml"}),
            }
            journal = CheckpointBackend(backend, checkpoint, identity=identity, resume=resume)
            backend = journal
        run = SecurityAgentPipeline(
            backend,
            source_tools=source_tools,
            source_limits=AgentExplorationLimits(
                max_rounds=max_agent_rounds, max_tool_calls=max_agent_tools
            ),
        ).run(
            scan_result,
            mode=AgentRunMode(mode),
            cves=candidates,
            sources=sources,
        )
    except (OSError, RuntimeError, ValueError, ValidationError) as error:
        console.print(f"[red]Agent run failed: {error}[/red]")
        raise typer.Exit(code=2) from error
    finally:
        if journal is not None:
            journal.close()
        if model_client is not None:
            model_client.close()
    rendered = run.model_dump_json(indent=2)
    if output_file is not None:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        write_report(output_file, rendered)
        console.print(f"Agent evidence written to {output_file}")
        console.print(f"Artifact digest: {run.artifact_digest}")
    else:
        console.print_json(rendered)
    if run.status in {AgentRunStatus.PARTIAL, AgentRunStatus.AWAITING_APPROVAL}:
        raise typer.Exit(code=3)
    if run.status != AgentRunStatus.COMPLETED:
        raise typer.Exit(code=2)


@app.command("scan-pr")
def scan_pr(
    target: Annotated[
        Path,
        typer.Argument(
            help="Repository root directory",
            exists=True,
        ),
    ],
    base_ref: Annotated[
        str | None,
        typer.Option("--base-ref", help="Base git ref for diff (auto-detected if omitted)"),
    ] = None,
    changed_files: Annotated[
        str | None,
        typer.Option(
            "--changed-files",
            help="Comma-separated list of changed files (overrides git diff)",
        ),
    ] = None,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file", "-f", help="SARIF output file path"),
    ] = None,
    comment_file: Annotated[
        Path | None,
        typer.Option("--comment-file", help="PR comment markdown output path"),
    ] = None,
    severity: Annotated[
        str,
        typer.Option("--severity", "-s", help="Minimum severity: critical, high, medium, low"),
    ] = "low",
    model: Annotated[
        str,
        typer.Option("--model", "-m", help="LLM model to use"),
    ] = "claude-opus-5",
    max_related: Annotated[
        int,
        typer.Option("--max-related", help="Max related files to include in scan"),
    ] = 150,
    llm: Annotated[
        bool,
        typer.Option("--llm/--no-llm", help="Enable LLM verification"),
    ] = True,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Verbose output"),
    ] = False,
) -> None:
    """Scan changed and related files in a pull request."""
    log_level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    target = target.resolve()

    # Load config
    cfg = AegifyConfig.load(target)
    cfg.rules.severity_threshold = severity
    cfg.llm.enabled = llm
    cfg.llm.model = model

    if llm and not cfg.anthropic_api_key:
        console.print("[red]AEGIFY_ANTHROPIC_API_KEY env var is required for scan-pr[/red]")
        raise typer.Exit(code=2)

    # Step 1: Resolve changed files
    from aegify.scanner.diff_resolver import DiffResolver

    resolver = DiffResolver(target)
    explicit = changed_files.split(",") if changed_files else None
    changed = resolver.get_changed_files(base_ref=base_ref, explicit_files=explicit)

    if not changed:
        console.print("[yellow]No changed files detected — nothing to scan.[/yellow]")
        raise typer.Exit(code=0)

    console.print(
        Panel(
            f"[bold]Aegify v{__version__} — PR Scan[/bold]\n"
            f"Changed files: {len(changed)}\n"
            f"Severity: >= {severity}\n"
            f"LLM: {'enabled' if llm else 'disabled'}" + (f"\nModel: {model}" if llm else ""),
            title="PR Scan Configuration",
        )
    )

    # Step 2: Parse changed files to get ASTs, then find related files
    from aegify.scanner.engine import ScanEngine

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=30),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        TextColumn("{task.fields[eta]}"),
        console=console,
    )
    task_id = progress.add_task("Initializing...", total=100, eta="")

    def on_progress(prog: ScanProgress) -> None:
        eta_str = ""
        if prog.eta_seconds is not None and prog.eta_seconds > 0:
            mins, secs = divmod(int(prog.eta_seconds), 60)
            eta_str = f"ETA {mins}m{secs:02d}s" if mins else f"ETA {secs}s"
        desc = f"[{prog.phase}/{prog.phase_total}] {prog.message}"
        progress.update(
            task_id, completed=prog.overall_progress * 100, description=desc, eta=eta_str
        )

    engine = ScanEngine(config=cfg, on_progress=on_progress)

    # Parse changed files first to get ASTs for import resolution
    from aegify.scanner.ast_parser import ASTParser

    parser = ASTParser()
    changed_asts = []
    for f in changed:
        ast = parser.parse_file(f)
        if ast:
            changed_asts.append(ast)

    # Find related files
    related = resolver.find_related_files(changed, changed_asts, max_related=max_related)
    all_files = list(dict.fromkeys(changed + related))  # Dedupe preserving order

    console.print(
        f"  Changed: {len(changed)} files | Related: {len(related)} files | "
        f"Total: {len(all_files)} files"
    )

    # Step 3: Run scan on all files
    with progress:
        result = engine.scan_files(target, all_files)
        progress.update(task_id, completed=100, description=f"Scan {result.status.value}", eta="")

    console.print(f"  Found {len(result.findings)} findings before LLM verification")

    # Step 4: LLM verification (all findings)
    if llm and result.findings and result.status != ScanStatus.FAILED:
        console.print("\n[bold]Running LLM verification on all findings...[/bold]")
        from aegify.llm.pr_verifier import PRVerifier

        verifier = PRVerifier(
            api_key=cfg.anthropic_api_key,
            model=cfg.llm.model,
            token_budget=cfg.llm.token_budget,
            max_calls=cfg.llm.max_calls,
            batch_size=cfg.llm.batch_size,
            base_url=cfg.llm.base_url,
        )

        # Get the file ASTs from the engine for context
        file_asts = []
        for f in all_files:
            ast = parser.parse_file(f)
            if ast:
                file_asts.append(ast)

        try:
            result.findings = verifier.verify_all(result.findings, file_asts)
            result.token_usage = verifier.get_token_usage()
        finally:
            verifier.client.close()

        console.print(
            f"  After AI review: {len(result.findings)} findings retained | "
            f"{format_token_usage(result.token_usage)}"
        )

    # Step 5: Output SARIF
    sarif_path = output_file or Path("aegify-results.sarif")
    _output_sarif(result, sarif_path, call_graph=engine._last_call_graph)

    # Step 6: Output PR comment markdown
    from aegify.reporter.github import generate_pr_comment

    comment = generate_pr_comment(
        result,
        changed_files=changed,
        related_files=related,
        token_usage=result.token_usage,
    )

    md_path = comment_file or Path("aegify-pr-comment.md")
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(comment)
    console.print(f"  PR comment written to {md_path}")

    # Console summary
    _output_console(result)

    # Exit code
    if exit_code := _scan_exit_code(result):
        raise typer.Exit(code=exit_code)


def _output_console(result: ScanResult) -> None:
    """Pretty-print scan results to console."""
    console.print()

    if result.status != ScanStatus.COMPLETED or result.analysis_gaps:
        lines = [f"Analysis {result.status.value}. Coverage is incomplete; review the diagnostics."]
        lines.extend(
            f"{gap.code}: {gap.message} ({gap.affected_count})" for gap in result.analysis_gaps
        )
        console.print(Panel(Text("\n".join(lines), style="yellow"), title="Analysis health"))

    if not result.findings and result.status == ScanStatus.COMPLETED and not result.analysis_gaps:
        console.print(
            Panel("[bold green]No security findings detected.[/bold green]", title="Results")
        )
    elif result.findings:
        table = Table(title=f"Security Findings ({len(result.findings)})")
        table.add_column("Severity", width=10)
        table.add_column("Gate", width=9)
        table.add_column("Rule", width=14)
        table.add_column("Location", width=40)
        table.add_column("Message")
        table.add_column("Confidence", width=10)

        for finding in result.findings:
            sev_color = SEVERITY_COLORS.get(finding.severity.value, "white")
            table.add_row(
                Text(finding.severity.value.upper(), style=f"bold {sev_color}"),
                finding.disposition.value.upper(),
                finding.rule_id,
                f"{finding.file_path}:{finding.line_start}",
                finding.message[:80] + "..." if len(finding.message) > 80 else finding.message,
                f"{finding.confidence:.0%}",
            )

        console.print(table)

    # Summary
    counts = result.findings_count
    disposition_counts = result.disposition_count
    console.print(
        f"\n[bold]Summary[/bold]: "
        f"[red]{counts.get('critical', 0)} critical[/red], "
        f"[dark_orange]{counts.get('high', 0)} high[/dark_orange], "
        f"[yellow]{counts.get('medium', 0)} medium[/yellow], "
        f"[blue]{counts.get('low', 0)} low[/blue]"
    )
    console.print(
        f"Gate: {disposition_counts.get('blocking', 0)} blocking, "
        f"{disposition_counts.get('advisory', 0)} advisory"
    )
    console.print(
        f"Files scanned: {result.files_scanned} | Duration: {result.duration_seconds:.1f}s"
    )

    if has_model_activity(result.token_usage):
        console.print(format_token_usage(result.token_usage))


def _output_sarif(
    result: ScanResult,
    output_file: Path | None,
    call_graph: object | None = None,
) -> None:
    """Output SARIF report."""
    from aegify.reporter.sarif import SARIFReporter

    reporter = SARIFReporter()

    if output_file:
        reporter.write(result, output_file, call_graph=call_graph)
        console.print(f"SARIF report written to {output_file}")
    else:
        sarif = reporter.generate(result, call_graph=call_graph)
        print(json.dumps(sarif, indent=2))


def _output_json(result: ScanResult, output_file: Path | None) -> None:
    """Output raw JSON."""
    data = result.model_dump(mode="json")

    if output_file:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w") as f:
            json.dump(data, f, indent=2)
        console.print(f"JSON report written to {output_file}")
    else:
        print(json.dumps(data, indent=2))


def _output_github(result: ScanResult, output_file: Path | None) -> None:
    """Output GitHub PR comment markdown."""
    from aegify.reporter.github import GitHubReporter

    reporter = GitHubReporter()
    comment = reporter.generate_comment(result)

    if output_file:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text(comment)
        console.print(f"GitHub comment written to {output_file}")
    else:
        print(comment)


if __name__ == "__main__":
    app()
