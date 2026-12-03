"use client";

import { StyledSelect } from "@/components/ui/styled-select";
import { useI18n } from "@/components/locale-provider";
import { useEffect, useMemo, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { Activity, ArrowLeft, ArrowRight, Check, Copy, Download, FileCode2, GitBranch, Layers, Loader2, MonitorSmartphone, Route, Search, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { CodeHighlight } from "@/components/code-highlight";
import { SeverityBadge } from "@/components/severity-badge";
import { EvidenceWorkbench, type FindingEvidenceView } from "@/components/finding/evidence-workbench";
import { handlerRange, parseEndpointContract, parseEndpointEvidence, type EvidenceKind } from "@/lib/endpoint-evidence";

interface EndpointDetail {
  id: string; scanId: string; path: string; method: string; handlerFunction: string;
  filePath: string; lineStart: number; lineEnd: number; framework: string; authRequired: boolean;
  parameters: string; middleware: string; repositoryId: string;
  calledByFrontend: boolean; frontendCallCount: number; frontendEvidence: string;
  exposedViaGateway: boolean; gatewayEvidence: string;
  runtimeObserved: boolean; runtimeObservationCount: number; runtimeEvidence: string;
  scan: { id: string; repository: string; branch: string; commitSha: string; createdAt: string };
}
interface DetailResponse {
  apiContractContext?: { boundary: string; snapshotLimit: number; references: Array<{ specificationId: string; title: string; contentHash: string; pointer: string; reviewNote: string; security: { state: string } }> };
  endpoint: EndpointDetail; relatedFindings: FindingEvidenceView[]; relatedFindingCount: number;
  association: "handler_range_overlap" | "unavailable_handler_range";
  siblings: Array<Pick<EndpointDetail, "id" | "method" | "path" | "handlerFunction" | "lineStart" | "lineEnd" | "authRequired">>;
  siblingCount: number;
}
type Tab = "overview" | "evidence" | "findings" | "contract";
const KINDS: EvidenceKind[] = ["frontend", "gateway", "runtime"];
const LABELS = { frontend: "Frontend", gateway: "Gateway", runtime: "Runtime" };
const ICONS = { frontend: MonitorSmartphone, gateway: Route, runtime: Activity };

type Translate = ReturnType<typeof useI18n>["t"];

function displayNotice(warning: string, t: Translate) {
  const separator = warning.indexOf(": ");
  const kind = warning.slice(0, separator);
  if (!["frontend", "gateway", "runtime", "Parameters", "Middleware"].includes(kind)) return t(warning);
  const reason = warning.slice(separator + 2);
  const overflow = /^showing the first 200 of (\d+) records\.$/.exec(reason);
  return overflow
    ? t("{kind}: showing the first 200 of {total} records.", {kind: t(kind), total: overflow[1]})
    : t("{kind}: " + reason, {kind: t(kind)});
}

export default function EndpointDetailPage() {
  const { locale, t } = useI18n();
  const params = useParams<{ id: string }>();
  const [data, setData] = useState<DetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);
  const [tab, setTab] = useState<Tab>("overview");
  const [evidenceKind, setEvidenceKind] = useState<"all" | EvidenceKind>("all");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [selectedEvidence, setSelectedEvidence] = useState("");
  const [selectedFinding, setSelectedFinding] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    const frame = requestAnimationFrame(() => {
      setLoading(true); setError(""); setNotice(""); setQuery(""); setSelectedEvidence(""); setSelectedFinding("");
      void (async () => {
        try {
          const response = await fetch("/api/endpoints/" + encodeURIComponent(params.id), { signal: controller.signal, cache: "no-store" });
          const result = await response.json();
          if (!response.ok || !result.endpoint) throw new Error(result.error || "Unable to load endpoint.");
          if (!controller.signal.aborted) setData(result);
        } catch (reason) {
          if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : "Unable to load endpoint.");
        } finally { if (!controller.signal.aborted) setLoading(false); }
      })();
    });
    return () => { cancelAnimationFrame(frame); controller.abort(); };
  }, [params.id, retry]);

  const endpoint = data?.endpoint;
  const parsed = useMemo(() => ({
    frontend: parseEndpointEvidence(endpoint?.frontendEvidence || "[]", "frontend"),
    gateway: parseEndpointEvidence(endpoint?.gatewayEvidence || "[]", "gateway"),
    runtime: parseEndpointEvidence(endpoint?.runtimeEvidence || "[]", "runtime"),
  }), [endpoint]);
  const contract = useMemo(() => parseEndpointContract(endpoint?.parameters || "[]", endpoint?.middleware || "[]"), [endpoint]);
  const allEvidence = KINDS.flatMap((kind) => parsed[kind].items);
  const filteredEvidence = allEvidence.filter((item) => (evidenceKind === "all" || item.kind === evidenceKind) && JSON.stringify(item.details).toLowerCase().includes(query.toLowerCase()));
  const evidence = filteredEvidence.find((item) => item.key === selectedEvidence) || filteredEvidence[0];
  const findings = (data?.relatedFindings || []).filter((item) => (!severity || item.severity === severity) && (item.ruleName + " " + item.ruleId + " " + item.message).toLowerCase().includes(query.toLowerCase()));
  const finding = findings.find((item) => item.id === selectedFinding) || findings[0];
  const warnings = KINDS.flatMap((kind) => parsed[kind].warnings).concat(contract.warnings);

  if (loading) return <p role="status" className="flex items-center gap-2 p-6 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" />{t("Loading endpoint evidence…")}</p>;
  if (error || !data || !endpoint) return <div className="workbench-panel space-y-4 p-6"><p role="alert">{t(error || "Endpoint data is unavailable.")}</p><div className="flex gap-4"><Button variant="outline" onClick={() => setRetry((value) => value + 1)}>{t("Retry")}</Button><Link href="/endpoints" className="self-center text-sm text-primary">{t("Back to endpoints")}</Link></div></div>;
  const range = handlerRange(endpoint.lineStart, endpoint.lineEnd);
  const sourceLocation = endpoint.filePath + (range ? ":" + range.start + "–" + range.end : " · handler range unavailable");
  const copy = async (value: string, label: string) => {
    try { await navigator.clipboard.writeText(value); setNotice(label + " copied."); }
    catch { setNotice("Clipboard access failed. Select and copy the displayed text instead."); }
  };
  const exportMetadata = () => {
    const exported = {
      schemaVersion: "aegify.endpoint-metadata.v1", exportedAt: new Date().toISOString(),
      endpoint: { id: endpoint.id, method: endpoint.method, path: endpoint.path.split(/[?#]/)[0], handler: endpoint.handlerFunction, filePath: endpoint.filePath, range, framework: endpoint.framework, repositoryId: endpoint.repositoryId, authentication: endpoint.authRequired ? "static_auth_signal_found" : "not_established" },
      scan: endpoint.scan,
      evidence: allEvidence.map((item) => ({ kind: item.kind, ...item.details })),
      contract, warnings, previewLimits: { evidencePerKind: 200, relatedFindings: 100 },
      findingAssociation: data.association, relatedFindingCount: data.relatedFindingCount,
      relatedFindings: data.relatedFindings.map((item) => ({ id: item.id, ruleId: item.ruleId, severity: item.severity, evidenceState: item.evidenceState, filePath: item.filePath, lineStart: item.lineStart, lineEnd: item.lineEnd })),
      caveat: "Imported link metadata and source-range associations do not prove public exposure, authorization failure, or exploitability. Request headers and bodies are not included.",
    };
    const url = URL.createObjectURL(new Blob([JSON.stringify(exported, null, 2)], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url; anchor.download = "endpoint-" + endpoint.id + ".json"; anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setNotice("Endpoint metadata exported locally. No requests were sent to the endpoint.");
  };
  const openTab = (next: Tab) => { setTab(next); setQuery(""); setNotice(""); };
  return <div className="space-y-6 pb-8">
    <header className="space-y-4">
      <Link href="/endpoints" className="inline-flex min-h-11 items-center gap-2 text-sm text-muted-foreground hover:text-foreground"><ArrowLeft aria-hidden className="h-3.5 w-3.5" />{t("Endpoints")}</Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0"><div className="flex items-start gap-3"><span className="rounded-md border border-primary/20 bg-primary/10 px-2.5 py-1.5 font-mono text-sm font-semibold text-primary">{endpoint.method}</span><h1 className="break-all font-mono text-2xl font-semibold tracking-tight">{endpoint.path}</h1></div><p className="mt-3 break-all text-xs text-muted-foreground">{endpoint.framework || t("Framework not recorded")} · {endpoint.scan.repository || t("Repository not recorded")} · {endpoint.scan.branch || t("Branch not recorded")}</p></div>
        <div className="flex flex-wrap gap-2"><Button variant="outline" size="sm" onClick={() => copy(endpoint.method + " " + endpoint.path, "Route")}><Copy className="mr-2 h-3.5 w-3.5" />{t("Copy route")}</Button><Button variant="outline" size="sm" onClick={exportMetadata}><Download className="mr-2 h-3.5 w-3.5" />{t("Export metadata")}</Button><Link href={"/graph/" + endpoint.scanId} className="inline-flex h-8 items-center gap-2 rounded-md border px-3 text-xs"><GitBranch className="h-3.5 w-3.5" />{t("Scan graph")}</Link></div>
      </div>
      {notice && <p role="status" className="flex items-center gap-2 text-xs text-muted-foreground"><Check className="h-3.5 w-3.5" />{t(notice)}</p>}
    </header>

    <div className="grid gap-px overflow-hidden rounded-lg border border-border bg-border sm:grid-cols-2 xl:grid-cols-4">
      <div className="bg-card p-4"><p className="eyebrow">{t("Authentication")}</p><p className="mt-2 flex items-center gap-2 text-sm font-medium"><ShieldCheck className="h-4 w-4 text-muted-foreground" />{endpoint.authRequired ? t("Auth signal found") : t("Not established")}</p><p className="mt-1 text-[11px] text-muted-foreground">{t("Static detection · enforcement not verified")}</p></div>
      <div className="bg-card p-4"><p className="eyebrow">{t("Linked evidence")}</p><p className="mt-2 font-mono text-xl">{allEvidence.length}</p><p className="mt-1 text-[11px] text-muted-foreground">{t("Readable records in this preview")}</p></div>
      <div className="bg-card p-4"><p className="eyebrow">{t("Handler findings")}</p><p className="mt-2 font-mono text-xl">{range ? data.relatedFindingCount : "—"}</p><p className="mt-1 text-[11px] text-muted-foreground">{range ? t("Overlapping source locations") : t("Handler bounds are required")}</p></div>
      <div className="bg-card p-4"><p className="eyebrow">{t("Runtime evidence")}</p><p className="mt-2 text-sm font-medium">{parsed.runtime.items.length ? t("Records available") : endpoint.runtimeObserved ? t("Flag only · records missing") : t("No records")}</p><p className="mt-1 text-[11px] text-muted-foreground">{t("Observation does not prove a vulnerability")}</p></div>
    </div>

    <div className="flex flex-wrap border-b border-border" role="tablist" aria-label={t("Endpoint views")}>{(["overview", "evidence", "findings", "contract"] as const).map((name) => <button type="button" key={name} role="tab" aria-selected={tab === name} onClick={() => openTab(name)} className={"border-b-2 px-4 py-3 text-sm capitalize " + (tab === name ? "border-primary font-medium text-primary" : "border-transparent text-muted-foreground")}>{t(name)}{name === "evidence" ? " · " + allEvidence.length : name === "findings" && range ? " · " + data.relatedFindingCount : ""}</button>)}</div>
    {warnings.length > 0 && <details className="rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-xs text-amber-800 dark:text-amber-200"><summary className="cursor-pointer font-medium">{t(warnings.length === 1 ? "{count} artifact quality notice" : "{count} artifact quality notices", {count: warnings.length})}</summary><ul className="mt-3 list-disc space-y-2 pl-5">{warnings.map((warning, index) => <li key={index}>{displayNotice(warning, t)}</li>)}</ul></details>}

    <div role="tabpanel" aria-label={t("Endpoint {view}", {view: t(tab)})}>
      {tab === "overview" && <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-5">
          <section className="workbench-panel">
            <div className="workbench-heading"><div><h2 className="flex items-center gap-2 text-sm font-semibold"><Layers className="h-4 w-4" />{t("Recorded surface map")}</h2><p className="mt-1 text-xs text-muted-foreground">{t("Artifact links → route → source association")}</p></div></div>
            <div className="grid items-center gap-4 p-5 md:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
              <div className="space-y-2">{KINDS.map((kind) => { const Icon = ICONS[kind]; return <button type="button" key={kind} className="flex w-full items-center gap-3 rounded-md border bg-background p-3 text-left hover:border-primary/40" onClick={() => { setEvidenceKind(kind); openTab("evidence"); }}><Icon className="h-4 w-4 shrink-0 text-muted-foreground" /><span className="min-w-0 flex-1 text-xs font-medium">{t(LABELS[kind])}<span className="mt-1 block text-[11px] font-normal text-muted-foreground">{parsed[kind].items.length ? t(parsed[kind].items.length === 1 ? "{count} readable link" : "{count} readable links", {count: parsed[kind].items.length}) : t("No readable links")}</span></span><span className="font-mono text-xs text-muted-foreground">{parsed[kind].items.length}</span></button>; })}</div>
              <ArrowRight className="hidden h-4 w-4 text-muted-foreground md:block" aria-hidden="true" />
              <div className="min-w-0 rounded-lg border border-primary/20 bg-primary/5 p-4"><p className="eyebrow">{t("Route & handler")}</p><p className="mt-3 break-all font-mono text-sm font-medium">{endpoint.method} {endpoint.path}</p><div className="my-4 border-t border-primary/15" /><p className="flex items-start gap-2 break-all font-mono text-xs"><FileCode2 className="h-4 w-4 shrink-0 text-primary" />{endpoint.handlerFunction || t("Handler not recorded")}</p><p className="mt-2 break-all font-mono text-[11px] leading-5 text-muted-foreground">{range ? sourceLocation : endpoint.filePath + " · " + t("handler range unavailable")}</p><button type="button" onClick={() => openTab("findings")} className="mt-4 text-xs text-primary">{range ? t(data.relatedFindingCount === 1 ? "{count} handler-overlapping finding" : "{count} handler-overlapping findings", {count: data.relatedFindingCount}) : t("Finding association unavailable")} →</button></div>
            </div>
            <p className="border-t border-border px-5 py-3 text-[11px] leading-5 text-muted-foreground">{t("This is a map of imported associations, not an execution trace. A gateway match does not establish public exposure; runtime traffic does not establish an authorization failure.")}</p>
          </section>
          <section className="workbench-panel"><div className="workbench-heading"><h2 className="text-sm font-semibold">{t("Source & scan provenance")}</h2><button type="button" onClick={() => copy(sourceLocation, "Source location")} aria-label={t("Copy source location")} className="text-muted-foreground"><Copy className="h-4 w-4" /></button></div><dl className="grid gap-4 p-5 text-xs sm:grid-cols-2">{[["Source file", endpoint.filePath || t("Not included")], ["Handler range", range ? "L" + range.start + "–" + range.end : t("Not available")], ["Repository ID", endpoint.repositoryId || t("Not recorded")], ["Commit", endpoint.scan.commitSha || t("Not recorded")], ["Scanned at", new Date(endpoint.scan.createdAt).toLocaleString(locale)], ["Scan ID", endpoint.scanId]].map(([label, value]) => <div key={label}><dt className="text-muted-foreground">{t(label)}</dt><dd className="mt-1.5 break-all font-mono leading-5">{value}</dd></div>)}</dl><div className="border-t border-border px-5 py-3"><Link href={"/scans/" + endpoint.scanId} className="text-xs text-primary">{t("Open scan details →")}</Link></div></section>
        </div>
        <aside className="min-w-0 space-y-5">
          <section className="workbench-panel p-5"><p className="eyebrow">{t("Review checklist")}</p><ul className="mt-4 space-y-4 text-xs leading-5"><li><span className="font-medium">{t("Authentication / authorization")}</span><p className="mt-1 text-muted-foreground">{endpoint.authRequired ? t("An authentication-related signal was detected. Review middleware and object-level access controls.") : t("No authentication signal was recorded. This is unknown, not a conclusion that authentication is absent.")}</p></li><li><span className="font-medium">{t("Source completeness")}</span><p className="mt-1 text-muted-foreground">{range ? t("Findings are linked only when their location overlaps this handler in the same scan, repository, and file.") : t("A complete handler range was not recorded. Whole-file findings are intentionally not assigned to this endpoint.")}</p></li><li><span className="font-medium">{t("Traffic & exposure")}</span><p className="mt-1 text-muted-foreground">{t("Check evidence provenance and match confidence before treating a linked route as reachable.")}</p></li></ul></section>
          <section className="workbench-panel"><div className="workbench-heading"><h2 className="text-sm font-semibold">{t("More in this source file")}</h2><span className="font-mono text-xs text-muted-foreground">{data.siblingCount}</span></div>{data.siblings.length ? <div className="divide-y divide-border">{data.siblings.map((item) => <Link key={item.id} href={"/endpoints/" + item.id} className="block space-y-1 px-5 py-3 hover:bg-accent/50"><p className="break-all font-mono text-xs"><span className="mr-2 text-primary">{item.method}</span>{item.path}</p><p className="break-all text-[11px] text-muted-foreground">{item.handlerFunction || t("Unknown handler")} · {item.lineStart > 0 ? "L" + item.lineStart : t("Location unknown")}</p></Link>)}</div> : <p className="p-5 text-xs text-muted-foreground">{t("No other endpoints recorded in this source file.")}</p>}{data.siblingCount > data.siblings.length && <p className="border-t p-3 text-xs text-muted-foreground">{t("Showing the first {count} endpoints.", {count: data.siblings.length})}</p>}</section>
        </aside>
      </div>}

      {tab === "evidence" && <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3"><div className="flex flex-wrap gap-1" aria-label={t("Evidence type filters")}>{(["all", ...KINDS] as const).map((kind) => <button type="button" key={kind} aria-pressed={evidenceKind === kind} onClick={() => setEvidenceKind(kind)} className={"rounded-md px-3 py-2 text-xs " + (evidenceKind === kind ? "bg-primary/10 text-primary" : "text-muted-foreground hover:bg-accent")}>{t(kind === "all" ? "All evidence" : LABELS[kind])} <span className="ml-1 font-mono">{kind === "all" ? allEvidence.length : parsed[kind].items.length}</span></button>)}</div><label className="flex items-center gap-2 rounded-md border bg-background px-3 py-2"><Search className="h-3.5 w-3.5 text-muted-foreground" /><input aria-label={t("Search endpoint evidence")} placeholder={t("Search paths, traces, IDs…")} className="w-48 min-w-0 bg-transparent text-xs outline-none" value={query} onChange={(event) => setQuery(event.target.value)} /></label></div>
        <div className="grid items-start gap-5 2xl:grid-cols-[minmax(0,1fr)_420px]">
          <section className="workbench-panel min-w-0 overflow-hidden"><div className="overflow-x-auto"><table className="data-table w-full text-left text-xs"><thead><tr><th>{t("Source")}</th><th>{t("Recorded link")}</th><th>{t("Match")}</th><th>{t("Link confidence")}</th></tr></thead><tbody>{filteredEvidence.map((item) => <tr key={item.key} className={evidence?.key === item.key ? "bg-primary/5" : ""}><td><span className="text-muted-foreground">{t(LABELS[item.kind])}</span></td><td><button type="button" aria-label={t("Inspect {kind} evidence {id}", {kind: t(item.kind), id: item.id || item.key})} aria-pressed={evidence?.key === item.key} className="max-w-md text-left" onClick={() => setSelectedEvidence(item.key)}><p className="break-all font-mono text-xs font-medium">{item.method !== "—" && <span className="mr-2 text-primary">{item.method}</span>}{item.label}</p><p className="mt-1 break-all text-[11px] text-muted-foreground">{item.details.filePath || item.details.file_path ? item.location : item.details.traceId ? t("Trace {id}", {id: String(item.details.traceId)}) : t("Source location not included")}</p></button></td><td className="text-muted-foreground">{item.matchKind || t("Not recorded")}</td><td className="font-mono">{item.confidence !== undefined ? Math.round(item.confidence * 100) + "%" : "—"}</td></tr>)}</tbody></table></div>{!filteredEvidence.length && <p className="p-8 text-center text-sm text-muted-foreground">{query ? t("No evidence matches your search.") : t("No readable evidence of this type was included in this artifact.")}</p>}</section>
          {evidence && <section className="workbench-panel min-w-0"><div className="workbench-heading"><div><p className="eyebrow">{t("{kind} evidence", {kind: t(LABELS[evidence.kind])})}</p><p className="mt-2 break-all font-mono text-xs">{evidence.id || t("Evidence ID not included")}</p></div></div><div className="space-y-4 p-4"><p className="text-xs leading-6 text-muted-foreground">{t("Link confidence measures the recorded association, not exploit confidence. Only allowlisted metadata is shown; request headers and bodies are excluded.")}</p><CodeHighlight code={JSON.stringify(evidence.details, null, 2)} language="json" /><p className="text-[11px] leading-5 text-muted-foreground">{evidence.kind === "runtime" ? t("HTTP status, duration, and passed flags describe the imported observation. They are not a vulnerability verdict.") : t("Static caller or route metadata does not prove the route is reachable in a deployed environment.")}</p></div></section>}
        </div>
      </div>}

      {tab === "findings" && <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3"><p className="max-w-xl text-xs leading-6 text-muted-foreground">{range ? t("Findings whose recorded source range overlaps this handler. This is a location association, not a confirmed attack chain.") : t("Finding association is unavailable because the handler source range is incomplete.")}</p><div className="flex flex-wrap gap-2"><input aria-label={t("Search handler findings")} placeholder={t("Search rule or finding…")} className="h-9 rounded-md border bg-background px-3 text-xs" value={query} onChange={(event) => setQuery(event.target.value)} /><StyledSelect aria-label={t("Filter handler finding severity")} className="workbench-select" value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="">{t("All severities")}</option>{["critical", "high", "medium", "low"].map((value) => <option key={value} value={value}>{t(value)}</option>)}</StyledSelect></div></div>
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <section className="workbench-panel min-w-0 overflow-hidden"><div className="overflow-x-auto"><table className="data-table w-full text-left text-xs"><thead><tr><th>{t("Severity")}</th><th>{t("Finding")}</th><th>{t("Location")}</th></tr></thead><tbody>{findings.map((item) => <tr key={item.id} className={finding?.id === item.id ? "bg-primary/5" : ""}><td><SeverityBadge severity={item.severity} /></td><td><button type="button" onClick={() => setSelectedFinding(item.id)} className="text-left" aria-pressed={finding?.id === item.id}><p className="font-medium">{item.ruleName}</p><p className="mt-1 font-mono text-[11px] text-muted-foreground">{item.ruleId}</p></button></td><td className="whitespace-nowrap font-mono text-muted-foreground">L{item.lineStart}–{item.lineEnd}</td></tr>)}</tbody></table></div>{!findings.length && <p className="p-8 text-sm text-muted-foreground">{query || severity ? t("No findings match these filters.") : range ? t("No findings overlap this handler in the scan artifact. This does not establish that the endpoint is secure.") : t("No whole-file findings are assigned without valid handler bounds.")}</p>}{data.relatedFindingCount > data.relatedFindings.length && <p className="border-t border-border p-4 text-xs text-muted-foreground">{t("Showing the first {shown} of {total} findings by source location. Filters apply to this preview.", {shown: data.relatedFindings.length, total: data.relatedFindingCount})}</p>}</section>
          {finding && <EvidenceWorkbench key={finding.id} finding={finding} />}
        </div>
      </div>}

      {tab === "contract" && <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <section className="workbench-panel min-w-0 p-5 lg:col-span-2"><div className="flex flex-wrap items-center justify-between gap-3"><h2 className="text-sm font-semibold">{t("OpenAPI / Swagger context")}</h2><Link href={"/api-specs?scanId=" + endpoint.scanId} className="text-xs text-primary">{t("Manage specifications →")}</Link></div><p className="mt-3 text-xs leading-6 text-muted-foreground">{t(data.apiContractContext?.boundary || "Imported contracts are documentation, not proof of implementation.")} {t("Showing matches in up to {count} recent snapshots.", {count: data.apiContractContext?.snapshotLimit || 10})}</p><div className="mt-4 grid gap-3 sm:grid-cols-2">{data.apiContractContext?.references.map((reference) => <div key={reference.specificationId + reference.pointer} className="rounded-md border p-4"><p className="text-sm font-medium">{reference.title}</p><p className="mt-2 break-all font-mono text-[10px] text-muted-foreground">{reference.contentHash.slice(0, 12)} · {reference.pointer}</p><p className="mt-3 text-xs">{t("Declared authentication:")} {t(reference.security.state)}</p><p className="mt-2 text-xs leading-6 text-muted-foreground">{t(reference.reviewNote)}</p></div>)}</div>{!data.apiContractContext?.references.length && <p className="mt-3 text-xs text-muted-foreground">{t("No exact-route specification references found in this scan and repository.")}</p>}</section>
        <section className="workbench-panel min-w-0 overflow-hidden"><div className="workbench-heading"><h2 className="text-sm font-semibold">{t("Detected parameters")}</h2><span className="font-mono text-xs text-muted-foreground">{contract.parameters.length}</span></div><div className="overflow-x-auto"><table className="data-table w-full text-left text-xs"><thead><tr><th>{t("Name")}</th><th>{t("Location")}</th><th>{t("Type")}</th></tr></thead><tbody>{contract.parameters.map((item, index) => <tr key={index}><td className="break-all font-mono">{item.name}</td><td className="text-muted-foreground">{item.location}</td><td className="font-mono text-muted-foreground">{item.type}</td></tr>)}</tbody></table></div>{!contract.parameters.length && <p className="p-5 text-xs text-muted-foreground">{t("No parameter metadata was recorded. This is not a complete API schema.")}</p>}</section>
        <section className="workbench-panel"><div className="workbench-heading"><h2 className="text-sm font-semibold">{t("Detected middleware")}</h2><span className="font-mono text-xs text-muted-foreground">{contract.middleware.length}</span></div><div className="p-5">{contract.middleware.length ? <ol className="space-y-3">{contract.middleware.map((item, index) => <li key={index} className="flex gap-3 rounded-md border p-3 text-xs"><span className="font-mono text-muted-foreground">{String(index + 1).padStart(2, "0")}</span><span className="break-all font-mono">{item}</span></li>)}</ol> : <p className="text-xs text-muted-foreground">{t("No middleware metadata was recorded.")}</p>}<p className="mt-4 text-[11px] leading-5 text-muted-foreground">{t("Order is preserved from the scan artifact. Runtime order and enforcement are not verified here.")}</p></div></section>
      </div>}
    </div>
  </div>;
}
