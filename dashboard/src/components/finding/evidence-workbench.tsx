"use client";

import { useI18n } from "@/components/locale-provider";
import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";
import Link from "next/link";
import { ArrowDown, ArrowUp, ArrowUpRight, ChevronRight, FileCode2, FileText, GitBranch, X } from "lucide-react";
import { FindingRoutes } from "@/components/finding/finding-routes";
import { FlowPath } from "@/components/finding/flow-path";
import { CodeHighlight } from "@/components/code-highlight";
import { ConfigurationEvidence } from "@/components/finding/configuration-evidence";
import { Markdown } from "@/components/markdown";
import { SeverityBadge } from "@/components/severity-badge";
import { codePreview, describeFlowMessage, EVIDENCE_LABELS, isConfigurationEvidence, parseEvidenceSteps, snippetStart } from "@/lib/code-evidence";

export interface FindingEvidenceView {
  id: string; scanId: string; ruleId: string; ruleName: string; severity: string;
  evidenceState: string; status: string; filePath: string; lineStart: number; lineEnd: number;
  codeSnippet: string; message: string; provenance?: string; taintFlow?: string | null;
  repositoryId?: string; modulePath?: string;
  remediation?: string | null; owner?: string; baselineState?: string; disposition?: string;
}

type View = "source" | "flow" | "remediation";

export function EvidenceWorkbench({ finding, onClose, detailQuery = "" }: { finding: FindingEvidenceView; onClose?: () => void; detailQuery?: string }) {
  const { t } = useI18n();
  const sourcePath = finding.modulePath || finding.filePath;
  const [tab, setTab] = useState<View>("source");
  const configuration = isConfigurationEvidence(finding.provenance);
  const flow = parseEvidenceSteps(finding.taintFlow);
  const views: View[] = !configuration && (flow.steps.length || flow.warning) ? ["source", "flow", "remediation"] : ["source", "remediation"];
  const [selectedLine, setSelectedLine] = useState<number>();
  const tabsId = useId();
  const [selectedStep, setSelectedStep] = useState(0);
  const flowList = useRef<HTMLOListElement>(null);
  const sourceIndex = flow.steps.findIndex(step => step.message.startsWith("source: "));
  const sinkIndex = flow.steps.findLastIndex(step => step.message.startsWith("sink: "));
  function focusStep(index: number) {
    const row = flowList.current?.children.item(index);
    if (!(row instanceof HTMLElement)) return;
    setSelectedStep(index);
    row.focus({ preventScroll: true });
    row.scrollIntoView({ block: "nearest" });
  }
  const buttons = useRef<Array<HTMLButtonElement | null>>([]);
  const reader = useRef<HTMLElement>(null);
  useEffect(() => {
    if (onClose || window.location.hash !== "#finding-evidence") return;
    // The evidence mounts after the finding request, after native fragment navigation.
    reader.current?.focus({ preventScroll: true });
    reader.current?.scrollIntoView({ block: "start" });
  }, [finding.id, onClose]);
  const start = snippetStart(finding);
  const end = start === null || !finding.codeSnippet ? null : start + codePreview(finding.codeSnippet).lines.length - 1;
  function changeTab(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const destination = { ArrowRight: (index + 1) % views.length, ArrowLeft: (index + views.length - 1) % views.length, Home: 0, End: views.length - 1 }[event.key];
    if (destination === undefined) return;
    event.preventDefault();
    setTab(views[destination]);
    buttons.current[destination]?.focus();
  }
  const tabs = <div className="evidence-tabs" role="tablist" aria-label={t("Evidence views")}>
    {views.map((name, index) => <button type="button" key={name} ref={el => { buttons.current[index] = el; }} id={tabsId + name} role="tab" aria-controls={tabsId + "-panel"} aria-selected={tab === name} tabIndex={tab === name ? 0 : -1} onKeyDown={event => changeTab(event, index)} onClick={() => setTab(name)}>
      {t(configuration && name === "source" ? "Settings" : name)}{name === "flow" && ` · ${flow.steps.length}`}
    </button>)}
  </div>;
  return <section ref={reader} id={onClose ? "finding-inspector" : "finding-evidence"} tabIndex={-1} className="evidence-reader workbench-panel h-fit scroll-mt-3" aria-label={t("Finding evidence inspector")} onKeyDown={event => {
    if (event.key === "Escape" && onClose) { event.stopPropagation(); onClose(); }
  }}>
    <div className={onClose ? "workbench-heading" : "evidence-toolbar"}>
      <h2 className={onClose ? "text-sm font-semibold" : "text-lg font-semibold tracking-tight"}>{t("Finding evidence")}</h2>
      {!onClose && tabs}
      {onClose && <div className="-my-2 flex items-center text-muted-foreground">
        <Link className="grid size-11 place-items-center rounded-md hover:bg-accent" href={`/findings/${finding.id}/report`} aria-label={t("Open finding report")} title={t("Open report")}><FileText aria-hidden className="size-4" /></Link>
        <Link className="grid size-11 place-items-center rounded-md hover:bg-accent" href={`/findings/${finding.id}${detailQuery}`} aria-label={t("Open full finding")} title={t("Open full finding")}><ArrowUpRight aria-hidden className="size-4" /></Link>
        <button className="hidden size-11 place-items-center rounded-md hover:bg-accent md:grid" type="button" aria-label={t("Close inspector")} title={t("Close inspector")} onClick={onClose}><X aria-hidden className="size-4" /></button>
      </div>}
    </div>
    {onClose && <div className="space-y-3 p-5">
      <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={finding.severity} /><span className="text-xs text-muted-foreground">{t(EVIDENCE_LABELS[finding.evidenceState] || "Unclassified evidence")}</span></div>
      <h2 className="text-lg font-semibold tracking-tight">{finding.ruleName}</h2>
      {finding.repositoryId && <p className="break-all font-mono text-xs text-muted-foreground" title={finding.filePath}>{finding.repositoryId} · {sourcePath}:{finding.lineStart}</p>}
      <p className="text-sm leading-6 text-muted-foreground">{finding.message}</p>
      <div className="flex flex-wrap gap-2 text-xs"><Link className="font-mono text-primary" href={`/rules/${encodeURIComponent(finding.ruleId)}`}>{finding.ruleId}</Link><span className="text-muted-foreground">· {finding.owner || t("Unassigned")}</span></div>
    </div>}
    {onClose && <div className="border-y px-4">{tabs}</div>}
    <div id={tabsId + "-panel"} className={onClose ? "space-y-4 p-4" : "space-y-4 py-4"} role="tabpanel" tabIndex={0} aria-labelledby={tabsId + tab}>
      {tab === "source" && (configuration ? <ConfigurationEvidence finding={finding} /> :
        <CodeHighlight code={finding.codeSnippet} filePath={sourcePath} lineStart={start} highlightStart={finding.lineStart} highlightEnd={finding.lineEnd} selectedLine={selectedLine} onLineSelect={setSelectedLine} />)}
      {tab === "source" && !configuration && <FindingRoutes key={finding.id} findingId={finding.id} />}
      {tab === "flow" && <>
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
          <h3 className="flex items-center gap-2 text-sm font-medium"><GitBranch aria-hidden className="size-4 text-muted-foreground" />{t("Recorded static flow")}</h3>
          {flow.steps.length >= 4 && sourceIndex >= 0 && sinkIndex > sourceIndex && <div className="flow-jumps" role="group" aria-label={t("Jump to a flow step")}>
            <button type="button" onClick={() => focusStep(sourceIndex)}><ArrowUp aria-hidden />{t("Jump to source")}</button>
            <button type="button" onClick={() => focusStep(sinkIndex)}><ArrowDown aria-hidden />{t("Jump to sink")}</button>
          </div>}
        </div>
        {flow.warning && <p role="alert" className="text-sm text-amber-600">{t(flow.warning)}</p>}
        {!flow.steps.length && <p className="py-4 text-sm text-muted-foreground">{t("No structured flow evidence in this artifact.")}</p>}
        <FlowPath steps={flow.steps} selected={Math.min(selectedStep, flow.steps.length - 1)} rowPrefix={tabsId + "-step-"}
          onSelect={setSelectedStep} onInspect={focusStep} />
        <ol ref={flowList} className="evidence-flow" aria-label={t("Recorded flow steps")}>{flow.steps.map((step, index) => {
          const available = start !== null && end !== null && step.file === finding.filePath && step.line >= start && step.line <= end;
          const { label, value } = describeFlowMessage(step.message);
          const fileStart = index === 0 || flow.steps[index - 1].file !== step.file;
          const separator = Math.max(step.file.lastIndexOf("/"), step.file.lastIndexOf("\\"));
          const description = <span className="flow-description">
            {label && <strong>{t(label)}</strong>}
            {value && (label ? <code>{value}</code> : <span>{value}</span>)}
          </span>;
          return <li key={index} id={tabsId + "-step-" + index} tabIndex={-1} aria-current={selectedStep === index ? "step" : undefined} data-endpoint={label === "Source" || label === "Sink" ? label.toLowerCase() : undefined}>
            {fileStart && <p className="flow-file"><FileCode2 aria-hidden className="size-4 shrink-0" />
              <span className="font-medium">{step.file.slice(separator + 1) || t("Unknown file")}</span>
              {separator >= 0 && <span className="flow-directory">{step.file.slice(0, separator + 1)}</span>}
            </p>}
            {available ? <div className="flow-row"><button type="button" className="flow-line" aria-label={"Show source line " + step.line + " in " + step.file}
              onClick={() => { setSelectedLine(step.line); setTab("source"); buttons.current[0]?.focus(); }}>
              L{step.line}<ArrowUpRight aria-hidden />
            </button>{description}</div> : step.snippet ? <details className="flow-disclosure">
              <summary className="flow-row"><span className="flow-line">L{step.line}<ChevronRight aria-hidden /></span>
                <span className="sr-only">{t("Recorded excerpt in")} {step.file}. </span>{description}</summary>
              <pre className="flow-excerpt"><code>{step.snippet}</code></pre>
            </details> : <div className="flow-row">
              <span className="flow-line" title={t("Source excerpt unavailable")}>L{step.line}<span className="sr-only"> {t("{file}. Source excerpt unavailable.", {file: step.file})}</span></span>{description}
            </div>}
          </li>;
        })}</ol>
        <Link href={`/graph/${finding.scanId}`} className="inline-flex min-h-11 items-center gap-1 text-sm text-primary underline underline-offset-4">{t("Open scan call graph")} <ArrowUpRight aria-hidden className="size-3.5" /></Link>
      </>}
      {tab === "remediation" && <>
        {finding.remediation ? <Markdown content={finding.remediation} /> : <div className="space-y-1 text-sm">
          <p className="text-muted-foreground">{t("This finding has no recorded remediation.")}</p>
          <Link href={`/rules/${encodeURIComponent(finding.ruleId)}`} className="inline-flex min-h-11 items-center gap-1.5 font-medium text-primary hover:underline">{t("View rule")} {finding.ruleId}<ArrowUpRight aria-hidden className="size-3.5" /></Link>
        </div>}
      </>}
    </div>
  </section>;
}
