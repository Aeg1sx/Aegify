"use client";

import { useEffect, useState, type ReactNode } from "react";
import Link from "next/link";
import { ArrowRight, ArrowUpRight, CheckCheck, ChevronDown, CircleAlert, FileUp, GitBranch, Inbox, Waypoints } from "lucide-react";
import { useI18n } from "@/components/locale-provider";
import { RiskDistribution, ScanHistoryPlot, scanHasResults, type ChartScan } from "@/components/overview-charts";
import { ProjectPicker } from "@/components/project-picker";
import { SeverityBadge } from "@/components/severity-badge";
import { EVIDENCE_LABELS } from "@/lib/code-evidence";
import { ACTIVE_STATUSES } from "@/lib/finding-view";
import { dateFormatter } from "@/lib/i18n";
import styles from "./overview.module.css";

interface Stats {
  projects: Array<{ id: string; name: string }>;
  dailyScans: Array<{ day: string; count: number }>;
  totalScans: number;
  severities: Record<string, number>;
  statuses: Record<string, number>;
  evidence: Record<string, number>;
  regressions: number;
  overdue: number;
  priorityQueue: Array<{
    id: string; ruleId: string; ruleName: string; severity: string;
    scan: { repository: string; branch: string };
    filePath: string; lineStart: number; evidenceState: string; owner: string;
  }>;
  recentScans: Array<ChartScan & { branch: string; gatewayInventory?: { resolved: number; ambiguous: number; unresolved: number } | null }>;
  topRules: Array<{ ruleId: string; ruleName: string; severity: string; count: number }>;
}

const timestampFormat = dateFormatter({ month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

function scanLabel(scan: ChartScan, fallback: string) {
  return scan.repository || scan.project?.name || fallback + " " + scan.id.slice(-8);
}

function Section({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return <section className={styles.section}>
    <header><h2>{title}</h2>{action}</header>
    {children}
  </section>;
}

function ViewLink({ href, children }: { href: string; children: ReactNode }) {
  return <Link href={href} className={styles.viewLink}>{children}<ArrowRight size={14} aria-hidden /></Link>;
}

function ImportLink() {
  const { t } = useI18n();
  return <Link href="/upload" className={styles.importLink}><FileUp size={16} aria-hidden />{t("Import scan")}</Link>;
}

function ScanActivityRow({ scan }: { scan: Stats["recentScans"][number] }) {
  const { locale, t } = useI18n();
  const hasResults = scanHasResults(scan);
  const missing = <><span aria-hidden>—</span><span className="sr-only">{t("No result recorded")}</span></>;
  const recorded = <time dateTime={scan.createdAt}>{timestampFormat[locale].format(new Date(scan.createdAt))}</time>;
  return <tr>
    <td><Link href={"/scans/" + scan.id}>{scanLabel(scan, t("Scan"))}</Link>
      {scan.branch && <span className={styles.branch}><GitBranch size={11} aria-hidden />{scan.branch}</span>}
      <span className={styles.scanMeta}>{hasResults && <>{scan.filesScanned.toLocaleString(locale)} {t("files ·")} </>}{recorded}</span>
    </td>
    <td><span className={styles.scanState} data-state={scan.status}><i aria-hidden />{t(scan.status)}</span></td>
    <td className={styles.wide}>{hasResults ? scan.filesScanned.toLocaleString(locale) : missing}</td>
    <td>{hasResults ? scan.findingsCount.toLocaleString(locale) : missing}</td>
    <td className={styles.wide}>{recorded}</td>
  </tr>;
}

function PriorityQueue({ findings }: { findings: Stats["priorityQueue"] }) {
  const { t } = useI18n();
  const [expandedId, setExpandedId] = useState<string | null>(findings[0]?.id ?? null);
  if (!findings.length) return <p className={styles.noPriority}><CheckCheck size={19} aria-hidden />{t("No unresolved critical or high findings.")}</p>;

  return <ul className={styles.queue} aria-label={t("Priority findings")}>{findings.map(finding => {
    const expanded = finding.id === expandedId;
    const panelId = "priority-context-" + finding.id;
    const file = finding.filePath || t("Location unavailable");
    const line = finding.filePath && finding.lineStart > 0 ? finding.lineStart : null;
    const location = line ? file + ":" + line : file;
    const recordLabel = [finding.ruleName, finding.scan.repository, location].filter(Boolean).join(", ");
    return <li key={finding.id}>
      <article className={styles.record} data-expanded={expanded}>
        <div className={styles.recordHeader + " priority-record-heading"}>
          <div className={styles.rule}><SeverityBadge severity={finding.severity} /><code>{finding.ruleId}</code></div>
          <h3><Link href={"/findings/" + finding.id} aria-label={recordLabel}>{finding.ruleName}</Link></h3>
          <button type="button" aria-label={t(expanded ? "Hide context for {record}" : "Show context for {record}", { record: recordLabel })}
            aria-expanded={expanded} aria-controls={panelId} onClick={() => setExpandedId(expanded ? null : finding.id)}>
            {t("Context")}<ChevronDown size={13} aria-hidden />
          </button>
        </div>
        {!expanded && <p className={styles.locationSummary}>{finding.scan.repository && <span>{finding.scan.repository}</span>}<code>{location}</code></p>}
        <div id={panelId} hidden={!expanded} className={styles.context}>
          <Link href={"/findings/" + finding.id + "#finding-evidence"} className={styles.source + " priority-location"}
            aria-label={t("Inspect evidence for {record}", { record: recordLabel })}>
            <p className={styles.sourcePath + " priority-path"}><code>{file}</code>{line && <span aria-label={t("Line {line}", { line })}>L{line}</span>}</p>
            <div className={styles.sourceMeta}><span>{finding.scan.repository || t("Source location")}</span>
              {finding.scan.branch && <span><GitBranch size={11} aria-hidden />{finding.scan.branch}</span>}
            </div>
            <ArrowUpRight size={15} className={styles.sourceArrow} aria-hidden />
          </Link>
          <dl className={styles.facts + " priority-facts"}>
            <div><dt>{t("Evidence")}</dt><dd>{t(EVIDENCE_LABELS[finding.evidenceState] || "Unclassified")}</dd></div>
            <div><dt>{t("Owner")}</dt><dd>{finding.owner || t("Unassigned")}</dd></div>
          </dl>
        </div>
      </article>
    </li>;
  })}</ul>;
}

export default function DashboardPage() {
  const { locale, t } = useI18n();
  const [snapshot, setSnapshot] = useState<{ projectId: string; data: Stats } | null>(null);
  const [error, setError] = useState(false);
  const [projectId, setProjectId] = useState("");
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch("/api/stats" + (projectId ? "?projectId=" + encodeURIComponent(projectId) : ""), { signal: controller.signal });
        if (!response.ok) throw new Error();
        const data: Stats = await response.json();
        if (!controller.signal.aborted) setSnapshot({ projectId, data });
      } catch {
        if (!controller.signal.aborted) setError(true);
      }
    }
    void load();
    return () => controller.abort();
  }, [attempt, projectId]);

  const stats = snapshot?.projectId === projectId ? snapshot.data : null;
  const latest = stats?.recentScans[0];
  const mapped = stats?.recentScans.find(scan => scan.gatewayInventory &&
    scan.gatewayInventory.resolved + scan.gatewayInventory.ambiguous + scan.gatewayInventory.unresolved > 0);
  const heading = <header className={styles.masthead}>
    <div><h1>{t("Security overview")}</h1>
      {latest && <p className={styles.latest}><span>{t("Latest scan")}</span><Link href={"/scans/" + latest.id}>{scanLabel(latest, t("Scan"))}</Link>
        <time dateTime={latest.createdAt}>{timestampFormat[locale].format(new Date(latest.createdAt))}</time></p>}
    </div>
    <div className={styles.actions}>
      {snapshot && (snapshot.data.projects.length > 0 || projectId) && <ProjectPicker projects={snapshot.data.projects} value={projectId}
        onChange={value => { setError(false); setProjectId(value); }} />}
      {mapped && <Link className={styles.mapLink} href={"/service-map?scanId=" + encodeURIComponent(mapped.id)}><Waypoints size={15} aria-hidden />{t("Service map")}</Link>}
      {!!stats?.totalScans && <ImportLink />}
    </div>
  </header>;

  if (error || !stats || !stats.totalScans) return <div className={styles.surface + " " + styles.state}>{heading}
    {error ? <section role="alert" className={styles.blank}><CircleAlert size={25} aria-hidden /><h2>{t("Security overview unavailable")}</h2>
      <button className={styles.retry} onClick={() => { setError(false); setAttempt(value => value + 1); }}>{t("Retry")}</button></section>
      : !stats ? <p className={styles.loading} role="status">{t("Loading scan records…")}</p>
        : <section className={styles.blank}><Inbox size={28} aria-hidden /><h2>{t(projectId ? "No scans yet" : "Add your first scan")}</h2>
          <p>{t(projectId ? "No scans have been recorded for this project." : "Import a SARIF file to review findings, or open a project to scan a connected repository.")}</p>
          <div className={styles.blankActions}><ImportLink /><ViewLink href={projectId ? "/projects/" + encodeURIComponent(projectId) : "/projects"}>{t(projectId ? "Open project" : "Open projects")}</ViewLink></div>
        </section>}
  </div>;

  const findingsLink = (href: string) => projectId ? href + "&projectId=" + encodeURIComponent(projectId) : href;
  const scansLink = projectId ? "/projects/" + encodeURIComponent(projectId) : "/scans";
  const incomplete = stats.recentScans.filter(scan => ["partial", "failed"].includes(scan.status));
  const unresolved = ACTIVE_STATUSES.reduce((sum, status) => sum + (stats.statuses[status] || 0), 0);
  const metrics = [
    { label: "Unresolved", count: unresolved, href: findingsLink("/findings?queue=active") },
    { label: "Reopened", count: stats.regressions, href: findingsLink("/findings?queue=regressed") },
    { label: "Past due", count: stats.overdue, href: findingsLink("/findings?queue=overdue") },
  ];

  return <div className={styles.surface}>
    {heading}
    <div className={styles.activity}><ScanHistoryPlot scans={stats.recentScans} daily={stats.dailyScans} /></div>
    <div className={styles.risk}><RiskDistribution severities={stats.severities} projectId={projectId} /></div>
    <div className={styles.review}>
      <Section title={t("High-risk review queue")} action={<ViewLink href={findingsLink("/findings?queue=priority")}>{t("View queue")}</ViewLink>}>
        <div className={styles.queueMetrics}><span>{t("All severities")}</span>
          <dl className={styles.totals + " overview-totals"} aria-label={t("All severities")}>
          {metrics.map(({ label, count, href }) => <div key={label}><dt>{t(label)}</dt>
            <dd><Link aria-label={t(label) + ", " + count.toLocaleString(locale)} href={href}>{count.toLocaleString(locale)}</Link></dd></div>)}
          </dl>
        </div>
        <PriorityQueue findings={stats.priorityQueue.slice(0, 4)} />
      </Section>
    </div>
    <div className={styles.scans}>
      <Section title={t("Recent scans")} action={<Link className={styles.historyCount} href={scansLink}>
        <span>{stats.totalScans.toLocaleString(locale)}</span> {t("Recorded scans")}<ArrowRight size={13} aria-hidden /></Link>}>
        {incomplete.length > 0 && <aside aria-label={t("Incomplete scan coverage")} className={styles.coverage}>
          <CircleAlert size={14} aria-hidden /><span>{t("{incomplete} of the last {total} scans had incomplete coverage.", { incomplete: incomplete.length, total: stats.recentScans.length })}</span>
          <Link href={"/scans/" + incomplete[0].id}>{t("Inspect latest")}</Link>
        </aside>}
        <table className={styles.scanTable + " overview-scans"}><caption className="sr-only">{t("Recent scan snapshots")}</caption>
          <thead><tr><th>{t("Repository")}</th><th>{t("Status")}</th><th className={styles.wide}>{t("Files")}</th><th>{t("Findings")}</th><th className={styles.wide}>{t("Recorded")}</th></tr></thead>
          <tbody>{stats.recentScans.slice(0, 6).map(scan => <ScanActivityRow key={scan.id} scan={scan} />)}</tbody>
        </table>
      </Section>
    </div>
    <details className={styles.index}><summary>{t("Evidence and detection rules")}<ChevronDown size={15} aria-hidden /></summary>
      <div><Section title={t("Evidence coverage")}>{Object.entries(EVIDENCE_LABELS).map(([key, label]) =>
        <Link key={key} className={styles.indexEntry} href={findingsLink("/findings?evidenceState=" + key)}>
          <span>{t(label)}</span><strong>{(stats.evidence[key] || 0).toLocaleString(locale)}</strong>
        </Link>)}</Section>
      <Section title={t("Most frequent rules")}>{stats.topRules.length ? stats.topRules.slice(0, 5).map(rule =>
        <Link key={[rule.ruleId, rule.ruleName, rule.severity].join("/")} className={styles.indexEntry} href={findingsLink("/findings?ruleId=" + encodeURIComponent(rule.ruleId))}>
          <span>{rule.ruleName} <code>{rule.ruleId}</code></span><strong>{rule.count.toLocaleString(locale)}</strong>
        </Link>) : <p className={styles.noPriority}>{t("No rule occurrences recorded.")}</p>}</Section></div>
    </details>
  </div>;
}
