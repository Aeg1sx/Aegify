"use client";

import Link from "next/link";
import dynamic from "next/dynamic";
import { useEffect, useId, useState } from "react";
import { ArrowRight, ArrowUpRight, Box, ChevronLeft, ChevronRight, FolderGit2, GitBranch, Network, Route, Server } from "lucide-react";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { useI18n } from "@/components/locale-provider";
import type { FindingEvidenceView } from "@/components/finding/evidence-workbench";
import { dateFormatter } from "@/lib/i18n";
import { scanFindingsHref } from "@/lib/finding-view";
import type { OverviewMap } from "@/lib/overview-map";
import styles from "./overview-service-map.module.css";

const EvidenceWorkbench = dynamic(() => import("@/components/finding/evidence-workbench").then(module => module.EvidenceWorkbench));
const recordedDate = dateFormatter({ month: "short", day: "numeric" });
const pageSize = 5;
type Service = OverviewMap["services"][number];

function ServiceIssue({ finding, query }: { finding: FindingEvidenceView; query: string }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const path = finding.modulePath || finding.filePath;
  const file = path.split(/[/\\]/).at(-1);
  return <li>
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <button type="button" className={styles.issue} aria-label={t("Inspect evidence for {record}", { record: finding.ruleName + ", " + path + ":" + finding.lineStart })}>
          <strong>{finding.ruleName}</strong><ChevronRight size={15} aria-hidden />
          <span className={styles.issueMeta}><span className={styles.severity} data-level={finding.severity}>{t(finding.severity)}</span>
            <code>{file}{finding.lineStart > 0 && ":" + finding.lineStart}</code></span>
        </button>
      </SheetTrigger>
      <SheetContent showCloseButton={false} aria-describedby={undefined} className={styles.drawer}>
        <SheetTitle className="sr-only">{finding.ruleName}</SheetTitle>
        <EvidenceWorkbench finding={finding} detailQuery={query} onClose={() => setOpen(false)} />
      </SheetContent>
    </Sheet>
  </li>;
}

function ServiceIssues({ scanId, service, id }: { scanId: string; service: Service; id: string }) {
  const { t, locale } = useI18n();
  const [findings, setFindings] = useState<FindingEvidenceView[] | null>(null);
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const href = scanFindingsHref(scanId, service.id);
  const highRiskHref = href + "&queue=priority";
  const query = highRiskHref.slice(highRiskHref.indexOf("?"));
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch("/api/findings" + query + "&limit=3", { signal: controller.signal });
        if (!response.ok) throw new Error();
        const data = await response.json();
        if (!controller.signal.aborted) setFindings(data.findings);
      } catch {
        if (!controller.signal.aborted) setError(true);
      }
    }
    void load();
    return () => controller.abort();
  }, [query, attempt]);
  return <aside id={id} className={styles.inspector} aria-label={t("Selected repository")} tabIndex={-1}>
    <p className={styles.caption}>{t("Selected repository")}</p>
    <h3><Box size={20} aria-hidden />{service.id}</h3>
    <p className={styles.routeCount}><Route size={13} aria-hidden />{t(service.routes === 1 ? "{count} route declaration" : "{count} route declarations", { count: service.routes.toLocaleString(locale) })}</p>
    <div className={styles.issueHeading}><h4>{t("Open high-risk findings")}</h4><strong>{service.highRisk.toLocaleString(locale)}</strong></div>
    {error ? <p className={styles.message} role="alert">{t("Unable to load findings.")} <button type="button" onClick={() => { setError(false); setAttempt(n => n + 1); }}>{t("Retry")}</button></p>
      : !findings ? <p className={styles.message} role="status">{t("Loading findings…")}</p>
        : findings.length ? <ul className={styles.issues}>{findings.map(finding => <ServiceIssue key={finding.id} finding={finding} query={query} />)}</ul>
          : <p className={styles.message}>{t("No unresolved critical or high findings.")}</p>}
    <Link className={styles.allFindings} href={service.highRisk ? highRiskHref : href}>
      {t(service.highRisk ? "View all high-risk findings" : "View repository findings")}<ArrowRight size={15} aria-hidden />
    </Link>
  </aside>;
}

export function OverviewServiceMap({ map }: { map: OverviewMap }) {
  const { t, locale } = useI18n();
  const region = useId();
  const [index, setIndex] = useState(0);
  const selected = map.services[index];
  const page = Math.floor(index / pageSize);
  const first = page * pageSize;
  const services = map.services.slice(first, first + pageSize);
  const activeGateways = map.gateways.filter(gateway => services.some(service => gateway.services.includes(service.id)));
  const gateways = activeGateways.length <= 3 ? activeGateways : [
    ...activeGateways.slice(0, 2),
    {
      repository: t("{count} more configurations", { count: activeGateways.length - 2 }),
      file: t("Gateway configuration"),
      services: [...new Set(activeGateways.slice(2).flatMap(gateway => gateway.services))],
    },
  ];
  const fullMap = "/service-map?scanId=" + encodeURIComponent(map.scanId);
  const middle = (position: number, length: number) => 100 * (position + 0.5) / length;
  return <section className={styles.panel} aria-labelledby={region + "-title"}>
    <header className={styles.header}>
      <div className={styles.mapTitle}><span className={styles.titleIcon}><Network size={20} aria-hidden /></span>
        <div><h2 id={region + "-title"}>{t("Service map")}</h2>
          <p>{t("{gateways} configurations · {services} services", { gateways: map.gateways.length, services: map.services.length })}</p></div></div>
      <Link href={fullMap} className={styles.fullMap}>{t("Open full map")}<ArrowUpRight size={14} aria-hidden /></Link>
    </header>
    <div className={styles.body}>
      <div className={styles.graph}>
        <div className={styles.columnLabels}><span>{t("Gateway configuration")}</span><span>{t("Upstream repositories")}</span></div>
        <div className={styles.diagram} style={{ minHeight: Math.max(services.length, gateways.length, 3) * 54 }}>
          <div className={styles.gatewayColumn}>
            {gateways.map(gateway => <div className={styles.gateway} key={JSON.stringify([gateway.repository, gateway.file])} title={gateway.repository + " / " + gateway.file}>
              <Server size={16} aria-hidden /><span><strong>{gateway.repository}</strong><small>{gateway.file}</small></span>
            </div>)}
          </div>
          <svg className={styles.wires} viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden>
            {services.flatMap((service, i) => gateways.flatMap((gateway, j) => {
              if (!gateway.services.includes(service.id)) return [];
              const start = middle(j, gateways.length), end = middle(i, services.length);
              return [<path key={i + "-" + j} d={`M0 ${start} C42 ${start} 58 ${end} 100 ${end}`}
                data-active={service.id === selected.id} vectorEffect="non-scaling-stroke" />];
            }))}
          </svg>
          <div className={styles.serviceColumn}>
            {services.map((service, i) => <button type="button" key={service.id} className={styles.node}
              aria-pressed={index === first + i} aria-controls={region + "-issues"}
              aria-label={t("{service}, {count} open high-risk findings", { service: service.id, count: service.highRisk })}
              aria-description={activeGateways.filter(gateway => gateway.services.includes(service.id)).map(gateway => gateway.repository + " / " + gateway.file).join(", ")}
              onClick={() => setIndex(first + i)}>
              <Box size={16} aria-hidden /><span>{service.id}</span><b>{service.highRisk.toLocaleString(locale)}</b>
            </button>)}
          </div>
        </div>
        <footer className={styles.graphFoot}>
          <span><i aria-hidden />{t("Counts show open critical and high findings in this scan")}</span>
          <a className={styles.inspectLink} href={"#" + region + "-issues"}>{t("View selected issues")}<ArrowRight size={13} aria-hidden /></a>
          {map.services.length > pageSize && <nav aria-label={t("Upstream repositories")}>
            <button type="button" disabled={!page} aria-label={t("Previous repositories")} onClick={() => setIndex(first - pageSize)}><ChevronLeft size={15} /></button>
            <span>{page + 1} / {Math.ceil(map.services.length / pageSize)}</span>
            <button type="button" disabled={first + pageSize >= map.services.length} aria-label={t("Next repositories")} onClick={() => setIndex(first + pageSize)}><ChevronRight size={15} /></button>
          </nav>}
        </footer>
      </div>
      <ServiceIssues key={JSON.stringify([map.scanId, selected.id])} scanId={map.scanId} service={selected} id={region + "-issues"} />
    </div>
    <footer className={styles.provenance}>
      <span><GitBranch size={13} aria-hidden /><Link href={"/scans/" + map.scanId}>{map.repository || t("Scan")}</Link><time dateTime={map.recordedAt}>{recordedDate[locale].format(new Date(map.recordedAt))}</time></span>
      {(map.partial || map.unassigned > 0) && <Link href={fullMap}><FolderGit2 size={13} aria-hidden />{map.partial ? t("Partial gateway inventory") : t("{count} routes to verify", { count: map.unassigned })}<ChevronRight size={13} aria-hidden /></Link>}
    </footer>
  </section>;
}
