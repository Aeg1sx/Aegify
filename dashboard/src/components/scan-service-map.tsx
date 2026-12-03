"use client";

import { StyledSelect } from "@/components/ui/styled-select";
import { useI18n } from "@/components/locale-provider";
import { useState } from "react";
import Link from "next/link";
import { GatewayRouteCoordinates } from "@/components/gateway-route-coordinates";
import { ArrowDownRight, ArrowUpRight, Check, ChevronLeft, ChevronRight, CircleHelp, FileCode2, FolderGit2, Network, Route, Unplug } from "lucide-react";
import type { GatewayReview, GatewayRouteReview } from "@/lib/gateway-inventory";
import { scanFindingsHref } from "@/lib/finding-view";
import { gatewayReasons, RouteOwners } from "@/components/gateway-inventory-panel";
import type { RepositoryCoverage } from "@/components/repository-coverage-panel";
import styles from "./scan-service-map.module.css";

const pageSize = 4;
const statusIcons = { resolved: Check, ambiguous: CircleHelp, unresolved: Unplug } as const;



function framework(schema: string) {
  return schema.startsWith("kong.") ? "Kong" : "Spring Cloud Gateway";
}

export function ScanServiceMap({ scanId, review, coverage }: {
  scanId: string;
  review?: GatewayReview | null;
  coverage: RepositoryCoverage[];
}) {
  const { locale, t } = useI18n();
  // One configuration and a bounded set of routes keep large workspaces keyboard-navigable.
  const [fileIndex, setFileIndex] = useState(() => Math.max(0, review?.files.findIndex((file) => file.routes.length > 0) ?? 0));
  const [routeIndex, setRouteIndex] = useState(0);
  const file = review?.files[fileIndex];
  const route = file?.routes[routeIndex];
  const first = Math.floor(routeIndex / pageSize) * pageSize;
  const total = file?.routes.length ?? 0;
  const fileName = file?.path.split("/").at(-1);
  const frameworks = new Set(file?.routes.map((item) => framework(item.schema)));
  const counts = review ? review.resolved + review.ambiguous + review.unresolved : 0;
  const partial = review?.inputStatus === "partial";
  const StatusIcon = route && statusIcons[route.status];
  const coverageLimit = 6;
  const routeLabel = (entry: GatewayRouteReview) => entry.name || t("Unnamed route") + " · " + t("Line {line}", {line: entry.line});

  if (!review && !coverage.length) return null;

  return (
    <section id="service-map" aria-labelledby="service-map-title" className={styles.panel}>
      <header className={styles.heading}>
        <div className={styles.headingGroup}>
          <Network aria-hidden className={styles.headingIcon} />
          <div>
            <h2 id="service-map-title">{t("Service map")}</h2>
            <p>{review ? t(review.fileCount === 1 ? "{count} configuration file" : "{count} configuration files", {count: review.fileCount.toLocaleString(locale)}) + " · " + t(counts === 1 ? "{count} route declaration" : "{count} route declarations", {count: counts.toLocaleString(locale)}) : t("Repository coverage")}</p>
          </div>
        </div>
        {review ? <a href="#gateway-inventory" className={styles.link}>{t("Gateway ownership")} <ArrowDownRight aria-hidden /></a> :
          <a href="#repository-coverage" className={styles.link}>{t("Coverage details")} <ArrowDownRight aria-hidden /></a>}
      </header>

      {review && review.files.length > 1 && <div className={styles.controls}>
        <label htmlFor="service-map-file">{t("Configuration")}</label>
        <StyledSelect aria-label={t("Configuration")} id="service-map-file" value={fileIndex}
          onChange={(event) => { setFileIndex(Number(event.target.value)); setRouteIndex(0); }}>
          {review.files.map((item, index) => <option key={index} value={index}>
            {item.repositoryId && item.repositoryId + " · "}{item.path}
          </option>)}
        </StyledSelect>
      </div>}

      {file && route && StatusIcon ? <>
        <div className={styles.canvas} role="group" aria-label={t("Gateway configuration, declared routes and upstream repositories")}>
          <div className={styles.columnLabels} aria-hidden><span>{t("Gateway configuration")}</span><span>{t("Declared route")}</span><span>{t("Upstream repository")}</span></div>
          <div className={styles.diagram}>
            <div className={styles.gatewayNode}>
              <span className={styles.nodeIcon}><Network aria-hidden /></span>
              <div><span className={styles.kind}>{frameworks.size === 1 ? framework(route.schema) : t("Gateway configuration")}</span>
                <strong title={file.path}>{fileName}</strong>
                {file.repositoryId && <small>{file.repositoryId}</small>}
              </div>
            </div>
            <ol className={styles.routeColumn} aria-label={t("Routes in this configuration")}>
              {file.routes.slice(first, first + pageSize).map((item, offset) => {
                const index = first + offset;
                const resolved = item.status === "resolved" && item.owners.length === 1;
                return <li key={index} className={styles.flow}>
                  <button type="button" className={styles.routeNode} aria-pressed={routeIndex === index}
                    aria-controls="service-map-evidence" onClick={() => setRouteIndex(index)}>
                    <Route aria-hidden />
                    <span><strong>{routeLabel(item)}</strong><small>{item.coordinates?.apiPaths[0] || t("Line {line}", {line: item.line})}</small></span>
                  </button>
                  {resolved ? <Link prefetch={false} href={scanFindingsHref(scanId, item.owners[0])}
                    className={styles.ownerNode} aria-label={t("Review scan findings for {repository}", {repository: item.owners[0]})}>
                    <FolderGit2 aria-hidden /><span><span className={styles.kind}>{t("Repository")}</span><strong>{item.owners[0]}</strong></span>
                    <ArrowUpRight aria-hidden className={styles.external} />
                  </Link> :
                  <span className={styles.openOwner}>
                    {item.status === "ambiguous" ? <CircleHelp aria-hidden /> : <Unplug aria-hidden />}
                    {item.status === "ambiguous" ? item.owners.length ? t("{count} candidate owners", {count: item.owners.length}) : t("Ambiguous owner") : t("Unresolved owner")}
                  </span>}
                </li>;
              })}
            </ol>
          </div>
          {total > pageSize && <nav aria-label={t("Service map route pages")} className={styles.pager}>
            <span aria-live="polite">{t("Routes")} {t("{first}–{last} of {total}", {first: first + 1, last: Math.min(first + pageSize, total), total})}</span>
            <button type="button" aria-label={t("Previous routes")} disabled={first === 0} onClick={() => setRouteIndex(first - pageSize)}><ChevronLeft aria-hidden /></button>
            <button type="button" aria-label={t("Next routes")} disabled={first + pageSize >= total} onClick={() => setRouteIndex(first + pageSize)}><ChevronRight aria-hidden /></button>
          </nav>}
        </div>
        <div id="service-map-evidence" className={styles.evidence} aria-live="polite" aria-atomic="true">
          <div><span className={styles.kind}>{t("Selected route")}</span><strong>{routeLabel(route)}</strong>
            <span className={styles.state}><StatusIcon aria-hidden /> {t({ resolved: "Resolved", ambiguous: "Ambiguous", unresolved: "Unresolved" }[route.status])}</span></div>
          <div><span className={styles.kind}>{t("Declaration")}</span><code>{file.path}:{route.line}</code>
            <small>{t("Document")} {route.document} · {route.schema}</small></div>
          <div><span className={styles.kind}>{t("Ownership evidence")}</span><span>{t(gatewayReasons[route.reason])}</span>
            {route.owners.length > 1 && <RouteOwners route={route} scanId={scanId} />}
          </div>
          <div className={styles.routeDetail}><GatewayRouteCoordinates route={route} flow /></div>
        </div>
      </> : <div className={styles.empty}>
        <FileCode2 aria-hidden />
        <div><strong>{file ? t("No routes recorded for this configuration") : t("No gateway routes recorded")}</strong>
          <p>{file ? file.path : review ? t("The imported inventory lists no configuration files.") : t("This scan includes repository coverage without gateway declarations.")}</p>
          {!file && coverage.length > 0 && <ul aria-label={t("Repositories in scan coverage")}>
            {coverage.slice(0, coverageLimit).map((row) => <li key={row.repositoryId}><Link prefetch={false}
              href={scanFindingsHref(scanId, row.repositoryId)}><FolderGit2 aria-hidden />{row.repositoryId}</Link></li>)}
            {coverage.length > coverageLimit && <li><a href="#repository-coverage">{t("View all")} {coverage.length} {t("repositories")}</a></li>}
          </ul>}
        </div>
      </div>}
      {partial && <p className={styles.notice}><CircleHelp aria-hidden /> {t("Partial gateway input")}
        {review.omittedFiles + review.omittedRoutes > 0 && " · " + t("{files} files and {routes} declarations omitted", {files: review.omittedFiles, routes: review.omittedRoutes})}</p>}
    </section>
  );
}
