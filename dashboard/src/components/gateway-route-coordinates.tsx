"use client";

import Link from "next/link";
import { FolderGit2, Route, Server } from "lucide-react";
import { useI18n } from "@/components/locale-provider";
import type { GatewayRouteReview } from "@/lib/gateway-inventory";
import styles from "./gateway-route-coordinates.module.css";

export function GatewayRouteCoordinates({ route, flow = false }: { route: GatewayRouteReview; flow?: boolean }) {
  const { t } = useI18n();
  const evidence = route.coordinates;
  if (!evidence) return <p className="text-xs text-muted-foreground">{t("This report has no host or path detail.")}</p>;
  const { upstreamHost, hostStatus, apiPaths, withheldPaths, truncatedPaths } = evidence;
  const host = <div className={styles.stop} data-unresolved={!upstreamHost || undefined}>
    <dt>{flow && <Server aria-hidden />}{t("Upstream host")}</dt>
    <dd>{upstreamHost ? <code>{upstreamHost}</code>
      : hostStatus === "withheld" ? t("Withheld") : t("Unavailable from this declaration")}</dd>
  </div>;
  const paths = <div className={styles.stop}>
    <dt>{flow && <Route aria-hidden />}{t("API paths")}</dt>
    <dd>{apiPaths.length ? <ul aria-label={t("Declared API path patterns")}>{apiPaths.map(path => <li key={path}><code>{path}</code></li>)}</ul>
      : !withheldPaths && !truncatedPaths ? t("No path condition recorded") : t("No retained path patterns")}</dd>
    {withheldPaths > 0 && <dd className={styles.note}>{t(withheldPaths === 1 ? "{count} dynamic, unsupported or sensitive entry withheld" : "{count} dynamic, unsupported or sensitive entries withheld", {count: withheldPaths})}</dd>}
    {truncatedPaths > 0 && <dd className={styles.note}>{t(truncatedPaths === 1 ? "{count} entry omitted by display limits" : "{count} entries omitted by display limits", {count: truncatedPaths})}</dd>}
  </div>;
  return <dl aria-label={t("Declared host and API paths")} className={flow ? styles.flow : styles.facts}>
    {evidence.externalHosts?.length ? <div className={styles.stop}><dt>{t("External hosts")}</dt><dd>{evidence.externalHosts.join(", ")}</dd></div> : null}
    {evidence.methods?.length ? <div className={styles.stop}><dt>{t("HTTP methods")}</dt><dd>{evidence.methods.join(", ")}</dd></div> : null}
    {flow ? <>
      {paths}
      {host}
      <div className={styles.stop} data-unresolved={route.status !== "resolved" || route.owners.length !== 1 || undefined}>
        <dt><FolderGit2 aria-hidden />{t("Upstream repository")}</dt>
        <dd>{route.status === "resolved" && route.owners.length === 1 ? <code>{route.owners[0]}</code>
          : route.owners.length ? t("{count} candidate owners", { count: route.owners.length }) : t("Owner unresolved")}</dd>
      </div>
    </> : <>{host}{paths}</>}
    {evidence.upstreamPaths?.length ? <div className={styles.stop}><dt>{t("Forwarded path patterns")}</dt><dd><ul>{evidence.upstreamPaths.map(p => <li key={p}><code>{p}</code></li>)}</ul></dd></div> : null}
    {evidence.poolTargets?.length ? <div className={styles.stop}><dt>{t("Upstream targets")}</dt><dd>{evidence.poolTargets.join(", ")}</dd></div> : null}
    {evidence.handlers?.length ? <div className={styles.stop}><dt>{t("Matching source handlers")}</dt><dd><ul>{evidence.handlers.map(h => <li key={JSON.stringify(h)}><code>{h.method} {h.path}</code><br/><code>{h.endpointId ? <Link className="text-primary underline underline-offset-2" href={"/endpoints/" + encodeURIComponent(h.endpointId)}>{h.modulePath}:{h.line}</Link> : <>{h.modulePath}:{h.line}</>}</code></li>)}</ul></dd></div> : null}
  </dl>;
}
