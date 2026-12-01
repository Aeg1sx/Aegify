"use client";

import { useI18n } from "@/components/locale-provider";
import type { GatewayRouteReview } from "@/lib/gateway-inventory";

export function GatewayRouteCoordinates({ route }: { route: GatewayRouteReview }) {
  const { t } = useI18n();
  const evidence = route.coordinates;
  if (!evidence) return <p className="text-xs text-muted-foreground">{t("This report has no host or path detail.")}</p>;
  const { upstreamHost, hostStatus, apiPaths, withheldPaths, truncatedPaths } = evidence;
  return <dl aria-label={t("Declared host and API paths")} className="grid min-w-0 gap-1.5 text-xs">
    <div className="min-w-0"><dt className="font-medium text-muted-foreground">{t("Upstream host")}</dt>
      <dd className="break-all">{upstreamHost ? <code>{upstreamHost}</code>
        : hostStatus === "withheld" ? t("Withheld") : t("Unavailable from this declaration")}</dd></div>
    <div className="min-w-0"><dt className="font-medium text-muted-foreground">{t("API paths")}</dt>
      <dd>{apiPaths.length > 0 ? <ul aria-label={t("Declared API path patterns")} className="grid gap-0.5">
        {apiPaths.map((path) => <li key={path} className="break-all"><code>{path}</code></li>)}
      </ul> : !withheldPaths && !truncatedPaths ? t("No path condition recorded") : t("No retained path patterns")}</dd>
      {withheldPaths > 0 && <dd className="text-muted-foreground">{t(withheldPaths === 1 ? "{count} dynamic, unsupported or sensitive entry withheld" : "{count} dynamic, unsupported or sensitive entries withheld", {count: withheldPaths})}</dd>}
      {truncatedPaths > 0 && <dd className="text-muted-foreground">{t(truncatedPaths === 1 ? "{count} entry omitted by display limits" : "{count} entries omitted by display limits", {count: truncatedPaths})}</dd>}
    </div>
  </dl>;
}
