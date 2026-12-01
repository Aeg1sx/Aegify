import type { GatewayRouteReview } from "@/lib/gateway-inventory";

export function GatewayRouteCoordinates({ route }: { route: GatewayRouteReview }) {
  const evidence = route.coordinates;
  if (!evidence) return <p className="text-xs text-muted-foreground">This report has no host or path detail.</p>;
  const { upstreamHost, hostStatus, apiPaths, withheldPaths, truncatedPaths } = evidence;
  return <dl aria-label="Declared host and API paths" className="grid min-w-0 gap-1.5 text-xs">
    <div className="min-w-0"><dt className="font-medium text-muted-foreground">Upstream host</dt>
      <dd className="break-all">{upstreamHost ? <code>{upstreamHost}</code>
        : hostStatus === "withheld" ? "Withheld" : "Unavailable from this declaration"}</dd></div>
    <div className="min-w-0"><dt className="font-medium text-muted-foreground">API paths</dt>
      <dd>{apiPaths.length > 0 ? <ul aria-label="Declared API path patterns" className="grid gap-0.5">
        {apiPaths.map((path) => <li key={path} className="break-all"><code>{path}</code></li>)}
      </ul> : !withheldPaths && !truncatedPaths ? "No path condition recorded" : "No retained path patterns"}</dd>
      {withheldPaths > 0 && <dd className="text-muted-foreground">{withheldPaths} dynamic, unsupported or sensitive {withheldPaths === 1 ? "entry withheld" : "entries withheld"}</dd>}
      {truncatedPaths > 0 && <dd className="text-muted-foreground">{truncatedPaths} {truncatedPaths === 1 ? "entry" : "entries"} omitted by display limits</dd>}
    </div>
  </dl>;
}
