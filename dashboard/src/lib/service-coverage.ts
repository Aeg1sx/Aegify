import { createHash } from "node:crypto";
import type { ServiceGroup } from "./operations-policy.ts";
import type { ScanHealth } from "./sarif-evidence.ts";

type GatewayFile = { repositoryId: string; path: string };
const inside = (path: string, directory: string) => !directory || path.startsWith(directory + "/");
// In code-unit order, every descendant falls between directory + "/" and directory + "0".
function lowerBound(paths: string[], value: string) {
  let low = 0;
  let high = paths.length;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if (paths[middle] < value) low = middle + 1;
    else high = middle;
  }
  return low;
}

export function serviceCoverage(health: ScanHealth, configured: ServiceGroup[], gatewayFiles: GatewayFile[]) {
  const repositories = new Map(health.repositoryCoverage?.map(r => [r.repositoryId, r]));
  const paths = new Map<string, string[]>();
  const needed = new Set(configured.flatMap(group => group.sources.filter(s => s.path).map(s => s.repository)));
  for (const source of health.analyzedSources || []) {
    if (!needed.has(source.repositoryId)) continue;
    const list = paths.get(source.repositoryId) || [];
    list.push(source.modulePath);
    paths.set(source.repositoryId, list);
  }
  for (const list of paths.values()) list.sort();
  const stages = [...new Set(health.gaps.map(gap => gap.stage))].slice(0, 8);
  const groups = configured.length ? configured : [...repositories.keys()].map(repository => ({ name: repository, sources: [{ repository, path: "" }] }));
  return groups.map(group => {
    const sources = [...group.sources].sort((a, b) => a.repository.localeCompare(b.repository) || a.path.localeCompare(b.path));
    const scopes = sources.map(scope => {
      const row = repositories.get(scope.repository);
      const list = paths.get(scope.repository) || [];
      const files = !row ? null : !scope.path ? row.analyzedFiles : health.analyzedSources ? lowerBound(list, scope.path + "0") - lowerBound(list, scope.path + "/") : null;
      const hasGateway = gatewayFiles.some(file => file.repositoryId === scope.repository && inside(file.path, scope.path));
      let state = "complete";
      if (!row || files === null) state = "missing_inventory";
      else if (row.discoveryErrors) state = "discovery_failed";
      else if (files === 0 && hasGateway) state = "gateway_only";
      else if (health.status !== "completed" || !["repository", "workspace"].includes(health.scope) || health.gaps.length) state = "partial";
      else if (files === 0) state = "no_source";
      return { ...scope, state, files, ...(state === "partial" && { stages }) };
    });
    const state = scopes.every(s => s.state === "complete") ? "complete" : scopes.every(s => s.state === "gateway_only") ? "gateway_only" : "needs_review";
    const scopeDigest = createHash("sha256").update(JSON.stringify(sources.map(s => [s.repository, s.path]))).digest("hex");
    return { name: group.name, scopeDigest, state, details: JSON.stringify(scopes) };
  });
}
