import type { ScanHealth } from "./sarif-evidence.ts";

export interface FixReference { findingId: string; pullRequest: number }
export type FixVerdict = { verdict: "detected" | "not_detected" | "inconclusive"; reason: string };
interface Site { fingerprint: string; repositoryId: string; modulePath: string; filePath: string; ruleId: string }

export function verifyFix(site: Site, health: ScanHealth, rows: Site[]): FixVerdict {
  const logical = Boolean(site.modulePath) && (health.sourceIdentityVersion === 1 || Boolean(site.repositoryId));
  const atSite = rows.filter(row => row.ruleId === site.ruleId && row.repositoryId === site.repositoryId &&
    (logical ? row.modulePath === site.modulePath : row.filePath === site.filePath));
  if (atSite.some(row => row.fingerprint === site.fingerprint)) return { verdict: "detected", reason: "Matching finding observed" };
  const hold = (reason: string): FixVerdict => ({ verdict: "inconclusive", reason });
  if (atSite.length) return hold("Another finding at the same scope needs review");
  if (health.status !== "completed" || health.gaps.length || !["workspace", "repository"].includes(health.scope)) return hold("Incomplete scan scope");
  // Full single-repository scans use the empty repository ID and still provide a logical source map.
  const path = health.sourceIdentityVersion === 1
    ? health.analyzedSources?.find(source => source.repositoryId === site.repositoryId && source.modulePath === site.modulePath)?.filePath
    : !site.repositoryId ? site.filePath : undefined;
  if (!path || !health.analyzedFiles.includes(path)) return hold("Original source scope unavailable");
  const reporting = health.reportingScope;
  if (!reporting || !reporting.executedRules.includes(site.ruleId)) return hold("Rule execution unconfirmed");
  // evaluatedRules covers whole-rule output. The validated sparse ledger records only withheld file/rule pairs.
  const ledger = reporting.withheldByFile;
  const outputCovered = health.evaluatedRules.includes(site.ruleId) || (ledger !== null && !ledger.get(path)?.has(site.ruleId));
  if (!outputCovered) return hold("Rule output unavailable");
  return { verdict: "not_detected", reason: "Rule and original source covered" };
}
