import type { Prisma } from "@prisma/client";

export const severities = ["critical", "high", "medium", "low", "info"] as const;
export interface ServiceGroup { name: string; sources: { repository: string; path: string }[] }
export interface OperationsPolicy {
  approval: string;
  days: Record<string, number>;
  escalateAfter: number;
  services: ServiceGroup[];
}
export const defaultPolicy: OperationsPolicy = { approval: "off", days: {}, escalateAfter: 7, services: [] };

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function duration(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1 && value <= 365;
}
function label(value: unknown): value is string {
  return typeof value === "string" && value.trim() === value && value.length > 0 && value.length <= 128 && !/[|\p{Cc}]/u.test(value);
}
export function parsePolicy(input: unknown): OperationsPolicy {
  if (!record(input) || Object.keys(input).some(k => !Object.hasOwn(defaultPolicy, k))) throw new Error("Invalid policy fields.");
  const { approval, days, escalateAfter, services } = { ...defaultPolicy, ...input };
  if (!["off", ...severities].includes(approval) || !record(days) ||
    Object.entries(days).some(([key, value]) => !(severities as readonly string[]).includes(key) || !duration(value)) ||
    !duration(escalateAfter) || !Array.isArray(services) || services.length > 64) throw new Error("Invalid severity or deadline policy.");
  if (new TextEncoder().encode(JSON.stringify(input)).length > 24_000) throw new Error("Project policy is too large.");
  const names = new Set<string>();
  for (const group of services) {
    if (!record(group) || Object.keys(group).some(k => k !== "name" && k !== "sources") || !label(group.name) || names.has(group.name) || !Array.isArray(group.sources) ||
      !group.sources.length || group.sources.length > 32) throw new Error("Each service needs a unique name and repository scopes.");
    names.add(group.name);
    const scopes = new Set<string>();
    for (const scope of group.sources) {
      if (!record(scope) || Object.keys(scope).some(k => k !== "repository" && k !== "path") || !label(scope.repository) || typeof scope.path !== "string" || scope.path.length > 512 ||
        (scope.path && (scope.path.trim() !== scope.path || /^[a-z]:/i.test(scope.path) || /[|\\\p{Cc}]/u.test(scope.path) || scope.path.split("/").some(s => !s || s === "." || s === ".."))))
        throw new Error("Use a repository ID and a relative directory path, or an empty path for the whole repository.");
      const key = JSON.stringify([scope.repository, scope.path]);
      if (scopes.has(key)) throw new Error("Duplicate repository scope.");
      scopes.add(key);
    }
  }
  return { approval, days, escalateAfter, services };
}
export function deploymentOperationsPolicy(setting = process.env.AEGIFY_FINDING_POLICY) {
  return setting ? parsePolicy(JSON.parse(setting)) : defaultPolicy;
}
export async function readOperationsPolicy(db: Prisma.TransactionClient, projectId: string) {
  const row = await db.operationsPolicy.findUnique({ where: { projectId } });
  return row ? parsePolicy(JSON.parse(row.configuration)) : deploymentOperationsPolicy();
}
export function requiresApproval(policy: OperationsPolicy, severity: string) {
  const rank = severities.findIndex(item => item === severity);
  return policy.approval !== "off" && (rank < 0 || rank <= severities.findIndex(item => item === policy.approval));
}
