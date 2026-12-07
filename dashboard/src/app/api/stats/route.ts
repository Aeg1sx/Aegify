import { requireAccess, scanScope, projectScope } from "@/lib/access";
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { ACTIVE_STATUSES, queueConditions } from "@/lib/finding-view";
import { overviewMap } from "@/lib/overview-map";

export async function GET(request: Request) {
  const access = await requireAccess(request);
  if (access instanceof Response) return access;
  const projectId = new URL(request.url).searchParams.get("projectId");
  const scope = { ...scanScope(access), ...(projectId ? { projectId } : {}) };
  const findings = { scan: scope };
  const dayMs = 86_400_000;
  const today = Math.floor(Date.now() / dayMs) * dayMs;
  const dates = Array.from({ length: 7 }, (_, i) => today - (6 - i) * dayMs);
  const [projects, dailyScans, totalScans, totalFindings, breakdown, recentScans, topRules, evidence, priorityQueue, regressions, overdue, serviceMap] =
    await Promise.all([
      prisma.project.findMany({ where: projectScope(access), select: { id: true, name: true }, orderBy: [{ name: "asc" }, { id: "asc" }] }),
      Promise.all(dates.map(async day => ({
        day: new Date(day).toISOString().slice(0, 10),
        count: await prisma.scan.count({ where: { ...scope, createdAt: { gte: new Date(day), lt: new Date(day + dayMs) } } }),
      }))),
      prisma.scan.count({ where: scope }),
      prisma.finding.count({ where: { ...findings, isCurrent: true } }),
      prisma.finding.groupBy({
        by: ["severity", "status"],
        where: { ...findings, isCurrent: true },
        _count: true,
      }),
      prisma.scan.findMany({
        where: scope,
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        take: 10,
        select: { id: true, repository: true, project: { select: { name: true } }, branch: true, status: true, filesScanned: true,
          duration: true, createdAt: true, gatewayInventory: { select: { resolved: true, unresolved: true, ambiguous: true } }, _count: { select: { findings: true } } },
      }),
      prisma.finding.groupBy({
        by: ["ruleId", "ruleName", "severity"],
        where: { ...findings, isCurrent: true },
        _count: true,
        orderBy: { _count: { ruleId: "desc" } },
        take: 15,
      }),
      prisma.finding.groupBy({ by: ["evidenceState"], where: { ...findings, isCurrent: true }, _count: true }),
      prisma.finding.findMany({
        where: { ...findings, ...queueConditions("priority") },
        orderBy: [{ severity: "asc" }, { createdAt: "desc" }, { id: "asc" }], take: 8,
        select: { id: true, ruleId: true, ruleName: true, severity: true, filePath: true, modulePath: true, repositoryId: true,
          lineStart: true, evidenceState: true, owner: true, baselineState: true, scan: { select: { repository: true, branch: true } } },
      }),
      prisma.finding.count({ where: { ...findings, ...queueConditions("regressed") } }),
      prisma.finding.count({ where: { ...findings, ...queueConditions("overdue") } }),
      overviewMap(prisma, scope),
    ]);

  const severityMap: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const statusMap: Record<string, number> = {};
  let criticalUnresolved = 0;
  for (const row of breakdown) {
    severityMap[row.severity] = (severityMap[row.severity] || 0) + row._count;
    statusMap[row.status] = (statusMap[row.status] || 0) + row._count;
    if (row.severity === "critical" && ACTIVE_STATUSES.includes(row.status)) criticalUnresolved += row._count;
  }

  return NextResponse.json({
    projects, dailyScans,
    totalScans, criticalUnresolved, serviceMap,
    totalFindings,
    severities: severityMap,
    statuses: statusMap,
    evidence: Object.fromEntries(evidence.map((item) => [item.evidenceState, item._count])),
    priorityQueue,
    regressions,
    overdue,
    recentScans: recentScans.map((s) => ({
      ...s,
      findingsCount: s._count.findings,
    })),
    topRules: topRules.map((r) => ({
      ruleId: r.ruleId,
      ruleName: r.ruleName,
      severity: r.severity,
      count: r._count,
    })),
  });
}
