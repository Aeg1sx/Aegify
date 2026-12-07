import type { Prisma, PrismaClient } from "@prisma/client";
import { queueConditions } from "./finding-view.ts";
import { gatewayConnections, storedGatewayReview, type GatewayReview } from "./gateway-inventory.ts";

export interface OverviewMap {
  scanId: string;
  repository: string;
  recordedAt: string;
  partial: boolean;
  unassigned: number;
  gateways: { repository: string; file: string; services: string[] }[];
  services: { id: string; routes: number; highRisk: number }[];
}

export async function overviewMap(db: PrismaClient, scope: Prisma.ScanWhereInput): Promise<OverviewMap | null> {
  const scan = await db.scan.findFirst({
    where: { AND: [scope, { gatewayInventory: { is: { resolved: { gt: 0 } } } }] },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    select: { id: true, repository: true, createdAt: true, gatewayInventory: true },
  });
  if (!scan) return null;
  let inventory: GatewayReview | null;
  try {
    inventory = storedGatewayReview(scan.gatewayInventory);
  } catch (error) {
    if (error instanceof SyntaxError) return null;
    throw error;
  }
  if (!inventory || !Array.isArray(inventory.files)) return null;
  const { connections, byOwner, unknown } = gatewayConnections(inventory.files);
  if (!byOwner.size) return null;
  const groups = await db.finding.groupBy({
    by: ["repositoryId"],
    where: { scanId: scan.id, ...queueConditions("priority") },
    _count: true,
  });
  const counts = new Map(groups.map(group => [group.repositoryId, group._count]));
  return {
    scanId: scan.id, repository: scan.repository, recordedAt: scan.createdAt.toISOString(),
    partial: inventory.inputStatus === "partial" || inventory.omittedFiles > 0 || inventory.omittedRoutes > 0,
    unassigned: unknown.length,
    gateways: [...connections].filter(([, targets]) => targets.size).map(([file, targets]) => ({
      repository: file.repositoryId, file: file.path, services: [...targets],
    })),
    services: [...byOwner].map(([id, declarations]) => ({
      id, routes: declarations.length, highRisk: counts.get(id) ?? 0,
    })).sort((a, b) => b.highRisk - a.highRisk || b.routes - a.routes || a.id.localeCompare(b.id)),
  };
}
