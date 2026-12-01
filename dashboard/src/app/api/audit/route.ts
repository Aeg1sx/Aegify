import { type NextRequest, NextResponse } from "next/server";
import { accessError, requireAccess } from "@/lib/access";
import { auditDownload } from "@/lib/audit-download";
import { authorizeAuditDownload, exportCentralAudit, readCentralAuditPage } from "@/lib/central-audit";
import { createPrismaClient, prisma } from "@/lib/prisma";
import { AccessDenied } from "@/lib/project-access";

export async function GET(request: NextRequest) {
  const who = await requireAccess(request);
  if (who instanceof Response) return who;
  const query = request.nextUrl.searchParams;
  try {
    if (!query.has("format")) {
      const data = await readCentralAuditPage(prisma, who.userId, process.env, query);
      return NextResponse.json(data, { headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
    }
    if (query.getAll("format").length !== 1 || query.get("format") !== "jsonl") throw new AccessDenied(400, "Use format=jsonl for audit downloads.");
    const reader = createPrismaClient();
    const snapshot = await exportCentralAudit(reader, who.userId, process.env, query, request.signal).finally(() => reader.$disconnect());
    try {
      const current = await requireAccess(request);
      if (current instanceof Response) { await snapshot.file.close(); return current; }
      await authorizeAuditDownload(prisma, current, snapshot.scope);
      return await auditDownload(snapshot, request, "aegify-audit.jsonl");
    } catch (error) {
      await snapshot.file.close();
      throw error;
    }
  } catch (error) { return accessError(error); }
}
