import { NextRequest, NextResponse } from "next/server";
import { canReadAudit } from "@/lib/central-audit";
import { prisma } from "@/lib/prisma";
import { requireAccess } from "@/lib/access";

export async function GET(request: NextRequest) {
  const access = await requireAccess(request);
  if (access instanceof Response) return access;
  return NextResponse.json({ userId: access.userId, workspaceAdmin: access.workspaceAdmin, auditReader: await canReadAudit(prisma, access), development: access.development }, { headers: { "Cache-Control": "no-store" } });
}
