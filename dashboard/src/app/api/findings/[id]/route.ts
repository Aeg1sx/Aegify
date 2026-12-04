import { accessError, findingScope, projectScope, requireResource } from "@/lib/access";
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { findingContractContext, findingSourceHandlers } from "@/lib/openapi-context";
import { readAuthBody } from "@/lib/auth-request";
import { FindingWorkflowError, readFindingWorkflow, parseFindingWorkflowPatch, updateFindingWorkflow } from "@/lib/finding-workflow";

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  const access = await requireResource(request, "finding", id, "viewer");
  if (access instanceof Response) return access;

  if (request.nextUrl.searchParams.get("view") === "handlers") {
    const range = await prisma.finding.findFirst({ where: { id, ...findingScope(access) },
      select: { scanId: true, repositoryId: true, filePath: true, lineStart: true, lineEnd: true } });
    if (!range) return NextResponse.json({ error: "Finding not found" }, { status: 404 });
    const handlers = await findingSourceHandlers(prisma, range, 6);
    return NextResponse.json({ handlers: handlers.slice(0, 5), hasMore: handlers.length > 5 }, { headers: { "Cache-Control": "no-store" } });
  }

  const finding = await prisma.finding.findUnique({
    where: { id },
    include: { scan: true },
  });

  if (!finding) {
    return NextResponse.json({ error: "Finding not found" }, { status: 404 });
  }

  const identity = finding.identityId
    ? await prisma.findingIdentity.findFirst({
        where: { id: finding.identityId, projectId: finding.scan.projectId || "" },
        include: { triageEvents: { orderBy: { createdAt: "desc" }, take: 50 } },
      })
    : null;

  const apiContractContext = await findingContractContext(prisma, finding);
  const canTriage = finding.scan.projectId ? Boolean(await prisma.project.findFirst({
    where: { AND: [{ id: finding.scan.projectId, archived: false }, projectScope(access, "triager")] }, select: { id: true },
  })) : access.workspaceAdmin;
  const workflow = await readFindingWorkflow(prisma, finding, identity, finding.scan.projectId);
  const exception = identity ? await prisma.exceptionRequest.findUnique({ where: { identityId: identity.id } }) : null;
  const fixChecks = identity ? await prisma.fixCheck.findMany({ where: { identityId: identity.id, scan: { projectId: finding.scan.projectId, repository: finding.scan.repository } }, include: {
    scan: { select: { commitSha: true, createdAt: true } } }, orderBy: [{ scan: { createdAt: "desc" } }, { scanId: "desc" }], take: 20 }) : [];
  const canReview = canTriage && finding.isCurrent && finding.scanId === identity?.lastSeenScanId && exception && exception.requester !== (access.userId || "development") && Boolean(await prisma.project.findFirst({
    where: { AND: [{ id: finding.scan.projectId! }, projectScope(access, "maintainer")] }, select: { id: true } }));
  return NextResponse.json({ ...finding, identity, workflow, exception, fixChecks, permissions: { canTriage, canReview }, apiContractContext }, { headers: { "Cache-Control": "no-store" } });
}

export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  const access = await requireResource(request, "finding", id, "triager");
  if (access instanceof Response) return access;
  try {
    const patch = parseFindingWorkflowPatch(await readAuthBody(request, 32 * 1024));
    const updated = await updateFindingWorkflow(prisma, access, id, patch);
    return NextResponse.json(updated, { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    if (error instanceof FindingWorkflowError) return NextResponse.json({ error: error.message }, {
      status: error.status, headers: { "Cache-Control": "no-store" },
    });
    return accessError(error);
  }
}
