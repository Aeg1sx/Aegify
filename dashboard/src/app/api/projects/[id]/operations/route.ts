import { requireResource, accessError } from "@/lib/access";
import { authorizeProject, resolvePrincipal, AccessDenied } from "@/lib/project-access";
import { readAuthBody } from "@/lib/auth-request";
import { parsePolicy, deploymentOperationsPolicy } from "@/lib/operations-policy";
import { writeTransaction } from "@/lib/database-runtime";
import { prisma } from "@/lib/prisma";

export async function PUT(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const principal = await requireResource(request, "project", id, "admin");
  if (principal instanceof Response) return principal;
  const body = await readAuthBody(request, 128 * 1024);
  if (!body || typeof body.previous !== "string") return Response.json({ error: "Invalid policy." }, { status: 400 });
  let configuration: string;
  try { configuration = JSON.stringify(parsePolicy(body.policy)); }
  catch (error) { return Response.json({ error: (error as Error).message }, { status: 400 }); }
  try {
    await writeTransaction(prisma, async tx => {
      const user = await resolvePrincipal(tx, principal.userId || undefined, process.env);
      if ((await authorizeProject(tx, user, id, "admin")).archived) throw new AccessDenied(409, "Archived project.");
      const old = await tx.operationsPolicy.findUnique({ where: { projectId: id } });
      const previous = old?.configuration ?? JSON.stringify(deploymentOperationsPolicy());
      if (previous !== body.previous) throw new AccessDenied(409, "Policy changed. Reload before saving.");
      await tx.operationsPolicy.upsert({ where: { projectId: id }, create: { projectId: id, configuration }, update: { configuration } });
      await tx.auditEvent.create({ data: { projectId: id, actorId: user.userId || "development", action: "project.operations.updated", targetId: id,
        details: JSON.stringify({ before: JSON.parse(previous), after: JSON.parse(configuration) }) } });
    });
    return Response.json({ configuration });
  } catch (error) { return accessError(error); }
}
