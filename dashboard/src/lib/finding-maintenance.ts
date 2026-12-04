import { Prisma, type PrismaClient } from "@prisma/client";
import { writeTransaction } from "./database-runtime.ts";
import { readOperationsPolicy } from "./operations-policy.ts";

const DAY = 86_400_000;
export async function maintainFindings(db: PrismaClient, now = new Date()) {
  for (;;) {
    const count = await writeTransaction(db, async tx => {
      const rows = await tx.findingIdentity.findMany({ where: { triageExpiresAt: { lte: now }, project: { archived: false } },
        orderBy: { id: "asc" }, take: 50 });
      for (const row of rows) {
        await tx.findingIdentity.update({ where: { id: row.id }, data: { status: "open", triageExpiresAt: null,
          triageReason: "", triageActor: "", workflowRevision: { increment: 1 } } });
        await tx.finding.updateMany({ where: { identityId: row.id, isCurrent: true, scan: { projectId: row.projectId } }, data: { status: "open" } });
        await tx.findingTriageEvent.create({ data: { identityId: row.id, fromStatus: row.status, toStatus: "open", actor: "aegify-system", reason: "Time-bounded triage decision expired" } });
        await tx.auditEvent.create({ data: { projectId: row.projectId, actorId: "aegify-system", action: "finding.exception.expired", targetId: row.id,
          details: JSON.stringify({ previousStatus: row.status, expiresAt: row.triageExpiresAt }) } });
      }
      return rows.length;
    });
    if (count < 50) break;
  }
  const day = now.toISOString().slice(0, 10);
  let cursor = "";
  for (;;) {
    const ids = await db.findingIdentity.findMany({ where: { id: { gt: cursor }, absentAt: null, dueAt: { lt: now },
      status: { in: ["open", "triaged", "confirmed", "in_progress"] }, project: { archived: false } }, select: { id: true },
      orderBy: { id: "asc" }, take: 100 });
    if (!ids.length) break;
    await writeTransaction(db, async tx => {
      const rows = await tx.findingIdentity.findMany({ where: { id: { in: ids.map(i => i.id) }, absentAt: null, dueAt: { lt: now },
        status: { in: ["open", "triaged", "confirmed", "in_progress"] }, project: { archived: false } } });
      for (const projectId of new Set(rows.map(row => row.projectId))) {
        const policy = await readOperationsPolicy(tx, projectId);
        const members = await tx.projectMember.findMany({ where: { projectId, user: { disabled: false } },
          select: { role: true, userId: true, user: { select: { email: true } } } });
        const leads = members.filter(m => m.role === "admin");
        const ownersById = new Map(members.map(member => [member.userId, member]));
        const ownersByEmail = new Map(members.map(member => [member.user.email?.toLowerCase(), member]));
        const values: Prisma.Sql[] = [];
        const flush = async () => {
          if (!values.length) return;
          await tx.$executeRaw`INSERT INTO DeadlineNotice (projectId, identityId, recipient, day, stage)
            VALUES ${Prisma.join(values)}
            ON CONFLICT(projectId,recipient,day,identityId) DO UPDATE SET stage=excluded.stage
            WHERE DeadlineNotice.stage='overdue' AND excluded.stage='escalated'`;
          values.length = 0;
        };
        for (const row of rows.filter(item => item.projectId === projectId)) {
          const escalated = now.getTime() - row.dueAt!.getTime() >= policy.escalateAfter * DAY;
          const owner = ownersById.get(row.owner) || ownersByEmail.get(row.owner.toLowerCase());
          const recipients = escalated || !owner ? leads : [owner];
          for (const recipient of recipients) {
            const stage = escalated ? "escalated" : "overdue";
            values.push(Prisma.sql`(${projectId}, ${row.id}, ${recipient.userId}, ${day}, ${stage})`);
            if (values.length >= 100) await flush();
          }
        }
        await flush();
      }
    }, { timeout: 30_000 });
    cursor = ids[ids.length - 1].id;
  }
}
