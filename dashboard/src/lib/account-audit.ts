import type { PrismaClient } from "@prisma/client";

export async function recordAccountSignIn(db: PrismaClient, userId: string) {
  await db.auditEvent.create({ data: { actorId: userId, targetId: userId, action: "account.sign_in" } });
}

export async function revokeAccountSessions(db: PrismaClient, userId: string) {
  await db.$transaction([
    db.user.update({ where: { id: userId }, data: { sessionVersion: { increment: 1 } } }),
    db.auditEvent.create({ data: { actorId: userId, targetId: userId, action: "account.sessions.revoked" } }),
  ]);
}
