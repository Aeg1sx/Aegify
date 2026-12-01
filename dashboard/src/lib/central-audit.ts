import type { Prisma, PrismaClient } from "@prisma/client";
import type { AuthEnvironment } from "./auth-policy.ts";
import { AccessDenied, authorizeProject, projectScope, resolvePrincipal, type AccessPrincipal } from "./project-access.ts";
import { auditPageOptions, auditSnapshot } from "./project-audit.ts";

const columns = { id: true, projectId: true, actorId: true, action: true, targetId: true, createdAt: true } as const;

function auditInput(query: URLSearchParams, key: string) {
  const value = query.get(key);
  if (query.getAll(key).length > 1 || (value && (value.length > 200 || /[\p{Cc}]/u.test(value)))) {
    throw new AccessDenied(400, "Invalid audit filter.");
  }
  return value || undefined;
}

function utcDate(value: string | undefined) {
  if (!value) return undefined;
  const date = new Date(value + "T00:00:00.000Z");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value) {
    throw new AccessDenied(400, "Use a valid UTC calendar date.");
  }
  return date;
}

function filters(query: URLSearchParams) {
  const allowed = new Set(["projectId", "actor", "action", "from", "to", "limit", "cursor", "direction", "format"]);
  for (const key of query.keys()) if (!allowed.has(key)) throw new AccessDenied(400, "Unknown audit filter.");
  const projectId = auditInput(query, "projectId");
  const actorId = auditInput(query, "actor");
  const action = auditInput(query, "action");
  const from = utcDate(auditInput(query, "from"));
  const to = utcDate(auditInput(query, "to"));
  if (from && to && from > to) throw new AccessDenied(400, "The end date must follow the start date.");
  if (to) to.setUTCDate(to.getUTCDate() + 1);
  return { projectId, actorId, action, createdAt: from || to ? { gte: from, lt: to } : undefined };
}

export async function canReadAudit(db: Prisma.TransactionClient, principal: AccessPrincipal) {
  return principal.workspaceAdmin || Boolean(await db.project.findFirst({ where: projectScope(principal, "admin"), select: { id: true } }));
}

async function scopeFor(db: Prisma.TransactionClient, userId: string | null, env: AuthEnvironment, projectId?: string) {
  const principal = await resolvePrincipal(db, userId ?? undefined, env);
  if (projectId && !principal.workspaceAdmin) await authorizeProject(db, principal, projectId, "admin");
  const projects = await db.project.findMany({ where: projectScope(principal, "admin"), select: { id: true, name: true }, orderBy: [{ name: "asc" }, { id: "asc" }] });
  if (!principal.workspaceAdmin && projects.length === 0) throw new AccessDenied(403, "Audit access requires a project or workspace administrator.");
  return { projects, workspaceAdmin: principal.workspaceAdmin };
}

type Scope = Awaited<ReturnType<typeof scopeFor>>;
function eventScope(scope: Scope, filter: ReturnType<typeof filters>): Prisma.AuditEventWhereInput {
  return { ...filter, projectId: filter.projectId ?? (scope.workspaceAdmin ? undefined : { in: scope.projects.map(project => project.id) }) };
}

export async function readCentralAuditPage(db: PrismaClient, userId: string | null, env: AuthEnvironment, query: URLSearchParams) {
  const filter = filters(query);
  const { limit, cursor } = auditPageOptions(query);
  const direction = auditInput(query, "direction") ?? "older";
  if (direction !== "older" && (direction !== "newer" || !cursor)) throw new AccessDenied(400, "Invalid audit direction.");
  return db.$transaction(async tx => {
    const scope = await scopeFor(tx, userId, env, filter.projectId);
    const where = eventScope(scope, filter);
    if (cursor && !await tx.auditEvent.findFirst({ where: { ...where, id: cursor }, select: { id: true } })) throw new AccessDenied(400, "Invalid audit cursor.");
    const order = direction === "newer" ? "asc" : "desc";
    const events = await tx.auditEvent.findMany({ where, select: columns, orderBy: [{ createdAt: order }, { id: order }], take: limit + 1,
      ...(cursor && { cursor: { id: cursor }, skip: 1 }) });
    const more = events.length > limit;
    if (more) events.pop();
    if (direction === "newer") events.reverse();
    return { ...scope, events,
      previousCursor: (direction === "newer" ? more : cursor) ? events.at(0)?.id ?? null : null,
      nextCursor: (direction === "newer" ? cursor : more) ? events.at(-1)?.id ?? null : null };
  });
}

export async function exportCentralAudit(db: PrismaClient, userId: string | null, env: AuthEnvironment, query: URLSearchParams, signal: AbortSignal) {
  const filter = filters(query);
  if (["limit", "cursor", "direction"].some(key => query.has(key))) throw new AccessDenied(400, "The audit export includes every matching event.");
  return auditSnapshot(db, signal, async tx => {
    const scope = await scopeFor(tx, userId, env, filter.projectId);
    return { ...scope, projectId: filter.projectId, where: eventScope(scope, filter) };
  }, (tx, scope, cursor) => tx.auditEvent.findMany({ select: columns, where: scope.where, orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 100, ...(cursor && { cursor: { id: cursor }, skip: 1 }) }));
}

export async function authorizeAuditDownload(db: PrismaClient, who: AccessPrincipal, scope: Scope & {projectId?: string}) {
  if (who.workspaceAdmin) return;
  if (scope.projectId) { await authorizeProject(db, who, scope.projectId, "admin"); return; }
  if (scope.workspaceAdmin) throw new AccessDenied(403, "Audit permissions changed during export.");
  const ids = scope.projects.map(project => project.id);
  const count = await db.project.count({ where: { AND: [{ id: { in: ids } }, projectScope(who, "admin")] } });
  if (count !== ids.length) throw new AccessDenied(403, "Audit permissions changed during export.");
}
