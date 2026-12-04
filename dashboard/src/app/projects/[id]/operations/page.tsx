import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { requireAccess, projectScope } from "@/lib/access";
import { prisma } from "@/lib/prisma";
import { readOperationsPolicy } from "@/lib/operations-policy";
import { ProjectOperationsPolicy } from "@/components/project-operations-policy";
import { getTranslator } from "@/lib/i18n-server";

export default async function Operations({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<{ day?: string; page?: string; reviewPage?: string }> }) {
  const { id } = await params;
  const access = await requireAccess();
  if (access instanceof Response) redirect("/auth/signin");
  const project = await prisma.project.findFirst({ where: { AND: [{ id }, projectScope(access)] }, select: { name: true, archived: true } });
  if (!project) notFound();
  const { t } = await getTranslator();
  const query = await searchParams;
  const day = query.day ?? new Date().toISOString().slice(0,10);
  const page = Number(query.page || 1);
  const reviewPage = Number(query.reviewPage || 1);
  const validPage = (n: number) => Number.isSafeInteger(n) && n >= 1 && n <= 100_000;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || !validPage(page) || !validPage(reviewPage)) notFound();
  const pageLink = (digest: number, review: number) => `?day=${day}&page=${digest}&reviewPage=${review}`;
  const [admin, policy, notices] = await Promise.all([
    prisma.project.findFirst({ where: { AND: [{ id }, projectScope(access, "admin")] }, select: { id: true } }),
    readOperationsPolicy(prisma, id),
    prisma.deadlineNotice.findMany({ where: { projectId: id, recipient: access.userId || "development", day }, orderBy: { identityId: "asc" }, skip: (page-1)*50, take: 51,
      include: { identity: { select: { ruleId: true, filePath: true, lastSeenScanId: true } } } }),
  ]);
  const review = await prisma.$queryRaw<{ identityId: string; findingId: string | null; ruleId: string; filePath: string; state: string }[]>`
    SELECT i.id AS identityId, (SELECT f.id FROM Finding f WHERE f.identityId=i.id AND f.scanId=i.lastSeenScanId ORDER BY f.id LIMIT 1) AS findingId,
      i.ruleId, i.filePath, CASE WHEN r.identityId IS NULL THEN 'Expired exception' ELSE 'Pending exception' END AS state
    FROM FindingIdentity i LEFT JOIN ExceptionRequest r ON r.identityId=i.id
    WHERE i.projectId=${id} AND i.absentAt IS NULL AND (r.identityId IS NOT NULL OR
      (i.status='open' AND (SELECT (e.actor='aegify-system' AND e.toStatus='open' AND e.reason='Time-bounded triage decision expired') FROM FindingTriageEvent e WHERE e.identityId=i.id ORDER BY e.createdAt DESC,e.rowid DESC LIMIT 1)=1))
    ORDER BY i.id LIMIT 51 OFFSET ${(reviewPage-1)*50}`;
  const ids = notices.map(n => n.identityId);
  const current = ids.length ? await prisma.finding.findMany({ where: { identityId: { in: ids }, isCurrent: true, scan: { projectId: id } },
    distinct: ["identityId"], select: { id:true, identityId:true }, orderBy:{id:"asc"} }) : [];
  const destinations = new Map(current.map(f => [f.identityId, f.id]));
  return <main className="mx-auto max-w-4xl space-y-6 p-5">
    <Link className="text-primary" href={"/projects/"+id}>{project.name}</Link><h1 className="text-2xl font-semibold">{t("Finding operations")}</h1>
    <section className="space-y-3"><h2 className="text-lg font-semibold">{t("My daily deadline summary")}</h2>
      <form><label>{t("UTC date")} <input type="date" name="day" defaultValue={day} required/></label> <button className="rounded border px-3 py-2">{t("Open")}</button></form>
      {!notices.length && <p>{t("No deadline notices for this date.")}</p>}
      <ul>{notices.slice(0,50).map(n => <li key={n.identityId} className="border-b py-2">
        <Link className="text-primary" href={destinations.has(n.identityId) ? "/findings/"+destinations.get(n.identityId) : "/scans/"+n.identity.lastSeenScanId}>{n.identity.ruleId} · {n.identity.filePath}</Link> · {t(n.stage)}</li>)}</ul>
      {page>1 && <Link href={pageLink(page-1, reviewPage)}>{t("Previous")}</Link>} {notices.length>50 && <Link href={pageLink(page+1, reviewPage)}>{t("Next")}</Link>}
    </section>
    <section className="space-y-2"><h2 className="text-lg font-semibold">{t("Exceptions to review")}</h2>
      {!review.length && <p>{t("No exceptions to review.")}</p>}
      {review.slice(0,50).map(item => <p key={item.identityId}>{item.findingId ? <Link className="text-primary" href={"/findings/"+item.findingId}>{item.ruleId} · {item.filePath}</Link> : <span>{item.ruleId} · {item.filePath}</span>} · {t(item.state)}</p>)}
      {reviewPage>1 && <Link href={pageLink(page,reviewPage-1)}>{t("Previous")}</Link>} {review.length>50 && <Link href={pageLink(page,reviewPage+1)}>{t("Next")}</Link>}
    </section>
    {admin && !project.archived && <section className="space-y-3 border-t pt-4"><h2 className="text-lg font-semibold">{t("Project policy")}</h2><ProjectOperationsPolicy projectId={id} initial={policy}/></section>}
  </main>;
}
