import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { ChevronLeft, ChevronRight, Download, ScrollText } from "lucide-react";
import { requireAccess } from "@/lib/access";
import { readCentralAuditPage } from "@/lib/central-audit";
import { prisma } from "@/lib/prisma";
import { AccessDenied } from "@/lib/project-access";
import styles from "./audit.module.css";

type Search = Record<string, string | string[] | undefined>;
const fields = ["projectId", "actor", "action", "from", "to"] as const;
const timestamp = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", dateStyle: "medium", timeStyle: "medium" });

export default async function AuditPage({ searchParams }: { searchParams: Promise<Search> }) {
  const who = await requireAccess();
  if (who instanceof Response) redirect("/auth/signin");
  const input = await searchParams;
  const query = new URLSearchParams({ limit: "25" });
  for (const name of [...fields, "cursor", "direction"]) {
    const values = input[name];
    if (typeof values === "string" && values) query.set(name, values);
    else if (Array.isArray(values)) for (const value of values) query.append(name, value);
  }
  let page;
  try {
    page = await readCentralAuditPage(prisma, who.userId, process.env, query);
  } catch (error) {
    if (!(error instanceof AccessDenied)) throw error;
    if (error.status === 401) redirect("/auth/signin");
    if (error.status !== 400) notFound();
    return <section className={styles.page}><h1>Audit log</h1><p role="alert">{error.message}</p><Link href="/audit">Clear filters</Link></section>;
  }
  const selected = new URLSearchParams();
  for (const field of fields) if (query.get(field)) selected.set(field, query.get(field)!);
  const download = new URLSearchParams(selected);
  download.set("format", "jsonl");
  function pageLink(cursor: string, direction: string) {
    const params = new URLSearchParams(selected);
    params.set("cursor", cursor);
    params.set("direction", direction);
    return "/audit?" + params;
  }
  function filterLink(field: "actor" | "action", value: string) {
    const params = new URLSearchParams(selected);
    params.set(field, value);
    return "/audit?" + params;
  }
  const names = new Map(page.projects.map(project => [project.id, project.name]));
  return <div className={styles.page}>
    <header className={styles.heading}><div><h1>Audit log</h1><p>{page.workspaceAdmin ? "Workspace and project activity" : "Activity in projects you administer"}</p></div>
      <a className={styles.download} href={"/api/audit?" + download}><Download size={16} aria-hidden />Export JSONL</a>
    </header>
    <form className={styles.filters} key={selected.toString()} method="get" action="/audit" aria-label="Filter audit events">
      <label>Project<select name="projectId" defaultValue={selected.get("projectId") || ""}><option value="">All accessible projects</option>
        {selected.get("projectId") && !names.has(selected.get("projectId")!) && <option value={selected.get("projectId")!}>{selected.get("projectId")}</option>}
        {page.projects.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}</select></label>
      <label>Actor ID<input name="actor" maxLength={200} defaultValue={selected.get("actor") || ""} /></label>
      <label>Action<input name="action" maxLength={200} defaultValue={selected.get("action") || ""} placeholder="e.g. project.create" /></label>
      <label>From (UTC)<input type="date" name="from" defaultValue={selected.get("from") || ""} /></label>
      <label>Through (UTC)<input type="date" name="to" defaultValue={selected.get("to") || ""} /></label>
      <div className={styles.actions}><button type="submit">Apply filters</button>{selected.size > 0 && <Link href="/audit">Clear filters</Link>}</div>
    </form>
    {page.events.length ? <section aria-label="Matching audit events"><table className={styles.table}><caption className="sr-only">Audit events, newest first</caption>
      <thead><tr><th scope="col">Time (UTC)</th><th scope="col">Action</th><th scope="col">Project</th><th scope="col">Actor / target</th></tr></thead>
      <tbody>{page.events.map(event => <tr key={event.id}>
        <td><time dateTime={event.createdAt.toISOString()}>{timestamp.format(event.createdAt)}</time></td>
        <td><Link className={styles.filterLink} href={filterLink("action", event.action)} aria-label={`Filter by action ${event.action}`}><code>{event.action}</code></Link></td>
        <td><span className={styles.mobileLabel}>Project</span>{event.projectId ? names.get(event.projectId) ?? event.projectId : "Workspace"}</td>
        <td><span className={styles.identity}><span>Actor</span><Link className={styles.filterLink} href={filterLink("actor", event.actorId)} aria-label={`Filter by actor ${event.actorId}`}><code>{event.actorId}</code></Link></span>
          <span className={styles.identity}><span>Target</span><code>{event.targetId}</code></span></td>
      </tr>)}</tbody></table>
      <nav aria-label="Audit log pages" className={styles.pager}>
        {page.previousCursor && <Link href={pageLink(page.previousCursor, "newer")}><ChevronLeft size={15} aria-hidden />Newer events</Link>}
        {page.nextCursor && <Link href={pageLink(page.nextCursor, "older")}>Older events<ChevronRight size={15} aria-hidden /></Link>}
      </nav></section> : <section className={styles.empty}><ScrollText aria-hidden size={30} /><h2>{selected.size ? "No matching events" : "No audit events yet"}</h2>
        {selected.size > 0 && <Link href="/audit">Clear filters</Link>}</section>}
  </div>;
}
