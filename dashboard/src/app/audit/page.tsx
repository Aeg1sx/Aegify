import { StyledSelect } from "@/components/ui/styled-select";
import { getTranslator } from "@/lib/i18n-server";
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
const dayFormat = {
  en: new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", dateStyle: "long" }),
  ko: new Intl.DateTimeFormat("ko", { timeZone: "UTC", dateStyle: "long" }),
};
const timestamp = {
  en: new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", timeStyle: "medium" }),
  ko: new Intl.DateTimeFormat("ko", { timeZone: "UTC", timeStyle: "medium" }),
};

export default async function AuditPage({ searchParams }: { searchParams: Promise<Search> }) {
  const { locale, t } = await getTranslator();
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
    return <section className={styles.page}><h1>{t("Audit log")}</h1><p role="alert">{t(error.message)}</p><Link href="/audit">{t("Clear filters")}</Link></section>;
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
  const days = new Map<string, typeof page.events>();
  for (const event of page.events) {
    const key = event.createdAt.toISOString().slice(0, 10);
    const events = days.get(key);
    if (events) events.push(event);
    else days.set(key, [event]);
  }
  return <div className={styles.page}>
    <header className={styles.heading}><div><h1>{t("Audit log")}</h1><p>{page.workspaceAdmin ? t("Workspace and project activity") : t("Activity in projects you administer")}</p></div>
      <a className={styles.download} href={"/api/audit?" + download}><Download size={16} aria-hidden />{t("Export JSONL")}</a>
    </header>
    <form className={styles.filters} key={selected.toString()} method="get" action="/audit" aria-label={t("Filter audit events")}>
      <label>{t("Project")}<StyledSelect name="projectId" aria-label={t("Project")} className="min-h-11 w-full text-sm" defaultValue={selected.get("projectId") || ""}><option value="">{t("All accessible projects")}</option>
        {selected.get("projectId") && !names.has(selected.get("projectId")!) && <option value={selected.get("projectId")!}>{selected.get("projectId")}</option>}
        {page.projects.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}</StyledSelect></label>
      <label>{t("Actor ID")}<input name="actor" maxLength={200} defaultValue={selected.get("actor") || ""} /></label>
      <label>{t("Action")}<input name="action" maxLength={200} defaultValue={selected.get("action") || ""} placeholder={t("e.g. project.create")} /></label>
      <label>{t("From (UTC)")}<input type="date" name="from" defaultValue={selected.get("from") || ""} /></label>
      <label>{t("Through (UTC)")}<input type="date" name="to" defaultValue={selected.get("to") || ""} /></label>
      <div className={styles.actions}><button type="submit">{t("Apply filters")}</button>{selected.size > 0 && <Link href="/audit">{t("Clear filters")}</Link>}</div>
    </form>
    {page.events.length ? <section aria-label={t("Matching audit events")}><table className={styles.table}><caption className="sr-only">{t("Audit events, newest first")}</caption>
      <thead><tr><th scope="col">{t("Time (UTC)")}</th><th scope="col">{t("Action")}</th><th scope="col">{t("Project")}</th><th scope="col">{t("Actor / target")}</th></tr></thead>
      {Array.from(days, ([day, events]) => <tbody key={day}>
        <tr className={styles.dateRow}><th scope="rowgroup" colSpan={4}><time dateTime={day}>{dayFormat[locale].format(events[0].createdAt)}</time></th></tr>
        {events.map(event => <tr key={event.id}>
        <td><time dateTime={event.createdAt.toISOString()}>{timestamp[locale].format(event.createdAt)}</time></td>
        <td><Link className={styles.filterLink} href={filterLink("action", event.action)} aria-label={t("Filter by action {action}", {action: event.action})}><code>{event.action}</code></Link></td>
        <td><span className={styles.mobileLabel}>{t("Project")}</span>{event.projectId ? names.get(event.projectId) ?? event.projectId : t("Workspace")}</td>
        <td><span className={styles.identity}><span>{t("Actor")}</span><Link className={styles.filterLink} href={filterLink("actor", event.actorId)} aria-label={t("Filter by actor {actor}", {actor: event.actorId})}><code>{event.actorId}</code></Link></span>
          <span className={styles.identity}><span>{t("Target")}</span><code>{event.targetId}</code></span></td>
      </tr>)}</tbody>)}</table>
      <nav aria-label={t("Audit log pages")} className={styles.pager}>
        {page.previousCursor && <Link href={pageLink(page.previousCursor, "newer")}><ChevronLeft size={15} aria-hidden />{t("Newer events")}</Link>}
        {page.nextCursor && <Link href={pageLink(page.nextCursor, "older")}>{t("Older events")}<ChevronRight size={15} aria-hidden /></Link>}
      </nav></section> : <section className={styles.empty}><ScrollText aria-hidden size={30} /><h2>{selected.size ? t("No matching events") : t("No audit events yet")}</h2>
        {selected.size > 0 && <Link href="/audit">{t("Clear filters")}</Link>}</section>}
  </div>;
}
