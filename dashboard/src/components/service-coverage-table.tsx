import Link from "next/link";
import { prisma } from "@/lib/prisma";
import { getTranslator } from "@/lib/i18n-server";

const coverageLabels: Record<string, string> = {
  complete: "Source analyzed", gateway_only: "Gateway configuration only", needs_review: "Coverage needs review",
};
const actions: Record<string, string> = {
  discovery_failed: "Restore source read access and rescan",
  missing_inventory: "Check the workspace repository ID and source inventory",
  partial: "Review scan diagnostics and rerun the full scope",
  no_source: "Check the directory and supported source files",
  gateway_only: "Gateway configuration recorded without application source",
  complete: "Source analyzed",
};

export async function ServiceCoverageTable({ scanId, page }: { scanId: string; page: number }) {
  const { t } = await getTranslator();
  const rows = await prisma.$queryRaw<{ name: string; state: string; details: string; lastCommit: string | null; lastScan: string | null }[]>`
    SELECT c.name, c.state, c.details, last.commitSha AS lastCommit, last.id AS lastScan
    FROM ServiceCoverage c JOIN Scan current ON current.id=c.scanId
    LEFT JOIN Scan last ON last.id=(
      SELECT s.id FROM ServiceCoverage old JOIN Scan s ON s.id=old.scanId
      WHERE s.projectId=current.projectId AND s.branch=current.branch AND s.repository=current.repository
        AND old.scopeDigest=c.scopeDigest AND old.state='complete' AND s.status='completed' AND s.createdAt<=current.createdAt
      ORDER BY s.createdAt DESC, s.id DESC LIMIT 1)
    WHERE c.scanId=${scanId} ORDER BY CASE c.state WHEN 'needs_review' THEN 0 WHEN 'gateway_only' THEN 1 ELSE 2 END, c.name LIMIT 31 OFFSET ${(page-1)*30}`;
  if (!rows.length && page === 1) return <p>{t("No service coverage recorded for this scan.")}</p>;
  return <section className="space-y-2 border-t py-4"><h2 className="font-semibold">{t("Service coverage")}</h2>
    {rows.slice(0,30).map(row => <details key={row.name} className="border-b py-2">
      <summary className="cursor-pointer">{row.name} · {t(coverageLabels[row.state])}</summary>
      <ul>{(JSON.parse(row.details) as {repository:string; path:string; state:string; files:number|null; stages?:string[]}[]).map((s,i) =>
        <li key={i} className="py-1"><code>{s.repository}{s.path && "/"+s.path}</code> · {t(actions[s.state])}
          {s.stages?.length ? " · "+s.stages.join(", ") : ""}
          {s.files !== null && <> · {t("{count} files", {count:s.files})}</>}</li>)}</ul>
      <p>{t("Last complete scan")} · {row.lastScan ? <Link href={"/scans/"+row.lastScan}>{row.lastCommit || t("Commit unavailable")}</Link> : t("Unavailable")}</p>
    </details>)}
    <nav>{page>1 && <Link href={"?scanId="+scanId+"&coveragePage="+(page-1)}>{t("Previous")}</Link>} {rows.length>30 && <Link href={"?scanId="+scanId+"&coveragePage="+(page+1)}>{t("Next")}</Link>}</nav>
  </section>;
}
