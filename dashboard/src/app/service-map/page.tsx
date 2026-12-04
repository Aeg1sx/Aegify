import { ServiceCoverageTable } from "@/components/service-coverage-table";
import { StyledSelect } from "@/components/ui/styled-select";
import { getTranslator } from "@/lib/i18n-server";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { Waypoints } from "lucide-react";
import { requireAccess, scanScope } from "@/lib/access";
import { prisma } from "@/lib/prisma";
import { storedGatewayReview } from "@/lib/gateway-inventory";
import { boundedInteger } from "@/lib/finding-view";
import { ServiceTopology } from "@/components/service-topology";
import styles from "./topology.module.css";

type Inputs = Promise<{ scanId?: string; page?: string; coveragePage?: string }>;

export default async function ServiceMapPage({ searchParams }: { searchParams: Inputs }) {
  const { t } = await getTranslator();
  const access = await requireAccess();
  if (access instanceof Response) redirect("/auth/signin");
  const params = await searchParams;
  const page = boundedInteger(typeof params.page === "string" ? params.page : null, 1, 100_000);
  const where = { AND: [scanScope(access), { OR: [{ gatewayInventory: { isNot: null } }, { serviceCoverage: { some: {} } }] }] };
  const [scans, total] = await Promise.all([
    prisma.scan.findMany({ where, orderBy: [{ createdAt: "desc" }, { id: "desc" }], take: 20, skip: (page - 1) * 20,
      select: { id: true, repository: true, createdAt: true, project: { select: { name: true } } } }),
    prisma.scan.count({ where }),
  ]);
  const scanId = params.scanId ?? scans[0]?.id;
  const scan = scanId && typeof scanId === "string" ? await prisma.scan.findFirst({
    where: { AND: [where, { id: scanId }] },
    select: { id: true, repository: true, branch: true, createdAt: true, project: { select: { name: true } },
      gatewayInventory: true, repositoryCoverage: { select: { repositoryId: true, analyzedFiles: true, discoveryErrors: true } } },
  }) : null;
  if ((params.scanId && !scan) || (page > 1 && !scans.length)) notFound();
  const counts = scan ? await prisma.finding.groupBy({ by: ["repositoryId"], where: { scanId: scan.id }, _count: true }) : [];
  const options = scan && !scans.some(item => item.id === scan.id) ? [scan, ...scans] : scans;
  return <div className={styles.workspace}>
    <header className={styles.pageHeading}><div><h1>{t("Service map")}</h1>
      <p>{t("Gateway routes and their upstream repositories")}</p></div>
      {scan && <Link className={styles.textLink} href={"/scans/" + scan.id}>{t("Open scan record ↗")}</Link>}
    </header>
    {!scan ? <section className={styles.empty}><Waypoints aria-hidden /><h2>{t("No gateway scans yet")}</h2>
      <p>{t("Scan a workspace with a Spring Cloud Gateway or Kong configuration to map its routes.")}</p><Link href="/projects">{t("Open projects")}</Link></section> : <>
      <div className={styles.switcher}><form action="/service-map">
        <label htmlFor="map-scan">{t("Scan")}</label><StyledSelect aria-label={t("Scan")} id="map-scan" name="scanId" defaultValue={scan.id}>
          {options.map(s => <option key={s.id} value={s.id}>{s.repository || s.project?.name || t("Workspace")} — {s.createdAt.toISOString().slice(0, 16).replace("T", " ")} UTC · {s.id.slice(-6)}</option>)}
        </StyledSelect><input type="hidden" name="page" value={page}/><button type="submit">{t("Open")}</button></form>
        {total > 20 && <nav aria-label={t("Gateway scan pages")}>{page > 1 && <Link href={"/service-map?page=" + (page - 1)}>{t("Newer")}</Link>}<span>{t("Page {page} of {pages}", { page, pages: Math.ceil(total / 20) })}</span>{page * 20 < total && <Link href={"/service-map?page=" + (page + 1)}>{t("Older")}</Link>}</nav>}
      </div>
      {scan.gatewayInventory && <ServiceTopology key={scan.id} scanId={scan.id} inventory={storedGatewayReview(scan.gatewayInventory)}
        coverage={scan.repositoryCoverage} counts={Object.fromEntries(counts.map(row => [row.repositoryId, row._count]))} />}
      <ServiceCoverageTable scanId={scan.id} page={boundedInteger(params.coveragePage ?? null, 1, 100_000)} />
    </>}
  </div>;
}
