"use client";

import { useI18n } from "@/components/locale-provider";
import Link from "next/link";
import { GatewayRouteCoordinates } from "@/components/gateway-route-coordinates";
import { useMemo, useState } from "react";
import { ArrowUpRight, ChevronLeft, ChevronRight, FileCode2, FolderGit2, Network, Route } from "lucide-react";
import type { GatewayFileReview, GatewayReview, GatewayRouteReview } from "@/lib/gateway-inventory";
import { scanFindingsHref } from "@/lib/finding-view";
import styles from "@/app/service-map/topology.module.css";

interface Coverage { repositoryId: string; analyzedFiles: number; discoveryErrors: number }
interface Props { scanId: string; inventory: GatewayReview | null; coverage: Coverage[]; counts: Record<string, number> }
interface Declaration { file: GatewayFileReview; route: GatewayRouteReview }
const pageSize = 5;
const evidenceSize = 5;
const basename = (path: string) => path.split("/").at(-1) || path;
const short = (value: string, size: number) => value.length <= size ? value : value.slice(0, size - 1) + "…";

function classify(file: GatewayFileReview) {
  const schema = file.routes[0]?.schema;
  return schema?.startsWith("kong.") ? "Kong" : schema?.startsWith("spring.") ? "Spring" : "Gateway";
}

function MapPager({ page, total, size, onChange, label }: {page: number; total: number; size: number; onChange: (n: number) => void; label: string}) {
  const { t } = useI18n();
  if (total <= size) return null;
  const pages = Math.ceil(total / size);
  return <nav className={styles.pager} aria-label={label}>
    <button type="button" aria-label={t("Previous {group}", {group: label})} onClick={() => onChange(page - 1)} disabled={!page}><ChevronLeft size={15}/></button>
    <span>{page + 1} / {pages}</span>
    <button type="button" aria-label={t("Next {group}", {group: label})} onClick={() => onChange(page + 1)} disabled={page + 1 >= pages}><ChevronRight size={15}/></button>
  </nav>;
}

export function ServiceTopology({ scanId, inventory, coverage, counts }: Props) {
  const { t } = useI18n();
  const [config, setConfig] = useState("all");
  const [page, setPage] = useState(0);
  const [evidencePage, setEvidencePage] = useState(0);
  const [choice, setChoice] = useState<{kind: "owner" | "unknown"; id: string} | null>(null);
  const model = useMemo(() => {
    const all = inventory?.files ?? [];
    const active = config === "all" ? all : all.slice(Number(config), Number(config) + 1);
    const byOwner = new Map<string, Declaration[]>();
    const connections = new Map<GatewayFileReview, Set<string>>();
    const unknown: Declaration[] = [];
    for (const file of active) {
      const targets = new Set<string>();
      connections.set(file, targets);
      for (const route of file.routes) {
        if (route.status !== "resolved" || route.owners.length !== 1) { unknown.push({file, route}); continue; }
        const owner = route.owners[0];
        targets.add(owner);
        if (!byOwner.has(owner)) byOwner.set(owner, []);
        byOwner.get(owner)!.push({file, route});
      }
    }
    const owners = [...byOwner.keys()].sort((a,b) => (byOwner.get(b)!.length - byOwner.get(a)!.length) || a.localeCompare(b));
    return { all, active, byOwner, owners, unknown, connections };
  }, [inventory, config]);
  const owners = model.owners.slice(page * pageSize, (page + 1) * pageSize);
  const selected = choice?.kind === "unknown" ? null : choice?.id || owners[0] || null;
  const rows = selected ? model.byOwner.get(selected) ?? [] : model.unknown;
  const stats = coverage.find(item => item.repositoryId === selected);
  const inspect = (id: string | null) => { setChoice(id === null ? {kind:"unknown",id:""} : {kind:"owner",id}); setEvidencePage(0); };
  const graphFiles = model.active.filter(file => owners.some(owner => model.connections.get(file)?.has(owner)));
  const visibleFiles = graphFiles.slice(0, 4);
  const height = 318;
  const ordinate = (index: number, count: number) => count === 1 ? height / 2 : 49 + index * (height - 98) / (count - 1);
  const changeConfig = (next: string) => { setConfig(next); setPage(0); setEvidencePage(0); setChoice(null); };
  if (!inventory) return <p role="status">{t("Gateway inventory is unavailable for this scan.")}</p>;
  return <>
    <div className={styles.mapLayout}>
      <section className={styles.mapPanel} aria-labelledby="topology-title">
        <header className={styles.mapHead}><div><Network aria-hidden size={18}/><h2 id="topology-title">{t("Gateway topology")}</h2></div>
          <label>{t("Configuration")} <select value={config} onChange={e => changeConfig(e.target.value)}>
            <option value="all">{t("All configurations ({count})", { count: model.all.length })}</option>
            {model.all.map((f,i) => <option key={i} value={i}>{f.repositoryId} / {f.path}</option>)}
          </select></label></header>
        {owners.length ? <>
          <div className={styles.canvas}>
            <div className={styles.columns}><span>{t("Configurations")}</span><span>{t("Upstream repositories / route count")}</span></div>
            <svg viewBox={'0 0 700 ' + height} role="group" aria-label={t("Confirmed gateway to repository connections")}>
              {visibleFiles.flatMap((file, fi) => owners.map((owner, oi) => {
                if (!model.connections.get(file)?.has(owner)) return null;
                const y1 = ordinate(fi,visibleFiles.length), y2 = ordinate(oi,owners.length);
                return <path key={fi + "/" + oi} className={owner === selected ? styles.activeEdge : styles.edge}
                  d={`M 180 ${y1} C 296 ${y1}, 319 ${y2}, 445 ${y2}`}><title>{file.path + " → " + owner}</title></path>;
              }))}
              {visibleFiles.map((f,i) => <g key={i} transform={"translate(14 "+ordinate(i,visibleFiles.length)+")"}>
                <rect x="0" y="-22" width="166" height="44" rx="6" className={styles.gatewayBox}/>
                <Network x="10" y="-9" width="18" height="18" className={styles.gatewayGlyph}/>
                <text x="37" y="-1" className={styles.nodeTitle}>{short(f.repositoryId,19)}</text>
                <text x="37" y="13" className={styles.nodeMeta}>{classify(f)} / {short(basename(f.path),11)}</text>
                <title>{f.repositoryId + " / " + f.path}</title>
              </g>)}
              {owners.map((owner,i) => <g key={owner} transform={"translate(445 "+ordinate(i,owners.length)+")"}
                role="button" tabIndex={0} aria-label={t("Inspect {repository}", { repository: owner })} aria-pressed={selected === owner}
                className={styles.repoNode} onClick={() => inspect(owner)} onKeyDown={e => { if(e.key === "Enter" || e.key === " ") { e.preventDefault(); inspect(owner); } }}>
                <rect x="0" y="-20" width="233" height="40" rx="6" />
                <FolderGit2 x="11" y="-8" width="16" height="16" />
                <text x="38" y="4" className={styles.nodeTitle}>{short(owner,21)}</text>
                <text x="221" y="4" textAnchor="end" className={styles.nodeMeta}>{model.byOwner.get(owner)!.length}</text>
                <title>{owner + " — " + t("{count} route declarations", {count: model.byOwner.get(owner)!.length})}</title>
              </g>)}
            </svg>
            {graphFiles.length > visibleFiles.length && <p>{t("{shown} of {total} matching configurations shown. Choose a configuration to inspect the others.", {shown: visibleFiles.length, total: graphFiles.length})}</p>}
          </div>
          <div className={styles.mobileOwners} aria-label={t("Upstream repositories")}>{owners.map(owner =>
            <button type="button" key={owner} aria-pressed={selected === owner} onClick={() => inspect(owner)}>
              <FolderGit2 size={16}/><span>{owner}</span><small>{t("{count} routes", { count: model.byOwner.get(owner)!.length })}</small></button>)}</div>
        </> : <div className={styles.noEdges}><Route aria-hidden/><p>{t("No confirmed upstream connections in this selection.")}</p></div>}
        <footer className={styles.mapFoot}><span>{t(model.owners.length === 1 ? "{count} upstream repository" : "{count} upstream repositories", {count: model.owners.length})}</span>
          {model.unknown.length > 0 && <button type="button" aria-pressed={choice?.kind === "unknown" || !owners.length} onClick={() => inspect(null)}>{t(model.unknown.length === 1 ? "{count} route needs ownership review" : "{count} routes need ownership review", {count: model.unknown.length})}</button>}
          <MapPager page={page} size={pageSize} total={model.owners.length} label={t("repositories")} onChange={n => {setPage(n);setChoice(null);setEvidencePage(0);}}/>
        </footer>
      </section>
      <aside className={styles.inspector} aria-label={t("Selection details")}>
        <header><span>{selected ? t("Selected repository") : t("Route ownership review")}</span><h2>{selected || t("Unassigned routes")}</h2></header>
        {selected && <><dl className={styles.stats}><div><dt>{t("Scan findings")}</dt><dd>{Object.hasOwn(counts, selected) ? counts[selected] : 0}</dd></div>
          <div><dt>{t("Files analyzed")}</dt><dd>{stats?.analyzedFiles ?? "—"}</dd></div></dl>
          {Boolean(stats?.discoveryErrors) && <p>{t("{count} discovery errors", {count: stats?.discoveryErrors ?? 0})}</p>}
          <Link className={styles.findingsLink} href={scanFindingsHref(scanId, selected)}>{t("Review findings")} <ArrowUpRight aria-hidden size={15}/></Link></>}
        <h3><Route size={15} aria-hidden/>{t("Route declarations")} <span>{rows.length}</span></h3>
        <ul>{rows.slice(evidencePage * evidenceSize,(evidencePage+1)*evidenceSize).map(({file,route},i) => <li key={i}>
          <strong>{route.name || t("Unnamed route")}</strong><code>{file.repositoryId} / {file.path}:{route.line}</code>
          <GatewayRouteCoordinates route={route} />
          {route.status !== "resolved" && <small>{route.status === "ambiguous" ? t("{count} candidate owners", {count: route.owners.length}) : t("Owner unresolved")}</small>}</li>)}</ul>
        <MapPager page={evidencePage} size={evidenceSize} total={rows.length} label={t("declarations")} onChange={setEvidencePage}/>
        <Link className={styles.textLink} href={"/scans/" + scanId + "#gateway-inventory"}><FileCode2 size={14} aria-hidden/> {t("Inspect inventory")}</Link>
      </aside>
    </div>
    {(inventory.inputStatus === "partial" || inventory.omittedFiles > 0 || inventory.omittedRoutes > 0) && <p className={styles.coverageNotice}>{t("Partial gateway inventory. {files} omitted files and {routes} omitted routes.", {files: inventory.omittedFiles, routes: inventory.omittedRoutes})}</p>}
  </>;
}
