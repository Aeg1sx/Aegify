"use client";

import { StyledSelect } from "@/components/ui/styled-select";
import { useI18n } from "@/components/locale-provider";
import Link from "next/link";
import { GatewayRouteCoordinates } from "@/components/gateway-route-coordinates";
import { useId, useMemo, useRef, useState } from "react";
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
  const [declarationIndex, setDeclarationIndex] = useState(0);
  const evidencePage = Math.floor(declarationIndex / evidenceSize);
  const routeDetail = useRef<HTMLElement>(null);
  const markerId = useId().replace(/:/g, "");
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
  const inspect = (id: string | null) => { setChoice(id === null ? {kind:"unknown",id:""} : {kind:"owner",id}); setDeclarationIndex(0); };
  function openDeclaration(index: number) {
    setDeclarationIndex(index);
    const bounds = routeDetail.current?.getBoundingClientRect();
    if (bounds && (bounds.bottom < 0 || bounds.top > window.innerHeight)) {
      routeDetail.current?.focus({ preventScroll: true });
      routeDetail.current?.scrollIntoView({ block: "center" });
    }
  }
  const graphFiles = model.active.filter(file => owners.some(owner => model.connections.get(file)?.has(owner)));
  const visibleFiles = graphFiles.slice(0, 4);
  const declaration = rows[declarationIndex];
  const height = Math.max(145, 60 * Math.max(visibleFiles.length, owners.length));
  const ordinate = (index: number, count: number) => count === 1 ? height / 2 : 32 + index * (height - 64) / (count - 1);
  const changeConfig = (next: string) => { setConfig(next); setPage(0); setDeclarationIndex(0); setChoice(null); };
  if (!inventory) return <p role="status">{t("Gateway inventory is unavailable for this scan.")}</p>;
  return <>
    <div className={styles.mapLayout}>
      <section className={styles.mapPanel} aria-labelledby="topology-title">
        <header className={styles.mapHead}><div><Network aria-hidden size={18}/><h2 id="topology-title">{t("Gateway topology")}</h2></div>
          <label htmlFor={"configuration-" + markerId}>{t("Configuration")} <StyledSelect id={"configuration-" + markerId} aria-label={t("Configuration")} value={config} onChange={e => changeConfig(e.target.value)}>
            <option value="all">{t("All configurations ({count})", { count: model.all.length })}</option>
            {model.all.map((f,i) => <option key={i} value={i}>{f.repositoryId} / {f.path}</option>)}
          </StyledSelect></label></header>
        {owners.length ? <>
          <div className={styles.canvas}>
            <div className={styles.columns}><span>{t("Configurations")}</span><span>{t("Upstream repositories / route count")}</span></div>
            <svg viewBox={'0 0 700 ' + height} role="group" aria-label={t("Confirmed gateway to repository connections")}>
              <defs>{["idle", "selected"].map(state => <marker id={markerId + state} key={state} markerWidth="6" markerHeight="8" refX="5.5" refY="4" orient="auto" markerUnits="userSpaceOnUse">
                <path d="M 0.5 0.5 L 5 4 L 0.5 7.5" className={state === "selected" ? styles.activeArrow : styles.arrow} />
              </marker>)}</defs>
              {visibleFiles.flatMap((file, fi) => owners.map((owner, oi) => {
                if (!model.connections.get(file)?.has(owner)) return null;
                const y1 = ordinate(fi,visibleFiles.length), y2 = ordinate(oi,owners.length);
                return <path key={fi + "/" + oi} className={owner === selected ? styles.activeEdge : styles.edge}
                  markerEnd={`url(#${markerId}${owner === selected ? "selected" : "idle"})`}
                  d={`M 216 ${y1} C 299 ${y1}, 340 ${y2}, 432 ${y2}`}><title>{file.path + " → " + owner}</title></path>;
              }))}
              {visibleFiles.map((f,i) => <g key={i} transform={"translate(14 "+ordinate(i,visibleFiles.length)+")"}>
                <rect x="0" y="-22" width="201" height="44" rx="4" className={styles.gatewayBox}/>
                <Network x="10" y="-9" width="18" height="18" className={styles.gatewayGlyph}/>
                <text x="37" y="-1" className={styles.nodeTitle}>{short(f.repositoryId || classify(f), 22)}</text>
                <text x="37" y="13" className={styles.nodeMeta}>{classify(f)} / {short(basename(f.path),20)}</text>
                <title>{f.repositoryId + " / " + f.path}</title>
              </g>)}
              {owners.map((owner,i) => <g key={owner} transform={"translate(434 "+ordinate(i,owners.length)+")"}
                role="button" tabIndex={0} aria-label={t("Inspect {repository}", { repository: owner })} aria-pressed={selected === owner}
                className={styles.repoNode} onClick={() => inspect(owner)} onKeyDown={e => { if(e.key === "Enter" || e.key === " ") { e.preventDefault(); inspect(owner); } }}>
                <rect x="0" y="-20" width="252" height="40" rx="4" />
                <FolderGit2 x="11" y="-8" width="16" height="16" />
                <text x="38" y="4" className={styles.nodeTitle}>{short(owner,23)}</text>
                <text x="240" y="4" textAnchor="end" className={styles.nodeMeta}>{model.byOwner.get(owner)!.length}</text>
                <title>{owner + " — " + t("{count} route declarations", {count: model.byOwner.get(owner)!.length})}</title>
              </g>)}
            </svg>
            {graphFiles.length > visibleFiles.length && <p>{t("{shown} of {total} matching configurations shown. Choose a configuration to inspect the others.", {shown: visibleFiles.length, total: graphFiles.length})}</p>}
          </div>
          <div className={styles.mobileOwners} aria-label={t("Upstream repositories")}>
            <div className={styles.mobileLabels} aria-hidden><span>{t("Upstream repositories")}</span><span>{t("Routes")}</span></div>
            {owners.map(owner => {
            const sources = graphFiles.filter(file => model.connections.get(file)?.has(owner));
            return <button type="button" key={owner} aria-pressed={selected === owner} onClick={() => inspect(owner)}>
              <FolderGit2 aria-hidden size={17}/><span><strong>{owner}</strong><small>{sources.slice(0, 4).map(file => file.path).join(" · ")}{sources.length > 4 && ` +${sources.length - 4}`}</small></span>
              <b>{model.byOwner.get(owner)!.length}</b><span className="sr-only">{t("Route declarations")}</span>
            </button>;
          })}</div>
        </> : <div className={styles.noEdges}><Route aria-hidden/><p>{t("No confirmed upstream connections in this selection.")}</p></div>}
        <footer className={styles.mapFoot}><span>{t(model.owners.length === 1 ? "{count} upstream repository" : "{count} upstream repositories", {count: model.owners.length})}</span>
          {model.unknown.length > 0 && <button type="button" aria-pressed={choice?.kind === "unknown" || !owners.length} onClick={() => inspect(null)}>{t(model.unknown.length === 1 ? "{count} route needs ownership review" : "{count} routes need ownership review", {count: model.unknown.length})}</button>}
          <MapPager page={page} size={pageSize} total={model.owners.length} label={t("repositories")} onChange={n => {setPage(n);setChoice(null);setDeclarationIndex(0);}}/>
        </footer>
        {declaration && <section id="selected-route-detail" ref={routeDetail} tabIndex={-1} className={styles.routeDetail} aria-label={t("Selected route")}>
          <header><Route size={17} aria-hidden /><h3>{declaration.route.name || t("Unnamed route")}</h3>
            <span>{t("Declared route")}</span></header>
          <GatewayRouteCoordinates route={declaration.route} flow />
          <p><FileCode2 size={14} aria-hidden /><code>{declaration.file.repositoryId} / {declaration.file.path}:{declaration.route.line}</code></p>
        </section>}
      </section>
      <aside className={styles.inspector} aria-label={t("Selection details")}>
        <header><FolderGit2 aria-hidden size={20}/><h2>{selected || t("Unassigned routes")}</h2></header>
        {selected && <><dl className={styles.stats}><div><dt>{t("Scan findings")}</dt><dd>{Object.hasOwn(counts, selected) ? counts[selected] : stats && stats.analyzedFiles > 0 && !stats.discoveryErrors ? 0 : "—"}</dd></div>
          <div><dt>{t("Files analyzed")}</dt><dd>{stats?.analyzedFiles ?? "—"}</dd></div></dl>
          {Boolean(stats?.discoveryErrors) && <p>{t("{count} discovery errors", {count: stats?.discoveryErrors ?? 0})}</p>}
          <Link className={styles.findingsLink} href={scanFindingsHref(scanId, selected)}>{t("Review findings")} <ArrowUpRight aria-hidden size={15}/></Link></>}
        <h3><Route size={15} aria-hidden/>{t("Route declarations")} <span>{rows.length}</span></h3>
        <ul className={styles.declarations}>{rows.slice(evidencePage * evidenceSize,(evidencePage+1)*evidenceSize).map(({file,route},i) => {
          const index = evidencePage * evidenceSize + i;
          return <li key={index}><button type="button" aria-pressed={declarationIndex === index} aria-controls="selected-route-detail" onClick={() => openDeclaration(index)}>
            <span><strong>{route.name || t("Unnamed route")}</strong><code>{file.repositoryId} / {file.path}:{route.line}</code>
              {route.status !== "resolved" && <small>{route.status === "ambiguous" ? t("{count} candidate owners", {count: route.owners.length}) : t("Owner unresolved")}</small>}</span>
            <ChevronRight aria-hidden size={14} /></button></li>;
        })}</ul>
        <MapPager page={evidencePage} size={evidenceSize} total={rows.length} label={t("declarations")} onChange={n => setDeclarationIndex(n * evidenceSize)}/>
        <Link className={styles.textLink} href={"/scans/" + scanId + "#gateway-inventory"}><FileCode2 size={14} aria-hidden/> {t("Inspect inventory")}</Link>
      </aside>
    </div>
    {(inventory.inputStatus === "partial" || inventory.omittedFiles > 0 || inventory.omittedRoutes > 0) && <p className={styles.coverageNotice}>{t("Partial gateway inventory. {files} omitted files and {routes} omitted routes.", {files: inventory.omittedFiles, routes: inventory.omittedRoutes})}</p>}
  </>;
}
