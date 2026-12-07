"use client";

import { useState, type CSSProperties } from "react";
import Link from "next/link";
import { ArrowUpRight, CircleAlert } from "lucide-react";
import { useI18n } from "@/components/locale-provider";
import { dateFormatter } from "@/lib/i18n";
import styles from "./overview-charts.module.css";

export interface ChartScan {
  id: string;
  repository: string;
  project: { name: string } | null;
  createdAt: string;
  status: string;
  filesScanned: number;
  findingsCount: number;
}

export function scanHasResults(scan: ChartScan) {
  return ["partial", "completed"].includes(scan.status) || scan.filesScanned > 0 || scan.findingsCount > 0;
}

type Metric = "findingsCount" | "filesScanned" | "daily";
type DayCount = { day: string; count: number };
type Column = { id: string; label: string; count: number; description: string; incomplete?: boolean; scan?: ChartScan };
const measures = [
  ["findingsCount", "Findings"], ["filesScanned", "Files"], ["daily", "Daily scans"],
] as const;
const shortDate = dateFormatter({ month: "short", day: "numeric", timeZone: "UTC" });
const scanDate = dateFormatter({ month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
const levels = ["critical", "high", "medium", "low"] as const;

function valueAxis(largest: number) {
  const target = Math.max(1, largest / 4);
  const magnitude = 10 ** Math.floor(Math.log10(target));
  const interval = [1, 2, 5, 10].find(step => step * magnitude >= target) ?? 10;
  const step = interval * magnitude;
  const divisions = Math.max(1, Math.ceil(largest / step));
  return Array.from({ length: divisions + 1 }, (_, i) => (divisions - i) * step);
}

export function ScanHistoryPlot({ scans, daily }: { scans: ChartScan[]; daily: DayCount[] }) {
  const { locale, t } = useI18n();
  const [metric, setMetric] = useState<Metric>("findingsCount");
  const [inspected, setInspected] = useState<string | null>(null);
  const [hovered, setHovered] = useState<string | null>(null);
  const isDaily = metric === "daily";
  const unit = t(isDaily ? "Scans" : metric === "filesScanned" ? "files" : "findings");
  const columns: Column[] = isDaily
    ? daily.map(({ day, count }) => {
      const label = shortDate[locale].format(new Date(day));
      return { id: day, count, label, description: [label, count.toLocaleString(locale) + " " + unit].join(", ") };
    })
    : scans.filter(scanHasResults).reverse().map(scan => {
      const name = scan.repository || scan.project?.name || t("Scan") + " " + scan.id.slice(-8);
      const count = scan[metric];
      return {
        id: scan.id, scan, count, incomplete: ["partial", "failed"].includes(scan.status), label: name.split("/").filter(Boolean).at(-1) || name,
        description: [name, count.toLocaleString(locale) + " " + unit, t(scan.status), scanDate[locale].format(new Date(scan.createdAt))].join(", "),
      };
    });
  const selected = columns.find(item => item.id === hovered)
    ?? columns.find(item => item.id === inspected) ?? columns.at(-1);
  const ticks = valueAxis(Math.max(0, ...columns.map(item => item.count)));
  const fullName = selected?.scan?.repository || selected?.scan?.project?.name || selected?.label;
  const title = isDaily ? t("Daily scans over seven UTC days") : t("{unit} by scan, oldest first", { unit });

  return <section className={styles.activity} aria-labelledby="activity-heading">
    <header className={styles.chartHeader}>
      <div>
        <h2 id="activity-heading">{t("Scan activity")}</h2>
        <p>{isDaily ? t("Scans recorded each day in UTC") : t(scans.length === 1 ? "Last {count} scan" : "Last {count} scans", { count: scans.length })}</p>
      </div>
      <div className={styles.switcher} role="group" aria-label={t("Chart measurement")}>
        {measures.map(([value, label]) => <button type="button" key={value} aria-pressed={value === metric}
          onClick={() => { setMetric(value); setHovered(null); }}>{t(label)}</button>)}
      </div>
    </header>
    {selected ? <>
      <div className={styles.plotScroll}>
        <div className={styles.plot} style={{ "--columns": columns.length } as CSSProperties}>
          <div className={styles.grid} aria-hidden="true">
            {ticks.map(tick => <div key={tick} className={styles.tick} style={{ bottom: (100 * tick / ticks[0]) + "%" }}>
              <span>{tick.toLocaleString(locale)}</span>
            </div>)}
          </div>
          <div className={styles.columns} role="group" aria-label={title}>
            {columns.map(column => <button type="button" key={column.id} title={column.description} aria-label={column.description}
              aria-pressed={column.id === selected.id} className={styles.column}
              data-incomplete={column.incomplete}
              style={{ "--height": (column.count * 100 / ticks[0]) + "%" } as CSSProperties}
              onMouseEnter={() => setHovered(column.id)} onMouseLeave={() => setHovered(null)}
              onFocus={() => { setHovered(null); setInspected(column.id); }} onClick={() => { setHovered(null); setInspected(column.id); }}>
              <span aria-hidden="true" className={styles.bar}><span>
                {column.incomplete && <CircleAlert size={10} />}
                {column.count.toLocaleString(locale)}
              </span></span>
              <span aria-hidden="true" className={styles.columnLabel}>{column.label}</span>
            </button>)}
          </div>
        </div>
      </div>
      <div className={styles.readout}>
        <div><strong>{fullName}</strong><span>{selected.count.toLocaleString(locale)} {unit}</span>
          {selected.scan && <><span className={styles.status}>{t(selected.scan.status)}</span>
            <time dateTime={selected.scan.createdAt}>{scanDate[locale].format(new Date(selected.scan.createdAt))}</time></>}
        </div>
        {selected.scan && <Link href={"/scans/" + selected.scan.id}>{t("Open scan")}<ArrowUpRight size={13} aria-hidden /></Link>}
      </div>
    </> : <p className={styles.empty}>{t("Waiting for a scan with recorded results.")}</p>}
  </section>;
}

export function RiskDistribution({ severities, projectId }: { severities: Record<string, number>; projectId: string }) {
  const { locale, t } = useI18n();
  const knownLevels: readonly string[] = levels;
  const additional = Object.keys(severities).filter(level => !knownLevels.includes(level) && severities[level] > 0);
  const rows = [...levels, ...additional].map(level => ({
    level,
    count: severities[level] || 0,
    color: knownLevels.includes(level) ? "var(--severity-" + level + ")" : "var(--muted-foreground)",
  }));
  const total = rows.reduce((sum, row) => sum + row.count, 0);
  const percent = new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 });
  let previous = 0;
  const visible = rows.filter(row => row.count > 0);
  const arcs = visible.map(row => {
    const start = previous;
    previous += row.count / total * 100;
    return row.color + " " + start + "% " + previous + "%";
  });

  return <section className={styles.risk} aria-labelledby="risk-title">
    <h2 id="risk-title">{t("Finding severity")}</h2>
    <div className={styles.riskTotal} style={{ background: arcs.length > 1 ? "conic-gradient(" + arcs.join(",") + ")" : visible[0]?.color }}>
      <p><strong>{total.toLocaleString(locale)}</strong><span>{t("Current findings")}</span></p>
    </div>
    <ul className={styles.severities}>
      {rows.map(({ level, count, color }) => <li key={level}>
        <Link href={"/findings?severity=" + encodeURIComponent(level) + (projectId ? "&projectId=" + encodeURIComponent(projectId) : "")}>
          <i aria-hidden="true" style={{ backgroundColor: color }} /><span>{knownLevels.includes(level) ? t(level) : level}</span>
          <small>{percent.format(total ? count / total : 0)}</small><strong>{count.toLocaleString(locale)}</strong>
        </Link>
      </li>)}
    </ul>
  </section>;
}
