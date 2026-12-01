"use client";

import { dateFormatter } from "@/lib/i18n";
import { useI18n } from "@/components/locale-provider";
import Link from "next/link";
import { useState } from "react";

export interface ChartScan {
  id: string;
  repository: string;
  project: { name: string } | null;
  createdAt: string;
  status: string;
  filesScanned: number;
  findingsCount: number;
}

const dateFormat = dateFormatter({ month: "short", day: "numeric" });
const levels = ["critical", "high", "medium", "low"] as const;

export function ScanHistoryPlot({ scans, daily }: { scans: ChartScan[]; daily: Array<{day: string; count: number}> }) {
  const { locale, t } = useI18n();
  const [showDays, setShowDays] = useState(false);
  const [metric, setMetric] = useState<"findingsCount" | "filesScanned">("findingsCount");
  const [hoverId, setHoverId] = useState<string | null>(null);
  const samples = scans.filter(scan => ["partial", "completed"].includes(scan.status) || scan.filesScanned > 0 || scan.findingsCount > 0).toReversed();
  const scanName = (scan: ChartScan) => scan.repository || scan.project?.name || "Scan " + scan.id.slice(-6);
  const largest = Math.max(1, ...samples.map(scan => scan[metric]));
  const step = 10 ** Math.floor(Math.log10(largest));
  const ceiling = Math.ceil(largest / step) * step;
  const selected = samples.find(scan => scan.id === hoverId) ?? samples.at(-1);
  const unit = t(metric === "findingsCount" ? "findings" : "files");
  return <section className="activity-plot" aria-labelledby="activity-heading">
    <header className="plot-header">
      <div><h2 id="activity-heading">{t("Scan activity")}</h2><p>{showDays ? t("Scans recorded each day in UTC") : t(scans.length === 1 ? "Last {count} scan" : "Last {count} scans", { count: scans.length })}</p></div>
      <div className="plot-mode" aria-label={t("Chart measurement")} role="group">
        <button type="button" aria-pressed={!showDays && metric === "findingsCount"} onClick={() => { setShowDays(false); setMetric("findingsCount"); }}>{t("Findings")}</button>
        <button type="button" aria-pressed={!showDays && metric === "filesScanned"} onClick={() => { setShowDays(false); setMetric("filesScanned"); }}>{t("Files")}</button>
        <button type="button" aria-pressed={showDays} onClick={() => setShowDays(true)}>{t("Daily scans")}</button>
      </div>
    </header>
    {showDays ? <DailyActivity days={daily}/> : samples.length && selected ? <>
      <div className="plot-grid">
        <div className="plot-scale" aria-hidden><span>{ceiling.toLocaleString(locale)}</span><span>0</span></div>
        <div className="plot-bars" aria-label={t("{unit} by scan, oldest first", {unit})}>
          {samples.map(scan => {
            const name = scanName(scan);
            const label = [name, dateFormat[locale].format(new Date(scan.createdAt)), scan[metric] + " " + unit, t(scan.status)].join(", ");
            return <Link href={"/scans/" + scan.id} key={scan.id} title={label} aria-label={label}
              data-partial={scan.status === "partial"} data-selected={selected.id === scan.id}
              onMouseEnter={() => setHoverId(scan.id)} onMouseLeave={() => setHoverId(null)}
              onFocus={() => setHoverId(scan.id)} onBlur={() => setHoverId(null)}>
              <span style={{ height: (100 * scan[metric] / ceiling) + "%" }} />
            </Link>;
          })}
        </div>
      </div>
      <div className="plot-dates"><span>{scanName(samples[0])}</span>{samples.length > 1 && <span>{scanName(samples.at(-1)!)}</span>}</div>
      <div className="plot-readout"><span>{scanName(selected)}</span><strong>{selected[metric].toLocaleString(locale)} {unit}</strong><span>{t(selected.status)}</span><time dateTime={selected.createdAt}>{dateFormat[locale].format(new Date(selected.createdAt))}</time></div>
    </> : <p className="plot-empty">{t("Waiting for a scan with recorded results.")}</p>}
  </section>;
}

function DailyActivity({days}: {days: Array<{day: string; count: number}>}) {
  const { t } = useI18n();
  const max = Math.max(1, ...days.map(item => item.count));
  return <div className="daily-activity"><ol aria-label={t("Daily scans over seven UTC days")}>
    {days.map(({day,count}) => <li key={day}><span>{count}</span><div aria-hidden><i style={{height: (count * 100 / max) + "%"}} /></div><time dateTime={day}>{day.slice(5)}</time></li>)}
  </ol></div>;
}

export function RiskDistribution({ severities, projectId }: { severities: Record<string, number>; projectId: string }) {
  const { locale, t } = useI18n();
  const values = Object.entries(severities).filter(([level, count]) => count > 0 && !levels.some(item => item === level));
  const rows = [...levels.map(level => [level, severities[level] ?? 0] as const), ...values];
  const total = rows.reduce((sum, [, count]) => sum + count, 0);
  let offset = 0;
  const bands = rows.map(([level, count]) => {
    const size = total ? count / total * 100 : 0;
    const start = offset;
    offset += size;
    return { level, count, size, start, color: levels.some(item => item === level) ? "var(--severity-" + level + ")" : "var(--muted-foreground)" };
  });
  return <section className="risk-distribution" aria-labelledby="risk-title">
    <header className="plot-header"><div><h2 id="risk-title">{t("Finding severity")}</h2><p>{t("Current findings")}</p></div></header>
    <div className="risk-body">
      <div className="risk-dial" aria-hidden="true">
        <svg viewBox="0 0 120 120" fill="none">
          <circle cx="60" cy="60" r="48" stroke="var(--border)" strokeWidth="11" />
          {bands.filter(band => band.count > 0).map(({level,size,start,color}) =>
            <circle key={level} cx="60" cy="60" r="48" stroke={color} strokeWidth="11" pathLength="100"
              strokeDasharray={size + " " + (100 - size)} strokeDashoffset={-start} transform="rotate(-90 60 60)" />)}
        </svg><strong>{total.toLocaleString(locale)}</strong>
      </div>
      <ul>{bands.map(({level,count,color}) => <li key={level}><Link href={"/findings?severity=" + encodeURIComponent(level) + (projectId ? "&projectId=" + encodeURIComponent(projectId) : "")}>
        <i aria-hidden style={{backgroundColor:color}} /><span>{levels.some(item => item === level) ? t(level) : level}</span><b>{count.toLocaleString(locale)}</b>
      </Link></li>)}</ul>
    </div>
  </section>;
}
