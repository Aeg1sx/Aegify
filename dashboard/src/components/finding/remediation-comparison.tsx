"use client";

import { useI18n } from "@/components/locale-provider";
import { useMemo, useState } from "react";
import { GitCompareArrows } from "lucide-react";
import { ReviewWorkspace } from "@/components/code-review/review-workspace";
import { excerptFromRows } from "@/lib/code-review";
import { CodeHighlight } from "@/components/code-highlight";
import { remediationDiff } from "@/lib/remediation-diff";
import styles from "./remediation-comparison.module.css";

const views = ["Changes", "Original", "Proposed"] as const;
const lineLabels = { add: "Added", remove: "Removed", context: "Unchanged" };
const lineMarkers = { add: "+", remove: "−", context: " " };

export function RemediationComparison({ original, proposed, language, filePath }: {
  filePath: string;
  original: string; proposed: string; language?: string;
}) {
  const { t } = useI18n();
  const rows = useMemo(() => original ? remediationDiff(original, proposed) : null, [original, proposed]);
  const [selected, setSelected] = useState<typeof views[number]>("Changes");
  const view = selected === "Changes" && !rows ? "Proposed" : selected;
  const available = views.filter((item) => item === "Proposed" || (item === "Changes" ? rows : original));
  const additions = rows?.filter(row => row.kind === "add").length ?? 0;
  const removals = rows?.filter(row => row.kind === "remove").length ?? 0;

  const [reviewing, setReviewing] = useState(false);
  const input = useMemo(() => {
    if (!rows || !(additions || removals)) return null;
    try { return excerptFromRows(filePath, rows); }
    catch { return null; }
  }, [filePath, rows, additions, removals]);

  return <section className={styles.comparison} aria-label={t("Suggested code change")}>
    <header className={styles.head}><h5><GitCompareArrows aria-hidden />{t("Suggested code change")}</h5>
      {available.length > 1 && <div role="group" aria-label={t("Code comparison view")} className={styles.switcher}>
        {available.map(item => <button key={item} type="button" aria-pressed={view === item} onClick={() => setSelected(item)}>{t(item)}</button>)}
      </div>}
    </header>
    {view === "Changes" && rows ? additions || removals ? <div className={styles.patch}>
      <p className={styles.summary}>{t("{added} added, {removed} removed", { added: additions, removed: removals })}</p>
      <div tabIndex={0} role="region" aria-label={t("Line changes between excerpts")} className={styles.scroll}>
        <table>
          <caption className="sr-only">{t("Line numbers relative to the original and proposed excerpts")}</caption>
          <thead><tr><th scope="col" aria-label={t("Original line")}><span className={styles.fullLabel}>{t("Original")}</span><span className={styles.shortLabel}>{t("Old")}</span></th>
            <th scope="col" aria-label={t("Proposed line")}><span className={styles.fullLabel}>{t("Proposed")}</span><span className={styles.shortLabel}>{t("New")}</span></th>
            <th scope="col"><span className="sr-only">{t("Change")}</span></th><th scope="col">{t("Code")}</th></tr></thead>
          <tbody>{rows.map((row, index) => <tr key={index} data-change={row.kind}>
            <td>{row.original}</td><td>{row.proposed}</td>
            <td className={styles.marker}><span aria-hidden>{lineMarkers[row.kind]}</span><span className="sr-only">{t(lineLabels[row.kind])}</span></td>
            <td className={styles.line}>{row.text || " "}</td>
          </tr>)}</tbody>
        </table>
      </div>
    </div> : <p className={styles.message}>{t("The proposed excerpt matches the original.")}</p>
      : <><CodeHighlight code={view === "Original" ? original : proposed} language={language} lineStart={null} label={t(view === "Original" ? "Original excerpt" : "Proposed excerpt")} />
        {original && !rows && <p className={styles.message}>{t("Large excerpts are available in the Original and Proposed views.")}</p>}</>}
    {input && <details className="mt-3" onToggle={e => { if (e.currentTarget.open) setReviewing(true); }}>
      <summary className="cursor-pointer py-2 text-sm font-medium text-primary">{t("Review this change")}</summary>
      {reviewing && <ReviewWorkspace key={JSON.stringify([filePath, original, proposed])} files={[input]} />}
    </details>}
  </section>;
}
