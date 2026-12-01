"use client";

import { useI18n } from "@/components/locale-provider";
import { useRef, type KeyboardEvent } from "react";
import { ArrowDownToLine, ArrowRight, ArrowUpFromLine, CornerDownRight } from "lucide-react";
import { describeFlowMessage, type EvidenceStep } from "@/lib/code-evidence";
import styles from "./flow-path.module.css";

interface Props {
  steps: EvidenceStep[];
  selected: number;
  rowPrefix: string;
  onSelect: (index: number) => void;
  onInspect: (index: number) => void;
}

function visibleIndices(count: number, selected: number): number[] {
  if (count <= 6) return Array.from({ length: count }, (_, index) => index);
  const middle = Math.min(Math.max(2, selected), count - 3);
  return [0, middle - 1, middle, middle + 1, count - 1];
}

export function FlowPath({ steps, selected, rowPrefix, onSelect, onInspect }: Props) {
  const { t } = useI18n();
  const path = useRef<HTMLOListElement>(null);
  if (!steps.length) return null;
  const visible = visibleIndices(steps.length, selected);
  const files = new Set(steps.map((step) => step.file).filter(Boolean));
  const names = new Map<string, number>();
  for (const file of files) {
    const name = file.split(/[\\/]/).at(-1) || file;
    names.set(name, (names.get(name) ?? 0) + 1);
  }

  function selectInDiagram(next: number) {
    onSelect(next);
    requestAnimationFrame(() => path.current?.querySelector<HTMLButtonElement>(`[data-step-index="${next}"]`)?.focus());
  }
  function move(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const dest: Record<string, number> = {
      ArrowLeft: index - 1, ArrowRight: index + 1, ArrowUp: index - 1, ArrowDown: index + 1, Home: 0, End: steps.length - 1,
    };
    if (!Object.hasOwn(dest, event.key)) return;
    event.preventDefault();
    selectInDiagram(Math.min(Math.max(0, dest[event.key]), steps.length - 1));
  }

  return <div className={styles.path}>
    <div className={styles.summary}>
      <span>{t(steps.length === 1 ? "{count} step" : "{count} steps", { count: steps.length })}{files.size > 0 && " · " + t(files.size === 1 ? "{count} file" : "{count} files", {count: files.size})}</span>
      {steps.length > visible.length && <span>{t("{count} steps shown in diagram", {count: visible.length})}</span>}
    </div>
    <ol ref={path} aria-label={t("Recorded flow path")} className={styles.track}>
      {visible.flatMap((index, position) => {
        const previous = visible[position - 1] ?? -1;
        const skipped = index - previous - 1;
        const step = steps[index];
        const label = describeFlowMessage(step.message).label || "Recorded step";
        const basename = step.file.split(/[\\/]/).at(-1) || t("Unknown file");
        const file = (names.get(basename) ?? 0) > 1 ? step.file : basename;
        const Icon = label === "Source" ? ArrowUpFromLine : label === "Sink" ? ArrowDownToLine : CornerDownRight;
        return [
          skipped > 0 && <li className={styles.gap} key={"gap-" + previous}>
            <button type="button" aria-label={t(skipped === 1 ? "Show step {index} of {count} omitted step" : "Show step {index} of {count} omitted steps", {index: previous + 2, count: skipped})}
              title={t("Show omitted steps")} onClick={() => selectInDiagram(previous + 1)}>+{t(skipped === 1 ? "{count} step" : "{count} steps", {count: skipped})}</button>
          </li>,
          <li key={index} className={styles.step}>
            {position > 0 && !skipped && <ArrowRight aria-hidden className={styles.connector} />}
            <button type="button" data-step-index={index} aria-pressed={selected === index} aria-controls={rowPrefix + index}
              aria-label={t("Inspect step {index}, {label}, {file}, line {line}", {index: index + 1, label: t(label), file: step.file || t("Unknown file"), line: step.line})}
              title={step.file || undefined} onKeyDown={(event) => move(event, index)} onClick={() => onInspect(index)}>
              <span className={styles.label}><Icon aria-hidden /><span>{t(label)}</span></span>
              <span className={styles.location}>{file}<span> · L{step.line}</span></span>
              <span className={styles.number}>{t("Step {index}", {index: index + 1})}</span>
            </button>
          </li>,
        ];
      })}
    </ol>
  </div>;
}
