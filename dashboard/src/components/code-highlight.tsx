"use client";

import { useI18n } from "@/components/locale-provider";
import { useEffect, useId, useRef, useState, type CSSProperties } from "react";
import { bundledLanguages, codeToTokens, type BundledLanguage, type ThemedToken } from "shiki";
import { Check, Copy, FileCode2, WrapText } from "lucide-react";
import { codeLanguage, codePreview, lineRange } from "@/lib/code-evidence";
import styles from "./code-highlight.module.css";

interface CodeHighlightProps {
  code: string;
  language?: string;
  filePath?: string;
  lineStart?: number | null;
  highlightStart?: number;
  highlightEnd?: number;
  selectedLine?: number;
  onLineSelect?: (line: number) => void;
  label?: string;
}

export function CodeHighlight({ code, language, filePath, lineStart = 1, highlightStart, highlightEnd, selectedLine, onLineSelect, label }: CodeHighlightProps) {
  const { t } = useI18n();
  const id = useId();
  const selectedRef = useRef<HTMLTableRowElement>(null);
  const [wrap, setWrap] = useState(false);
  const [copyState, setCopyState] = useState("");
  const [result, setResult] = useState<{ key: string; tokens: ThemedToken[][] } | null>(null);
  const lang = codeLanguage(language || filePath?.split(".").pop());
  const { text: displayCode, lines, truncated } = codePreview(code);
  const key = lang + "\0" + displayCode;
  const fileBreak = filePath ? Math.max(filePath.lastIndexOf("/"), filePath.lastIndexOf("\\")) + 1 : 0;
  const reported = highlightStart === undefined ? "" : lineRange(highlightStart, highlightEnd);
  useEffect(() => {
    let active = true;
    if (displayCode.length <= 50_000) {
      codeToTokens(displayCode, { lang: lang in bundledLanguages ? lang as BundledLanguage : "text",
        themes: { light: "github-light-high-contrast", dark: "github-dark-high-contrast" }, defaultColor: false })
        .then(({ tokens }) => { if (active) setResult({ key, tokens }); })
        .catch(() => { if (active) setResult({ key, tokens: [] }); });
    }
    return () => { active = false; };
  }, [displayCode, lang, key]);
  useEffect(() => {
    if (selectedLine) selectedRef.current?.scrollIntoView({ block: "nearest", behavior: "auto" });
  }, [selectedLine]);
  useEffect(() => {
    if (!copyState) return;
    const timer = setTimeout(() => setCopyState(""), 2200);
    return () => clearTimeout(timer);
  }, [copyState]);

  return (
    <figure className={"code-frame " + styles.frame} aria-label={filePath || label || t("Code snippet")}>
      <figcaption className={styles.toolbar}>
        <FileCode2 aria-hidden className={styles.fileIcon} />
        <span className={styles.filename}>{filePath ? <><span>{filePath.slice(0, fileBreak)}</span><strong>{filePath.slice(fileBreak)}{reported && <>:{reported}</>}</strong></> : label || lang}</span>
        {code && <><button type="button" aria-label={t("Wrap code lines")} title={t("Wrap code lines")} aria-pressed={wrap} onClick={() => setWrap(!wrap)}><WrapText aria-hidden /></button>
        <button type="button" aria-label={t("Copy code")} title={t("Copy code")} onClick={async () => {
          try { await navigator.clipboard.writeText(code); setCopyState("Copied"); }
          catch { setCopyState("Copy failed"); }
        }}>{copyState === "Copied" ? <Check aria-hidden className="size-3.5" /> : <Copy aria-hidden className="size-3.5" />}<span className={copyState ? "" : "sr-only sm:not-sr-only"} aria-live="polite">{t(copyState || "Copy")}</span></button></>}
      </figcaption>
      {!code ? <p className="p-5 text-sm text-muted-foreground">{t("No source snippet in this artifact.")}</p> : (
        <div className={"code-scroll " + styles.scroll} tabIndex={0} aria-label={t("Scrollable source code")}>
          <table className={styles.lines} data-wrap={wrap || undefined}><tbody>
            {lines.map((line, index) => {
              const number = (lineStart ?? 1) + index;
              const marked = lineStart !== null && highlightStart !== undefined && number >= highlightStart && number <= (highlightEnd ?? highlightStart);
              const active = lineStart !== null && selectedLine === number;
              const tokens = result?.key === key ? result.tokens[index] : null;
              return <tr key={index} id={id + "-L" + number} ref={active ? selectedRef : undefined} data-source-line={lineStart === null ? undefined : number} data-highlighted={marked || undefined} data-selected={active || undefined}>
                <td aria-label={marked && !onLineSelect ? t("Reported line {line}", {line: number}) : undefined} className={styles.gutter}>
                  {onLineSelect && lineStart !== null ? <button type="button" aria-label={t("Select source line {line}", {line: number})} aria-description={marked ? t("Reported location") : undefined} aria-current={active ? "location" : undefined} onClick={() => onLineSelect(number)}>{number}</button> : number}
                </td>
                <td className={styles.code}>
                  {tokens?.length ? tokens.map((token, i) => <span key={i} className="code-token" style={token.htmlStyle as CSSProperties}>{token.content}</span>) : line || " "}
                </td>
              </tr>;
            })}
          </tbody></table>
        </div>
      )}
      {code && <div className={styles.footer}>
        <span>{lineStart === null ? t("Relative line numbers") : t("Excerpt · L{range}", {range: lineRange(lineStart, lineStart + lines.length - 1)})}</span>
        {reported && !filePath && <span className={styles.reported}>{t("Reported location")} <b>L{reported}</b></span>}
        {truncated && <span>{t("Preview limited to 100,000 characters · copy includes the full snippet")}</span>}
      </div>}
    </figure>
  );
}

export function YamlHighlight({ code, filePath }: { code: string; filePath?: string }) {
  return <CodeHighlight code={code} language="yaml" filePath={filePath} label="YAML" />;
}
