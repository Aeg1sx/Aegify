"use client";

import { useRef, useState } from "react";
import { ArrowRight, Check, Clipboard, FileUp, LockKeyhole, Terminal } from "lucide-react";
import { useI18n } from "@/components/locale-provider";
import { Button } from "@/components/ui/button";
import { ReviewWorkspace } from "@/components/code-review/review-workspace";
import { maxPatchBytes, parsePatch, reviewExcerpt, tooLarge, type ReviewFile } from "@/lib/code-review";
import styles from "@/components/code-review/review.module.css";

const example = `diff --git a/src/format.ts b/src/format.ts
--- a/src/format.ts
+++ b/src/format.ts
@@ -10,3 +10,5 @@
 export function formatCount(count: number) {
-  return String(count);
+  debugger;
+  if (count === 0) return "No items";
+  return count.toLocaleString("en-US");
 }
diff --git a/tests/format.test.ts b/tests/format.test.ts
--- a/tests/format.test.ts
+++ b/tests/format.test.ts
@@ -4,3 +4,4 @@
-test("formats counts", () => {
+test.only("formats counts", () => {
   expect(formatCount(12)).toBe("12");
+  expect(formatCount(0)).toBe("No items");
 });
`;

function Commands() {
  const { t } = useI18n();
  const [message, setMessage] = useState("");
  async function copy(command: string) {
    try {
      await navigator.clipboard.writeText(command);
      setMessage(command);
    } catch { setMessage("failed"); }
  }
  return <aside className={styles.commands}>
    <h2><Terminal size={18} aria-hidden />{t("Generate a diff")}</h2>
    {["Working tree", "Staged changes", "Current branch"].map((label, i) => {
      const command = "git diff --no-color" + ["", " --cached", " main...HEAD"][i];
      return <div key={label}>
        <p>{t(label)}</p>
        <button type="button" aria-label={t("Copy {command}", { command })} onClick={() => copy(command)}>
          <code>{command}</code>{message === command ? <Check size={15} /> : <Clipboard size={15} />}
        </button>
      </div>;
    })}
    <small role="status">{message === "failed" ? t("Copy failed. Select the text manually.") : message ? t("Copied") : t("Run in your repository and paste the output.")}</small>
  </aside>;
}

export default function CodeReviewPage() {
  const { t } = useI18n();
  const [mode, setMode] = useState<"diff" | "snippets">("diff");
  const [patch, setPatch] = useState("");
  const [path, setPath] = useState("");
  const [before, setBefore] = useState("");
  const [after, setAfter] = useState("");
  const [files, setFiles] = useState<ReviewFile[] | null>(null);
  const [error, setError] = useState("");
  const [reading, setReading] = useState(false);
  const upload = useRef<HTMLInputElement>(null);

  async function readFile(file?: File) {
    if (!file) return;
    if (file.size > maxPatchBytes) { setError(tooLarge); return; }
    setReading(true);
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
      setPatch(text);
      setError("");
    } catch { setError("Could not read this file as UTF-8 text."); }
    finally { setReading(false); }
  }

  function start() {
    try {
      setFiles(mode === "diff" ? parsePatch(patch) : [reviewExcerpt(path, before, after)]);
      setError("");
    } catch (e) { setError(e instanceof Error ? e.message : "Could not read the changes."); }
  }

  return <div className={styles.page}>
    <header className={styles.title}>
      <div>
        <h1>{t("Code review")}</h1>
        <p>{t("Review changes, leave line comments and export feedback for a pull request.")}</p>
      </div>
      <span><LockKeyhole size={14} aria-hidden />{t("Local to this tab")}</span>
    </header>
    {files ? <ReviewWorkspace files={files} onBack={() => setFiles(null)} /> :
      <div className={styles.intake}>
        <section className={styles.card}>
          <header className={styles.inputBar}>
            <div role="group" aria-label={t("Review input")} className={styles.tabs}>
              {(["diff", "snippets"] as const).map(item =>
                <button key={item} type="button" aria-pressed={mode === item} disabled={reading}
                  onClick={() => { setMode(item); setError(""); }}>
                  {t(item === "diff" ? "Git diff" : "Compare snippets")}
                </button>)}
            </div>
            {mode === "diff" && <>
              <input type="file" hidden ref={upload} accept=".diff,.patch,.txt,text/plain" onChange={e => {
                void readFile(e.target.files?.[0]); e.target.value = "";
              }} />
              <Button variant="ghost" size="sm" disabled={reading} onClick={() => upload.current?.click()}>
                <FileUp aria-hidden />{t("Open file")}
              </Button>
            </>}
          </header>
          {mode === "diff" ?
            <textarea className={styles.patchInput} aria-label={t("Unified diff")} spellCheck={false} autoComplete="off" autoCapitalize="off"
              placeholder={t("Paste a unified diff here or open a .diff or .patch file.") + "\n\n--- a/src/format.ts\n+++ b/src/format.ts\n@@ -1 +1 @@\n-return count;\n+return formatCount(count);"}
              value={patch} disabled={reading} onChange={e => { setPatch(e.target.value); setError(""); }} />
            : <div className={styles.snippets}>
              <input type="text" maxLength={512} aria-label={t("File path")} placeholder={t("File path (optional)")} value={path} onChange={e => setPath(e.target.value)} />
              <label>{t("Original")}<textarea spellCheck={false} autoCapitalize="off" value={before} onChange={e => { setBefore(e.target.value); setError(""); }} /></label>
              <label>{t("Proposed")}<textarea spellCheck={false} autoCapitalize="off" value={after} onChange={e => { setAfter(e.target.value); setError(""); }} /></label>
            </div>}
          {error && <p className={styles.error} role="alert">{t(error)}</p>}
          <footer className={styles.inputBar}>
            {mode === "diff" && !patch ?
              <Button variant="link" disabled={reading} onClick={() => { setPatch(example); setError(""); }}>{t("Load example")}</Button>
              : <Button variant="ghost" disabled={reading} onClick={() => {
                if (mode === "diff") setPatch("");
                else { setBefore(""); setAfter(""); setPath(""); }
                setError("");
              }}>{t("Clear")}</Button>}
            <Button disabled={reading || (mode === "diff" ? !patch : !before && !after)} onClick={start}>{t("Start review")}<ArrowRight aria-hidden /></Button>
          </footer>
        </section>
        <Commands />
        <p className={styles.help}>{t("Your code stays in this tab. Export your comments before leaving or reloading.")}
          {mode === "diff" && " " + t("Text diffs only, up to 512 KiB, 80 files and 6,000 lines.")}</p>
      </div>}
  </div>;
}
