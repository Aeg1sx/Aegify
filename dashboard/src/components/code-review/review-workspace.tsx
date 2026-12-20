"use client";

import { Fragment, memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, Check, CheckCircle2, Circle, Copy, Download, FileCode2, Lightbulb, MessageSquare, MessageSquarePlus } from "lucide-react";
import { useI18n } from "@/components/locale-provider";
import { Button } from "@/components/ui/button";
import { canApprove, reviewHint, reviewMarkdown, type Decision, type Note, type ReviewDraft, type ReviewFile } from "@/lib/code-review";
import styles from "./review.module.css";

function Changes({ file }: { file: ReviewFile }) {
  const { t } = useI18n();
  return <span className={styles.counts} aria-label={t("{added} added, {removed} removed", { added: file.added, removed: file.removed })}>
    <span>+{file.added}</span><span>−{file.removed}</span>
  </span>;
}

type Editor = { row: number; body: string };

function CommentEditor({ initial, location, save, cancel, remove }: {
  initial: string; location: string; save: (body: string) => void; cancel: () => void; remove?: () => void;
}) {
  const { t } = useI18n();
  const [body, setBody] = useState(initial);
  return <form className={styles.note} onSubmit={e => {
    e.preventDefault();
    if (body.trim()) save(body.trim());
  }}>
    <label>{location}<textarea autoFocus required maxLength={3000} placeholder={t("Explain what you would change and why.")}
      value={body} onChange={e => setBody(e.target.value)} onKeyDown={e => {
        if ((e.ctrlKey || e.metaKey) && e.key === "Enter") e.currentTarget.form?.requestSubmit();
        if (e.key === "Escape") { e.stopPropagation(); cancel(); }
      }} /></label>
    <div className={styles.buttons}>
      <Button type="submit" size="sm" disabled={!body.trim()}>{t("Save comment")}</Button>
      <Button type="button" size="sm" variant="outline" onClick={cancel}>{t("Cancel")}</Button>
      {remove && <Button variant="ghost" type="button" size="sm" onClick={remove}>{t("Delete comment")}</Button>}
    </div>
  </form>;
}

const Lines = memo(function Lines({ file, index, notes, onChange, editor, setEditor, hints }: {
  file: ReviewFile; index: number; notes: Note[]; onChange: (notes: Note[]) => void;
  editor: Editor | null; setEditor: (edit: Editor | null) => void; hints: boolean;
}) {
  const { t } = useI18n();
  const byRow = useMemo(() => new Map(notes.filter(note => note.file === index).map(note => [note.row, note])), [index, notes]);
  return <div className={styles.lines} role="region" aria-label={t("Line changes between excerpts")} tabIndex={0}>
    {file.rows.map((line, row) => {
      const note = byRow.get(row);
      const editing = editor?.row === row;
      const hint = hints && !note && reviewHint(file.path, line);
      const location = t(line.proposed === null ? "Original line" : "Proposed line") + " " + (line.proposed ?? line.original);
      const edit = (body: string) => setEditor({ row, body });
      return <Fragment key={row}>
        {line.hunk && <div className={styles.hunk}><bdi>{line.hunk}</bdi></div>}
        <div className={styles.line} data-change={line.kind}>
          <span aria-hidden>{line.original}</span><span aria-hidden>{line.proposed}</span>
          <button type="button" aria-label={t(note ? "Edit comment on {line}" : "Comment on {line}", { line: location })}
            aria-expanded={editing} disabled={!!editor} data-commented={!!note} onClick={() => edit(note?.body ?? "")}>
            {note ? <MessageSquare size={14} /> : <MessageSquarePlus size={14} />}
          </button>
          <span className={styles.sign} aria-hidden>{line.kind === "add" ? "+" : line.kind === "remove" ? "−" : ""}</span>
          <code><span className="sr-only">{t(line.kind === "add" ? "Added" : line.kind === "remove" ? "Removed" : "Unchanged")} </span><bdi>{line.text || " "}</bdi></code>
        </div>
        {line.noNewline && <p className={styles.eof}>\ {t("No newline at end of file")}</p>}
        {editing ? <CommentEditor initial={editor.body} location={location} cancel={() => setEditor(null)}
          save={body => {
            onChange([...notes.filter(n => n !== note), { file: index, row, body, resolved: false }]);
            setEditor(null);
          }}
          remove={note ? () => { onChange(notes.filter(n => n !== note)); setEditor(null); } : undefined}
        /> : note ? <div className={styles.note} data-resolved={note.resolved}>
          <strong>{t(note.resolved ? "Comment resolved" : "Open comment")}</strong>
          <p>{note.body}</p>
          <div className={styles.buttons}>
            <Button size="sm" variant="outline" disabled={!!editor} onClick={() => onChange(notes.map(n => n === note ? { ...n, resolved: !n.resolved } : n))}>
              {t(note.resolved ? "Reopen" : "Resolve")}
            </Button>
            <Button size="sm" variant="ghost" disabled={!!editor} onClick={() => edit(note.body)}>{t("Edit")}</Button>
          </div>
        </div> : hint && <div className={styles.hint}>
          <Lightbulb aria-hidden size={15} /><p>{t(hint)}</p>
          <button disabled={!!editor} onClick={() => edit(t(hint))}>{t("Use as comment")}</button>
        </div>}
      </Fragment>;
    })}
  </div>;
});

function ExportReview({ draft, files, editing, update, onExport }: {
  draft: ReviewDraft; files: ReviewFile[]; editing: boolean; onExport: (snapshot: ReviewDraft) => void; update: (change: Partial<ReviewDraft>) => void;
}) {
  const { t } = useI18n();
  const [receipt, setReceipt] = useState<{ snapshot: ReviewDraft; status: string } | null>(null);
  const status = receipt?.snapshot === draft ? receipt.status : "";
  const approve = canApprove(files, draft);
  const blocked = editing || (draft.decision === "Request changes" && !draft.summary.trim() && !draft.notes.some(n => !n.resolved));
  async function send(download: boolean) {
    const markdown = reviewMarkdown(files, draft, t);
    try {
      if (download) {
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([markdown], { type: "text/markdown;charset=utf-8" }));
        a.download = "code-review.md";
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      } else await navigator.clipboard.writeText(markdown);
      onExport(draft);
      setReceipt({ snapshot: draft, status: download ? "Download started." : "Copied" });
    } catch { setReceipt({ snapshot: draft, status: "Clipboard unavailable. Download the review instead." }); }
  }
  return <section className={styles.export}>
    <h2>{t("Review summary")}</h2>
    <textarea rows={3} maxLength={6000} aria-label={t("Review summary")} placeholder={t("Summarize your feedback…")}
      value={draft.summary} onChange={e => update({ summary: e.target.value })} />
    <div className={styles.footer}>
      <div role="group" aria-label={t("Review decision")} className={styles.tabs}>
        {(["Comment", "Request changes", "Approve"] as Decision[]).map(decision =>
          <button type="button" key={decision} disabled={decision === "Approve" && !approve}
            onClick={() => update({ decision })} aria-pressed={draft.decision === decision}>{t(decision)}</button>)}
      </div>
      <div className={styles.buttons}>
        <Button disabled={blocked} variant="outline" onClick={() => void send(true)}><Download aria-hidden />{t("Download Markdown")}</Button>
        <Button disabled={blocked} onClick={() => void send(false)}><Copy aria-hidden />{t("Copy review")}</Button>
      </div>
    </div>
    <p className={styles.help} role="status">{editing ? t("Save or cancel your line comment before continuing.")
      : blocked ? t("Explain the requested changes in a comment or summary.")
      : status ? t(status) : !approve ? t("Finish reviewing files and resolve open comments before approval.")
      : t("Exports include your feedback and file paths. No code or decisions are posted.")}</p>
  </section>;
}

export function ReviewWorkspace({ files, onBack }: { files: ReviewFile[]; onBack?: () => void }) {
  const { t } = useI18n();
  const [current, setCurrent] = useState(0);
  const [hints, setHints] = useState(true);
  const [filter, setFilter] = useState("");
  const [editor, setEditor] = useState<Editor | null>(null);
  const [draft, setDraft] = useState<ReviewDraft>({ notes: [], reviewed: [], summary: "", decision: "Comment" });
  const top = useRef<HTMLDivElement>(null);
  const file = files[current];
  const checked = draft.reviewed.includes(current);
  const [exported, setExported] = useState<ReviewDraft | null>(null);
  const dirty = !!editor || (draft !== exported && Boolean(draft.notes.length || draft.summary || draft.reviewed.length || draft.decision !== "Comment"));
  useEffect(() => {
    if (!dirty) return;
    function warn(event: BeforeUnloadEvent) { event.preventDefault(); event.returnValue = true; }
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  const update = useCallback((change: Partial<ReviewDraft>) => {
    setDraft(previous => {
      const next = { ...previous, ...change };
      if (next.decision === "Approve" && !canApprove(files, next)) next.decision = "Comment";
      return next;
    });
  }, [files]);
  const updateNotes = useCallback((notes: Note[]) => update({ notes }), [update]);

  function select(index: number) {
    setCurrent(index);
    if (top.current && top.current.getBoundingClientRect().top < 0) top.current.scrollIntoView({ block: "start" });
  }

  const openCount = draft.notes.filter(n => !n.resolved).length;
  const progress = t("{done} of {total} files reviewed", { done: draft.reviewed.length, total: files.length });
  return <div className={styles.review} ref={top}>
    <div className={styles.toolbar}>
      {onBack && <button type="button" className={styles.back} onClick={() => {
        if (!dirty || window.confirm(t("Discard this review and return to the input?"))) onBack();
      }}><ArrowLeft size={15} aria-hidden />{t("Edit input")}</button>}
      <span>{progress}</span>
      <progress aria-label={progress} value={draft.reviewed.length} max={files.length} />
      <span><MessageSquare size={14} aria-hidden />{t(openCount === 1 ? "1 open comment" : "{count} open comments", { count: openCount })}</span>
      <label><input type="checkbox" checked={hints} onChange={e => setHints(e.target.checked)} />{t("Show suggestions")}</label>
    </div>
    {file.excerpt && <p className={styles.help}>{t("Line numbers are relative to the excerpts.")}</p>}
    <div className={styles.split} data-single={files.length === 1}>
      {files.length > 1 && <nav className={styles.files} aria-label={t("Changed files")}>
        <h2>{t("Changed files")} <span>{files.length}</span></h2>
        {files.length > 6 && <input type="search" value={filter} aria-label={t("Filter files")} placeholder={t("Filter files")}
          onChange={e => setFilter(e.target.value)} />}
        {filter && !files.some(f => f.path.toLowerCase().includes(filter.toLowerCase())) && <p className={styles.help}>{t("No matching files")}</p>}
        {files.map((entry, index) => {
          if (!entry.path.toLowerCase().includes(filter.toLowerCase())) return null;
          const done = draft.reviewed.includes(index);
          return <button type="button" key={index} disabled={!!editor} aria-current={index === current ? "true" : undefined}
            onClick={() => select(index)}>
            {done ? <CheckCircle2 size={15} aria-label={t("Reviewed")} /> : <Circle size={15} aria-label={t("Pending")} />}
            <bdi>{entry.path}{draft.notes.some(n => n.file === index && !n.resolved) &&
              <MessageSquare className="ml-1 inline" size={12} aria-label={t("Open comment")} />}</bdi><Changes file={entry} />
          </button>;
        })}
      </nav>}
      <div className={styles.column}>
        <section className={styles.card}>
          <header className={styles.fileBar}>
            <FileCode2 size={17} aria-hidden />
            <h2>{file.previous && file.previous !== file.path && <><bdi>{file.previous}</bdi> → </>}<bdi>{file.path}</bdi></h2>
            <Changes file={file} />
            <Button size="sm" variant={checked ? "secondary" : "outline"} aria-pressed={checked} disabled={!!editor}
              onClick={() => update({ reviewed: checked ? draft.reviewed.filter(i => i !== current) : [...draft.reviewed, current] })}>
              <Check size={15} aria-hidden />{t(checked ? "Reviewed" : "Mark reviewed")}
            </Button>
          </header>
          <Lines key={current} file={file} index={current} notes={draft.notes} editor={editor} setEditor={setEditor} hints={hints} onChange={updateNotes} />
        </section>
        <ExportReview draft={draft} files={files} editing={!!editor} update={update} onExport={setExported} />
      </div>
    </div>
  </div>;
}
