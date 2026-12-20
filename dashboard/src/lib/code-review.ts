import { remediationDiff, type ReviewLine } from "./remediation-diff.ts";
import type { translationsFor } from "./i18n.ts";

export type ReviewRow = ReviewLine & { hunk?: string; noNewline?: boolean };
export interface ReviewFile {
  path: string;
  previous: string;
  rows: ReviewRow[];
  added: number;
  removed: number;
  excerpt?: boolean;
}

export const maxPatchBytes = 512 * 1024;
export const invalidPatch = "Expected a unified text diff with complete file headers and hunks.";
export const tooLarge = "Use a smaller diff (512 KiB, 80 files and 6,000 lines maximum).";
export const unsupported = "Binary, combined and metadata-only diffs are unsupported. Select text changes only.";
const invalidPath = "Use plain UTF-8 paths. Try git -c core.quotePath=false diff --no-color.";
const hiddenControl = /[\p{Cc}\p{Bidi_Control}]/u;

function fail(message = invalidPatch): never {
  throw new Error(message);
}

// Git's default quotePath prints non-ASCII UTF-8 bytes as octal escapes.
function decodePath(raw: string): string {
  if (!raw.startsWith('"')) return raw;
  if (!/^"(?:[^"\\]|\\(?:["\\]|[0-3][0-7]{2}))*"$/.test(raw)) fail(invalidPath);
  const escaped = raw.slice(1, -1).replaceAll("%", "%25").replace(/\\(["\\]|[0-3][0-7]{2})/g,
    (_, code: string) => code.length === 1 ? code : "%" + parseInt(code, 8).toString(16).padStart(2, "0"));
  try { return decodeURIComponent(escaped); } catch { fail(invalidPath); }
}

function filename(header: string, prefix: string): string {
  const path = decodePath(header.slice(4).split("\t", 1)[0]);
  if (path === "/dev/null") return "";
  if (!path || hiddenControl.test(path)) fail(invalidPath);
  const relative = path.startsWith(prefix) ? path.slice(2) : path;
  if (!relative || relative.length > 512) fail(invalidPath);
  return relative;
}

function describe(previous: string, current: string, rows: ReviewRow[]): ReviewFile {
  const added = rows.filter(row => row.kind === "add").length;
  const removed = rows.filter(row => row.kind === "remove").length;
  if (!added && !removed) fail("No changed lines to review.");
  return { path: current || previous, previous, rows, added, removed };
}

// Counts determine where a hunk ends. Deleted code can itself begin with "--- ".
// Reject the entire import on unsupported files or truncation so progress is honest.
export function parsePatch(text: string): ReviewFile[] {
  if (text.length > maxPatchBytes || new TextEncoder().encode(text).length > maxPatchBytes) fail(tooLarge);
  if (text.includes("\0")) fail(unsupported);
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  if (lines.at(-1) === "") lines.pop();
  if (lines.length > 6000) fail(tooLarge);
  const files: ReviewFile[] = [];
  let i = 0;
  while (i < lines.length) {
    if (files.length >= 80) fail(tooLarge);
    if (lines[i].startsWith("diff --git ")) {
      i++;
      while (/^(index |(?:new file|deleted file|old|new) mode |(?:dis)?similarity index |(?:rename|copy) (?:from|to) )/.test(lines[i] ?? "")) i++;
      if (!lines[i]?.startsWith("--- ")) fail(unsupported);
    }
    if (!lines[i]?.startsWith("--- ") || !lines[i + 1]?.startsWith("+++ ")) {
      fail(/^(diff --|Binary files|GIT binary patch)/.test(lines[i]) ? unsupported : invalidPatch);
    }
    const previous = filename(lines[i++], "a/");
    const current = filename(lines[i++], "b/");
    if (!previous && !current) fail();
    const rows: ReviewRow[] = [];
    let oldEnd = 0, newEnd = 0;
    let oldClosed = false, newClosed = false;
    while (lines[i]?.startsWith("@@ ")) {
      const hunk = lines[i++];
      const match = /^@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@(?: .*)?$/.exec(hunk);
      if (!match) fail();
      const oldCount = Number(match[2] ?? 1), newCount = Number(match[4] ?? 1);
      let oldLine = Number(match[1]), newLine = Number(match[3]);
      if ((!oldLine || !previous || oldClosed) && oldCount) fail();
      if ((!newLine || !current || newClosed) && newCount) fail();
      if (!oldCount && !newCount) fail();
      if (oldLine < oldEnd || newLine < newEnd) fail();
      oldEnd = oldLine + oldCount;
      newEnd = newLine + newCount;
      const first = rows.length;
      while (oldLine < oldEnd || newLine < newEnd) {
        const entry = lines[i++];
        const marker = entry?.[0];
        if (marker !== " " && marker !== "+" && marker !== "-") fail();
        if (marker !== "+" && (oldLine >= oldEnd || oldClosed)) fail();
        if (marker !== "-" && (newLine >= newEnd || newClosed)) fail();
        const row: ReviewRow = {
          kind: marker === "+" ? "add" : marker === "-" ? "remove" : "context",
          original: marker === "+" ? null : oldLine++,
          proposed: marker === "-" ? null : newLine++,
          text: entry.slice(1),
        };
        if (rows.length === first) row.hunk = hunk;
        if (lines[i] === "\\ No newline at end of file") {
          row.noNewline = true;
          if (row.original !== null) oldClosed = true;
          if (row.proposed !== null) newClosed = true;
          i++;
        }
        rows.push(row);
      }
    }
    if (!rows.length) fail();
    files.push(describe(previous, current, rows));
  }
  if (!files.length) fail();
  return files;
}

export function reviewExcerpt(name: string, original: string, proposed: string): ReviewFile {
  const rows = remediationDiff(original, proposed);
  if (!rows) fail("Comparison is too large. Use a unified diff instead.");
  return excerptFromRows(name, rows);
}

export function excerptFromRows(name: string, rows: ReviewLine[]): ReviewFile {
  const path = name.trim() || "snippet";
  if (hiddenControl.test(path) || path.length > 512) fail(invalidPath);
  return { ...describe(path, path, rows), excerpt: true };
}

// These are editing reminders, only for newly added lines. A reviewer chooses
// which reminders to turn into feedback.
export function reviewHint(path: string, row: ReviewRow): string | null {
  if (row.kind !== "add") return null;
  if (/^(?:<{7}|>{7})(?: |$)/.test(row.text)) return "Resolve this merge marker before merging.";
  if (/\.[cm]?[jt]sx?$/i.test(path)) {
    if (/^\s*debugger\s*(?:;\s*)?(?:\/\/.*)?$/.test(row.text)) return "Remove the debugger statement before merging.";
    if (/^\s*(?:it|test|describe)\.only\s*\(/.test(row.text)) return "Remove .only so the full test suite runs.";
    if (/^\s*(?:it|test|describe)\.skip\s*\(/.test(row.text)) return "Confirm why this test is skipped.";
  }
  if (/\.py$/i.test(path) && /^\s*breakpoint\(\)\s*(?:#.*)?$/.test(row.text)) return "Remove the breakpoint before merging.";
  return null;
}

export type Note = { file: number; row: number; body: string; resolved: boolean };
export type Decision = "Comment" | "Request changes" | "Approve";
export interface ReviewDraft {
  notes: Note[];
  reviewed: number[];
  summary: string;
  decision: Decision;
}

export function canApprove(files: ReviewFile[], draft: ReviewDraft) {
  return files.length > 0 && files.every((_, index) => draft.reviewed.includes(index))
    && draft.notes.every(note => note.resolved);
}

type Translate = ReturnType<typeof translationsFor>["t"];

// Paths and comments are data. Literal blocks prevent user-supplied Markdown
// from turning into images, links or mentions when pasted into another tool.
function literal(text: string) {
  return text.replace(/\r\n?/g, "\n").split("\n").map(line => "    " + line).join("\n");
}

export function reviewMarkdown(files: ReviewFile[], draft: ReviewDraft, t: Translate) {
  if (draft.decision === "Approve" && !canApprove(files, draft)) fail("Finish reviewing files and resolve open comments before approval.");
  const sections = [
    "# " + t("Code review") + " — " + t(draft.decision),
    t("{done} of {total} files reviewed", { done: draft.reviewed.length, total: files.length }),
  ];
  if (files[0]?.excerpt) sections.push(t("Line numbers are relative to the excerpts."));
  if (draft.summary.trim()) sections.push(literal(draft.summary.trim()));
  files.forEach((file, index) => {
    const path = file.previous && file.previous !== file.path ? file.previous + " → " + file.path : file.path;
    sections.push("## " + t(draft.reviewed.includes(index) ? "Reviewed" : "Pending") + " (+" + file.added + " / −" + file.removed + ")", literal(path));
    const notes = draft.notes.filter(n => n.file === index).sort((a, b) => a.row - b.row);
    for (const note of notes) {
      const row = file.rows[note.row];
      sections.push("**" + t(note.resolved ? "Comment resolved" : "Open comment") + " · " +
        t(row.proposed === null ? "Original line" : "Proposed line") + " " + (row.proposed ?? row.original) + "**", literal(note.body));
    }
  });
  return sections.join("\n\n") + "\n";
}
