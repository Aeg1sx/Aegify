import assert from "node:assert/strict";
import test from "node:test";
import { canApprove, invalidPatch, maxPatchBytes, parsePatch, reviewExcerpt, reviewHint, reviewMarkdown, type ReviewDraft } from "./code-review.ts";
import { translationsFor } from "./i18n.ts";

const changes = [
  "diff --git a/src/검색.ts b/src/검색.ts", "index 4444444..5555555 100644",
  "--- a/src/검색.ts", "+++ b/src/검색.ts", "@@ -3,2 +3,3 @@ render",
  " keep", "--- title", "+++ title", "+debugger;", "@@ -99 +100 @@",
  "-old", "\\ No newline at end of file", "+new", "\\ No newline at end of file",
  "diff --git a/a test.ts b/a test.ts", "new file mode 100644",
  "--- /dev/null", "+++ b/a test.ts\t", "@@ -0,0 +1,2 @@", "+it.only('one', noop);", "+",
  "--- a/old.txt", "+++ /dev/null", "@@ -7 +0,0 @@", "-bye", "",
].join("\n");

test("whole-patch review preserves both sides, spaced paths, omitted counts and missing final newlines", () => {
  const files = parsePatch(changes.replaceAll("\n", "\r\n"));
  assert.deepEqual(files.map(f => [f.path, f.added, f.removed]), [["src/검색.ts", 3, 2], ["a test.ts", 2, 0], ["old.txt", 0, 1]]);
  assert.deepEqual(files[0].rows.map(r => [r.original, r.proposed]), [[3, 3], [4, null], [null, 4], [null, 5], [99, null], [null, 100]]);
  assert.equal(files[0].rows[1].text, "-- title");
  assert.equal(files[0].rows[2].text, "++ title");
  assert.equal(files[0].rows[5].noNewline, true);
  assert.equal(files[0].rows[4].hunk, "@@ -99 +100 @@");
  assert.equal(files[1].rows[1].text, "");
});

test("invalid, overlapping, unsupported and excessive patches never give a partial review", () => {
  for (const text of ["", "not a patch", changes.slice(0, -5), changes + "+extra",
    changes.replace("-99", "-1"), changes.replace("-99", "-0"),
    changes.replace("+3,3", "+3,1"), changes.replace("+3,3", "+3,4"),
    changes.replace("+++ /dev/null", "+++ /dev/null\0"),
    changes.replace("a/src/검색.ts\n", "a/src/\u202e검색.ts\n"),
    changes + "diff --git a/t b/t\nold mode 100644\nnew mode 100755",
    changes + "diff --git a/x b/x\nBinary files a/x and b/x differ",
    changes + "diff --cc foo", changes.repeat(27), "\n".repeat(7000),
    "가".repeat(Math.ceil(maxPatchBytes / 3)), changes + "unknown"]) {
    assert.throws(() => parsePatch(text), Error);
  }
  assert.throws(() => parsePatch("+++ x"), { message: invalidPatch });
});

test("hints stay on newly added lines in the selected language", () => {
  const files = parsePatch(changes);
  const hints = files.flatMap(f => f.rows.map(row => reviewHint(f.path, row))).filter(Boolean);
  assert.equal(hints.length, 2);
  assert.match(hints[0]!, /debugger/);
  assert.match(hints[1]!, /\.only/);
  const { rows } = reviewExcerpt("sample.py", "breakpoint()\nold", "breakpoint()\nbreakpoint()");
  assert.equal(rows.filter(row => reviewHint("a.py", row)).length, 1);
  assert.equal(rows.filter(row => reviewHint("a.ts", row)).length, 0);
  assert.equal(reviewHint("a.js", { ...rows[0], kind: "add", text: "// debugger;" }), null);
  assert.throws(() => reviewExcerpt("f", "same", "same"), /No changed/);
  assert.throws(() => reviewExcerpt("f", "x".repeat(40_001), ""), /too large/);
});

test("approval needs all files and no open comments, export omits code and identifies both sides", () => {
  const files = parsePatch(changes);
  const { t } = translationsFor("en");
  const draft: ReviewDraft = {
    reviewed: [0], decision: "Approve", summary: "Summary\n# heading",
    notes: [{ file: 0, row: 1, body: "explain the deletion", resolved: true },
      { file: 0, row: 2, body: "one\n\n![link](test)", resolved: false }],
  };
  assert.equal(canApprove(files, draft), false);
  draft.reviewed = [0, 1, 2];
  assert.throws(() => reviewMarkdown(files, draft, t), /resolve/);
  draft.notes[1].resolved = true;
  assert.equal(canApprove(files, draft), true);
  const md = reviewMarkdown(files, draft, t);
  assert.match(md, /Original line 4/);
  assert.match(md, /Proposed line 4/);
  assert.match(md, /\n    !\[link\]/);
  assert.doesNotMatch(md, /debugger|title|it\.only/);
  assert.match(reviewMarkdown(files, draft, translationsFor("ko").t), /코드 리뷰/);
});

test("Git-quoted UTF-8 paths keep literal percent signs and reject malformed escapes", () => {
  const patch = (name: string) => '--- /dev/null\n+++ "b/' + name + '"\n@@ -0,0 +1 @@\n+text';
  assert.equal(parsePatch(patch("\\355\\225\\234%20.ts"))[0].path, "한%20.ts");
  for (const name of ["\\377", "\\000", "\\n", "\\777"]) assert.throws(() => parsePatch(patch(name)));
});
