// Run after a dashboard production build and a lockfile install in docs.
// All accounts, repositories and review text belong to the disposable fixture.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { URL } from "node:url";
import process from "node:process";
import { runAccessIntegration } from "./test-project-access.mjs";

const requireDocs = createRequire(new URL("../../docs/package.json", import.meta.url));
const { default: puppeteer } = await import(requireDocs.resolve("puppeteer"));
const browser = await puppeteer.launch({
  executablePath: process.env.AEGIFY_TEST_BROWSER || await puppeteer.executablePath(),
  headless: true,
});
try {
  await runAccessIntegration({ verifyBrowser: async ({ origin, cookies, environment, db, projectId }) => {
    const context = await browser.createBrowserContext();
    const directory = dirname(environment.DATABASE_URL.slice(5));
    await context.setDownloadBehavior({ policy: "allow", downloadPath: directory });
    await context.setCookie({ name: "authjs.session-token", value: cookies.alice, domain: "127.0.0.1", path: "/", httpOnly: true });
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    page.on("request", r => {
      if ((r.url() + r.postData()).includes("LOCAL_REVIEW_TEXT")) errors.push("Review text left the page");
    });
    const click = async (text) => {
      const target = await page.waitForFunction(label => Array.from(globalThis.document.querySelectorAll("button"))
        .find(b => b.textContent.trim() === label && !b.disabled), { timeout: 5000 }, text);
      await target.asElement().click();
    };
    const shot = async (name) => {
      if (process.env.AEGIFY_UI_ARTIFACTS) await page.screenshot({ path: join(process.env.AEGIFY_UI_ARTIFACTS, name + ".png") });
    };
    const fit = async (width) => {
      await page.setViewport({ width, height: 920 });
      await page.waitForFunction(() => {
        const main = globalThis.document.querySelector("#workspace");
        return main.scrollWidth <= main.clientWidth;
      }, { timeout: 3000 });
    };
    await page.setViewport({ width: 1440, height: 920 });
    await page.goto(origin + "/code-review", { waitUntil: "networkidle0" });
    await page.waitForSelector('a[href="/code-review"][aria-current="page"]');
    await shot("review-input");
    await click("Load example");
    await click("Start review");
    await page.waitForSelector('[aria-label="Changed files"]');
    await shot("review-desktop");
    await click("Use as comment");
    await page.type("form textarea", " LOCAL_REVIEW_TEXT");
    await click("Save comment");
    await click("Mark reviewed");
    await page.click('nav[aria-label="Changed files"] button:last-of-type');
    await click("Mark reviewed");
    const approved = () => page.evaluate(() => Array.from(globalThis.document.querySelectorAll("button"))
      .some(b => b.textContent.trim() === "Approve" && !b.disabled));
    assert.equal(await approved(), false);
    await page.click('nav[aria-label="Changed files"] button:first-of-type');
    await click("Resolve");
    assert.equal(await approved(), true);
    await click("Approve");
    await click("Download Markdown");
    const report = join(directory, "code-review.md");
    for (let i = 0; i < 50 && !await readFile(report, "utf8").catch(() => ""); i++) {
      await new Promise(resolve => globalThis.setTimeout(resolve, 100));
    }
    const output = await readFile(report, "utf8");
    assert.match(output, /Code review — Approve/);
    assert.match(output, /Proposed line 11/);
    assert.match(output, /LOCAL_REVIEW_TEXT/);
    assert.doesNotMatch(output, /count.toLocaleString/);
    await click("Reopen");
    assert.equal(await approved(), false);
    await click("Dark mode");
    for (const width of [1440, 820, 390, 320]) await fit(width);
    await fit(390);
    await page.evaluate(() => globalThis.document.querySelector("#workspace").scrollTo(0, 0));
    await shot("review-mobile-dark");
    await page.close();

    const imported = await context.newPage();
    await imported.goto(origin + "/code-review", { waitUntil: "networkidle0" });
    const patch = join(directory, "test.diff");
    await writeFile(patch, Array.from({ length: 8 }, (_, i) =>
      "--- a/file-" + i + ".ts\n+++ b/file-" + i + ".ts\n@@ -1 +1 @@\n-a\n+LOCAL_REVIEW_TEXT\n").join(""));
    await (await imported.$('input[type="file"]')).uploadFile(patch);
    await imported.locator("::-p-text(Start review)").click();
    await imported.type('input[type="search"]', "file-6");
    assert.equal(await imported.$$eval('nav[aria-label="Changed files"] button', buttons => buttons.length), 1);
    await imported.click('nav[aria-label="Changed files"] button');
    await imported.click('button[aria-label="Comment on Original line 1"]');
    await imported.type('form textarea', "Explain the removal");
    await imported.locator("::-p-text(Save comment)").click();
    await imported.waitForSelector('button[aria-label="Edit comment on Original line 1"]');
    await imported.close();

    const scan = await db.scan.create({ data: { projectId, repository: "local-example", status: "completed" } });
    const finding = await db.finding.create({ data: {
      scanId: scan.id, filePath: "src/format.ts", ruleId: "TEST", ruleName: "Format results",
      severity: "low", message: "Format the value.", lineStart: 82, lineEnd: 82, codeSnippet: "return count;",
      llmAnalysis: JSON.stringify({ verdict: "needs_review", analysis: "Check output type.", fixedCode: "return String(count);" }),
    } });
    const detail = await context.newPage();
    await detail.goto(origin + "/findings/" + finding.id, { waitUntil: "networkidle0" });
    await detail.locator("::-p-text(Review this change)").click();
    await detail.waitForSelector('button[aria-label="Comment on Proposed line 1"]');
    assert.match(await detail.$eval("details[open] section", el => el.innerText), /src\/format.ts/);
    await detail.close();
    await context.setCookie({ name: "aegify-locale", value: "ko", domain: "127.0.0.1", path: "/", httpOnly: true });
    const ko = await context.newPage();
    await ko.setViewport({ width: 390, height: 920 });
    await ko.goto(origin + "/code-review", { waitUntil: "networkidle0" });
    assert.equal(await ko.$eval("h1", h => h.textContent), "코드 리뷰");
    await ko.type('textarea[aria-label="통합 diff"]', "bad");
    await ko.locator("::-p-text(리뷰 시작)").click();
    await ko.waitForSelector('[role="alert"]');
    await ko.locator("::-p-text(코드 비교)").click();
    await ko.type("label:first-of-type textarea", "a");
    await ko.type("label:last-of-type textarea", "b");
    await ko.locator("::-p-text(리뷰 시작)").click();
    await ko.waitForSelector("[data-change=add]");
    assert.ok(await ko.$eval("#workspace", m => m.scrollWidth <= m.clientWidth));
    if (process.env.AEGIFY_UI_ARTIFACTS) await ko.screenshot({ path: join(process.env.AEGIFY_UI_ARTIFACTS, "review-ko-mobile.png") });
    assert.deepEqual(errors, []);
    await context.close();
  } });
} finally {
  await browser.close();
}
