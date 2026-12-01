import assert from "node:assert/strict";
import { URL } from "node:url";

export async function checkDashboardLanguages(browser, origin, session, db, projectId) {
  const context = await browser.createBrowserContext();
  const scan = await db.scan.create({data: {projectId, repository: "sample/Settings", status: "completed"}});
  try {
    const file = "src/Settings/account.ts";
    const code = "const output = Settings;";
    const finding = await db.finding.create({data: {scanId: scan.id, ruleId: "LANG-STATIC", ruleName: "Settings",
      severity: "high", filePath: file, lineStart: 1, lineEnd: 1, message: "Recorded workspace evidence",
      codeSnippet: code, taintFlow: JSON.stringify([{file, line: 1, message: "source: Settings"}, {file, line: 1, message: "sink: output"}])}});
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", error => errors.push(String(error)));
    await page.setViewport({width: 1280, height: 900});
    const open = path => page.goto(origin + path, {waitUntil: "domcontentloaded"});
    const text = value => page.waitForFunction(expected => globalThis.document.body.innerText.includes(expected), {}, value);
    const language = value => page.waitForFunction(expected => globalThis.document.documentElement.lang === expected, {}, value);
    const select = async value => {
      await page.click('button[name="locale"][value="' + value + '"]');
      await language(value);
    };

    await open("/auth/signin");
    await language("en");
    await text("Sign in to Aegify");
    await select("ko");
    await text("Aegify 로그인");
    const preference = (await context.cookies()).find(cookie => cookie.name === "aegify-locale");
    assert.equal(preference?.value, "ko");
    assert.equal(preference?.httpOnly, true);
    assert.ok(preference.expires > Date.now() / 1000);
    const html = await (await open("/auth/request-access")).text();
    assert.match(html, /<html[^>]+lang="ko"/);
    assert.match(html, /계정 만들기/);
    await context.setCookie({name: "authjs.session-token", value: session, domain: new URL(origin).hostname, path: "/", httpOnly: true, sameSite: "Lax"});
    await open("/");
    await text("보안 개요");
    await open("/service-map");
    await text("게이트웨이 경로와 연결된 업스트림 저장소");
    await open("/scans/" + scan.id);
    await text("sample/Settings");
    await text("스캔 기록");
    await open("/findings?ruleId=LANG-STATIC");
    await text("탐지 결과");
    await text(file);
    await page.click(".finding-summary button");
    await text("탐지 근거");
    await text("API 경로");
    await page.click('[role="tab"][id$="flow"]');
    await text("기록된 정적 데이터 흐름");
    assert.ok(await page.$('[aria-label="기록된 데이터 흐름 경로"] [data-step-index="0"]'));
    assert.ok((await page.$eval("#finding-inspector", el => el.innerText)).includes("Settings"));
    assert.equal(await page.$eval(".finding-summary button", el => el.textContent), "Settings");
    await select("en");
    assert.equal(new URL(page.url()).searchParams.get("ruleId"), "LANG-STATIC");
    await text("Findings");
    await page.reload({waitUntil: "domcontentloaded"});
    await language("en");
    await text(file);
    await open("/findings/" + finding.id);
    await text("Finding evidence");
    assert.deepEqual(errors, []);
  } finally {
    await context.close();
    await db.scan.delete({where: {id: scan.id}});
  }
}
