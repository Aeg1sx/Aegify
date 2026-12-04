import assert from "node:assert/strict";
import { checkDetailLanguages } from "./detail-language-browser-check.mjs";
import { URL } from "node:url";
import { checkGraphEndpointLanguages } from "./graph-endpoint-language-browser-check.mjs";
import { gatewayStorage, linkedGatewayDetails, parseGatewayInventory } from "../src/lib/gateway-inventory.ts";

export async function checkDashboardLanguages(browser, origin, sessions, db, projectId) {
  const context = await browser.createBrowserContext();
  const scan = await db.scan.create({data: {projectId, repository: "sample/Settings", status: "completed"}});
  try {
    const inventory = parseGatewayInventory({
      version: 1, digest: "d".repeat(64), input_status: "processed", omitted_files: 0, omitted_routes: 0,
      files: [{repository_id: "edge", path: "deploy/kong.yaml", sha256: "e".repeat(64), diagnostics: [], routes: [{
        schema_path: "kong.3.0", document: 1, line: 4, route_name: "orders", status: "resolved",
        reason: "manifest_service_name", repository_ids: ["Settings"], coordinates: {
          external_hosts: ["edge.example.test"], methods: ["GET"], upstream_paths: ["/v1/**"],
          handlers: [{method:"GET", path:"/v1/orders", module_path:"src/Orders.java", line:30}],
          upstream_host: "orders.internal.example", host_status: "recorded", api_paths: ["/Settings/orders"], withheld_paths: 0, truncated_paths: 0,
        },
      }]}],
    });
    assert.ok(inventory);
    const handler = await db.endpoint.create({data: {scanId: scan.id, repositoryId:"Settings",
      filePath:"/ci/src/Orders.java", handlerFunction:"Orders.read", method:"GET", path:"/v1/orders", lineStart:30}});
    const data = gatewayStorage(inventory).data;
    data.details = linkedGatewayDetails(inventory, data.details, [handler], new Map([
      [handler.filePath, {repositoryId:handler.repositoryId, modulePath:"src/Orders.java"}],
    ]));
    await db.scanGatewayInventory.create({data: {scanId: scan.id, ...data}});
    const file = "src/Settings/account.ts";
    const code = "const output = Settings;";
    const finding = await db.finding.create({data: {scanId: scan.id, ruleId: "LANG-STATIC", ruleName: "Settings",
      severity: "high", filePath: file, lineStart: 1, lineEnd: 1, message: "Recorded workspace evidence",
      codeSnippet: code, taintFlow: JSON.stringify([{file, line: 1, message: "source: Settings"}, {file, line: 1, message: "sink: output"}])}});
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", error => errors.push(new URL(page.url()).pathname + " " + error.message));
    await page.setViewport({width: 1280, height: 900});
    const open = path => page.goto(origin + path, {waitUntil: "domcontentloaded"});
    const text = value => page.waitForFunction(expected => globalThis.document.body.innerText.includes(expected), {}, value);
    const language = value => page.waitForFunction(expected => globalThis.document.documentElement.lang === expected, {}, value);
    const select = async (value, scope = "") => {
      await page.locator(scope + 'button[name="locale"][value="' + value + '"]').click();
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
    const sessionCookie = value => ({name: "authjs.session-token", value, domain: new URL(origin).hostname, path: "/", httpOnly: true, sameSite: "Lax"});
    const withWorkspaceAdmin = async run => {
      const adminContext = await browser.createBrowserContext();
      try {
        await adminContext.setCookie(sessionCookie(sessions.workspaceAdmin), preference);
        const adminPage = await adminContext.newPage();
        adminPage.on("pageerror", error => errors.push(new URL(adminPage.url()).pathname + " " + error.message));
        await run(adminPage);
      } finally { await adminContext.close(); }
    };
    await context.setCookie(sessionCookie(sessions.projectMember));
    await open("/");
    await text("보안 개요");
    const mapHtml = await (await open("/service-map?scanId=" + scan.id)).text();
    assert.ok(mapHtml.includes("<title>deploy/kong.yaml → Settings</title>"));
    await text("게이트웨이 경로와 연결된 업스트림 저장소");
    await text("업스트림 호스트");
    await text("orders.internal.example");
    await text("edge.example.test");
    await text("전달 경로 패턴");
    await text("src/Orders.java:30");
    await text("/Settings/orders");
    const handlerLink = 'a[href="/endpoints/' + handler.id + '"]';
    assert.equal(await page.$eval(handlerLink, link => link.textContent), "src/Orders.java:30");
    await page.click(handlerLink);
    await page.waitForFunction(path => globalThis.location.pathname === path, {}, "/endpoints/" + handler.id);
    await text("Orders.read");
    await open("/audit?actor=Settings&action=locale.fixture");
    await text("감사 로그");
    assert.equal(await page.$eval('input[name="actor"]', input => input.value), "Settings");
    assert.equal(await page.$eval('input[name="action"]', input => input.value), "locale.fixture");
    await text("행위자 ID");
    await text("조건에 맞는 이벤트가 없습니다");
    await checkDetailLanguages(page, origin, db, scan.id, finding.id, withWorkspaceAdmin);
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
    assert.deepEqual(await page.$$eval("#finding-inspector .flow-description code", nodes => nodes.map(node => node.textContent)), ["Settings", "output"]);
    assert.equal(await page.$eval(".finding-summary button", el => el.textContent), "Settings");
    await page.setViewport({width: 390, height: 844});
    const menu = 'button[aria-label="탐색 메뉴 열기"]';
    await page.waitForSelector(menu, {visible: true});
    await page.click(menu);
    await page.waitForSelector('[role="dialog"] button[name="locale"]', {visible: true});
    await select("en", '[role="dialog"] ');
    assert.equal(new URL(page.url()).searchParams.get("ruleId"), "LANG-STATIC");
    await text("Findings");
    await page.reload({waitUntil: "domcontentloaded"});
    await language("en");
    await text(file);
    await open("/findings/" + finding.id);
    await text("Finding evidence");
    await checkGraphEndpointLanguages({ page, db, scanId: scan.id, projectId, open, text, select });
    assert.deepEqual(errors, []);
  } finally {
    await context.close();
    await db.scan.delete({where: {id: scan.id}});
  }
}
