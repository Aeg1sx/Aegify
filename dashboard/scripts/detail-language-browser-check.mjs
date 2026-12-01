import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

export async function checkDetailLanguages(page, origin, db, scanId, findingId, withWorkspaceAdmin) {
  const originalUrl = page.url();
  const ruleId = "LANG-DETAIL-" + randomUUID();
  const literalName = "Settings";
  await db.rule.create({data: {id: ruleId, name: literalName, severity: "low", description: "User-authored English description"}});
  try {
    const run = await db.agentRun.create({data: {scanId, status: "completed", currentRole: "static", stages: {create: [
      { sequence: 1, role: "static", agentCode: "review", agentName: "Original agent name", status: "completed",
        evidenceIds: JSON.stringify(["Evidence/Settings"]), summary: "Original static review summary" },
    ]}}});
    const open = path => page.goto(origin + path, {waitUntil: "domcontentloaded"});
    const text = expected => page.waitForFunction(value => globalThis.document.body.innerText.includes(value), {}, expected);
    await open("/rules/" + ruleId);
    await text("이 규칙을 보려면 워크스페이스 관리자 권한이 필요합니다.");
    await withWorkspaceAdmin(async adminPage => {
      await adminPage.goto(origin + "/rules/new", {waitUntil: "domcontentloaded"});
      await adminPage.waitForSelector('textarea[aria-label="규칙 YAML 편집기"]');
      assert.ok(await adminPage.$eval("h1", el => el.textContent.includes("규칙 만들기")));
      assert.ok(await adminPage.$eval("#rule-id", input => input.labels[0].textContent.includes("규칙 ID")));
      const [response] = await Promise.all([
        adminPage.waitForResponse(result => result.url() === origin + "/api/rules/" + ruleId),
        adminPage.goto(origin + "/rules/" + ruleId, {waitUntil: "domcontentloaded"}),
      ]);
      assert.equal(response.status(), 200);
      await adminPage.waitForSelector("#rule-definition");
      assert.equal(await adminPage.$eval("#rule-definition", el => el.textContent), "규칙 정의");
      assert.equal(await adminPage.$eval("h1", el => el.textContent), literalName);
      assert.ok(await adminPage.$eval("article", el => el.innerText.includes("User-authored English description")));
    });
    await open("/findings/" + findingId + "/report");
    await text("탐지 보고서");
    await text("스캔 범위");
    await text("수정 지침");
    await text("src/Settings/account.ts");
    await open("/agents/" + run.id);
    await text("정적 분석");
    await text("Original static review summary");
    assert.ok(await page.$('[role="tablist"][aria-label="검토 단계"]'));
  } finally {
    await db.rule.delete({where:{id:ruleId}});
    await page.goto(originalUrl, {waitUntil:"domcontentloaded"});
  }
}
