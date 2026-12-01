import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

async function downloadMetadata(page, directory, endpointId, label) {
  await mkdir(directory);
  await page.browserContext().setDownloadBehavior({ policy: "allow", downloadPath: directory });
  await page.locator("button::-p-text(" + label + ")").click();
  const filename = join(directory, "endpoint-" + endpointId + ".json");
  for (let attempt = 0; attempt < 100; attempt++) {
    try {
      const { exportedAt, ...metadata } = JSON.parse(await readFile(filename, "utf8"));
      assert.ok(Number.isFinite(Date.parse(exportedAt)));
      return metadata;
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      await delay(100);
    }
  }
  assert.fail("Endpoint metadata download did not finish");
}

export async function checkGraphEndpointLanguages({ page, db, scanId, projectId, open, text, select }) {
  const filePath = "src/Settings/account.ts";
  const path = "/Settings/{id}";
  const qualifiedName = filePath + "::Ledger.Settings";
  const entry = await db.callGraphNode.create({ data: {
    scanId, qualifiedName, filePath, lineStart: 1, lineEnd: 5, nodeType: "entry_point", hasFinding: true,
  } });
  const callee = await db.callGraphNode.create({ data: {
    scanId, qualifiedName: filePath + "::post", filePath, lineStart: 6, lineEnd: 8, nodeType: "function",
  } });
  await db.callGraphEdge.create({ data: { scanId, sourceNodeId: entry.id, targetNodeId: callee.id, callSiteLine: 3 } });
  const endpoint = await db.endpoint.create({ data: {
    scanId, repositoryId: "Settings", path, method: "GET", handlerFunction: "Settings", filePath,
    lineStart: 1, lineEnd: 5, framework: "Flask", authRequired: true,
    frontendEvidence: JSON.stringify([{ id: "Evidence", method: "GET", path, filePath, line: 2 }]),
    gatewayEvidence: "{}", parameters: JSON.stringify([{ name: "Settings", location: "query", paramType: "string" }]),
  } });
  const directory = await mkdtemp(join(tmpdir(), "aegify-endpoint-locale-"));
  try {
    await page.setViewport({ width: 1280, height: 900 });
    await open("/endpoints/" + endpoint.id);
    await text("1 readable link");
    const english = await downloadMetadata(page, join(directory, "en"), endpoint.id, "Export metadata");
    assert.equal(english.endpoint.handler, "Settings");
    assert.equal(english.evidence[0].id, "Evidence");
    assert.deepEqual(english.warnings, ["gateway: malformed JSON array; evidence could not be read."]);
    await select("ko");
    await text("확인 가능한 연결 1건");
    await page.locator("summary::-p-text(결과물 품질 알림 1건)").click();
    await text("게이트웨이: JSON 배열이 올바르지 않아 근거를 읽을 수 없습니다.");
    const korean = await downloadMetadata(page, join(directory, "ko"), endpoint.id, "메타데이터 내보내기");
    assert.deepEqual(korean, english);
    await page.locator('[role="tab"]::-p-text(근거)').click();
    await page.waitForSelector('input[aria-label="엔드포인트 근거 검색"]');
    await text(filePath + ":2");
    await text(path);
    await page.locator('[role="tab"]::-p-text(명세)').click();
    await text("탐지된 매개변수");
    assert.equal(await page.$eval("tbody td", node => node.textContent), "Settings");

    await open("/graph/" + scanId);
    await text("소스 파일");
    await text("파일 1개");
    await page.waitForSelector("#graph-symbol-name");
    assert.equal(await page.$eval("#graph-symbol-name", node => node.title), qualifiedName);
    await page.locator('button::-p-text(네트워크)').click();
    const types = 'select[aria-label="네트워크 노드 유형 필터"]';
    await page.waitForSelector(types);
    assert.equal(await page.$eval(types + ' option[value="entry_point"]', node => node.textContent), "진입점");
    await text("심볼 2/2개 · 호출 1/1건");

    await open("/upload");
    await page.waitForSelector('#import-project option[value="' + projectId + '"]');
    await page.select("#import-project", projectId);
    await page.waitForSelector('[aria-label="명령줄에서 가져오기"]');
    await text("AEGIFY_UPLOAD_TOKEN");
    const invalid = join(directory, "Settings.sarif");
    await writeFile(invalid, "{");
    await (await page.$('input[type="file"]')).uploadFile(invalid);
    await text("파일에 올바르지 않은 JSON이 있습니다. 스캐너에서 내보낸 SARIF 보고서를 선택하세요.");
    await text("Settings.sarif");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}
