import assert from "node:assert/strict";

export async function checkFindingFlowPath(page, db, origin, call, projectId) {
  const paths = ["app/labels.ts", "shared/views/labels.ts", "lib/format.ts"];
  const locations = Array.from({ length: 12 }, (_, index) => {
    const text = index === 0 ? "source: label" : index === 11 ? "sink: title" : "assignment: display";
    const physicalLocation = {
      artifactLocation: { uri: paths[index % paths.length] },
      region: { startLine: 10 + index, ...(index === 11 ? { snippet: { text: "return title;" } } : {}) },
    };
    return { location: { message: { text }, physicalLocation } };
  });
  const report = { version: "2.1.0", runs: [{ tool: { driver: { name: "Flow diagram fixture",
    rules: [{ id: "LABEL-FLOW-TEST", name: "Review a recorded label flow" }] } },
    results: [{ ruleId: "LABEL-FLOW-TEST", level: "note", message: { text: "Review recorded label transformations." },
      locations: [locations[11].location], codeFlows: [{ threadFlows: [{ locations }] }] }] }] };
  const receipt = await call("/api/upload?projectId=" + projectId, { method: "POST", body: report });
  try {
    const finding = await db.finding.findFirstOrThrow({ where: { scanId: receipt.scanId } });
    assert.equal(JSON.parse(finding.taintFlow).length, 12);
    await page.goto(origin + "/findings/" + finding.id);
    const tab = await page.waitForSelector('[aria-label="Evidence views"] [role="tab"][id$="flow"]');
    assert.match(await tab.evaluate((el) => el.textContent), /12/);
    await tab.click();
    const track = 'ol[aria-label="Recorded flow path"]';
    const rows = 'ol[aria-label="Recorded flow steps"]';
    const node = (index) => track + ' [data-step-index="' + index + '"]';
    await page.waitForSelector(node(0));
    assert.equal(await page.$$eval(rows + " > li", (items) => items.length), 12);
    assert.equal(await page.$$eval(track + " [data-step-index]", (items) => items.length), 5);
    assert.match(await page.$eval(track, (item) => item.innerText), /\+7 steps/);
    await page.focus(node(0));
    await page.keyboard.press("ArrowRight");
    await page.waitForFunction((selector) => globalThis.document.activeElement?.matches(selector), {}, node(1));
    assert.match(await page.$eval(node(1), (button) => button.getAttribute("aria-label")), /shared\/views\/labels.ts, line 11/);
    assert.match(await page.$eval(node(1), (button) => button.innerText), /shared\/views\/labels.ts/);
    await page.keyboard.press("Enter");
    assert.ok(await page.$eval(rows + " > li:nth-child(2)", (row) => row === globalThis.document.activeElement
      && row.getAttribute("aria-current") === "step"));
    await page.focus(node(1));
    await page.keyboard.press("End");
    await page.waitForFunction((selector) => globalThis.document.activeElement?.matches(selector), {}, node(11));
    await page.keyboard.press("Home");
    await page.waitForFunction((selector) => globalThis.document.activeElement?.matches(selector), {}, node(0));
    await page.locator(track + ' button[title="Show omitted steps"]').click();
    await page.waitForFunction((selector) => globalThis.document.activeElement?.matches(selector), {}, node(4));
    for (const width of [1440, 820, 390, 320]) {
      await page.setViewport({ width, height: 900 });
      assert.ok(await page.$eval(track, (el) => el.scrollWidth <= el.clientWidth + 1));
    }
    await page.click(node(11));
    await page.waitForFunction((selector) => globalThis.document.activeElement === globalThis.document.querySelector(selector), {}, rows + " > li:last-child");
    await page.locator(rows + ' button[aria-label="Show source line 21 in lib/format.ts"]').click();
    await page.waitForSelector('[data-source-line="21"] button[aria-current="location"]');
  } finally {
    await db.scan.delete({ where: { id: receipt.scanId } });
    await page.setViewport({ width: 1280, height: 900 });
  }
}
