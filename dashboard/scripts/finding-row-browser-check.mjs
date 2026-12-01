import assert from "node:assert/strict";

export async function checkFindingRowSelection(page, db, call, origin, projectId) {
  const scan = await db.scan.create({data:{projectId, repository:"sample/store", status:"completed"}});
  try {
    const source = {scanId:scan.id, repositoryId:"store", filePath:"src/orders.py"};
    await db.endpoint.createMany({data:[
      {...source, handlerFunction:"order", method:"GET", path:"/orders/{id}", framework:"Flask", lineStart:3, lineEnd:12},
      {...source, repositoryId:"other", handlerFunction:"other", method:"POST", path:"/private", framework:"Flask", lineStart:3, lineEnd:12},
    ]});
    for (const [ruleName,lineStart] of [["Order route selection",8],["Order row outside handler",20]]) {
      await db.finding.create({data:{...source, ruleName, ruleId:"ROW-CLICK-SAMPLE", message:"Owned UI fixture", severity:"low", lineStart, lineEnd:lineStart}});
    }
    await page.setViewport({width:1280,height:900});
    await page.goto(origin + "/findings?ruleId=ROW-CLICK-SAMPLE");
    const row = async name => (await page.waitForFunction(label =>
      Array.from(globalThis.document.querySelectorAll(".finding-table tbody tr")).find(tr => tr.textContent.includes(label)), {}, name)).asElement();
    const first = await row("Order route selection");
    await (await first.$("td.finding-column")).click();
    const routes = '#finding-inspector [aria-label="API paths"]';
    await page.waitForSelector(routes + " a");
    assert.deepEqual(await page.$$eval(routes + " a code", nodes => nodes.map(node => node.textContent)), ["/orders/{id}"]);
    const second = await row("Order row outside handler");
    await (await second.$('input[type=checkbox]')).click();
    await page.waitForFunction(selector => globalThis.document.querySelector(selector)?.innerText.includes("No recorded handler"), {}, routes);
    assert.ok(await page.$eval("#finding-inspector", el => el.innerText.includes("Order row outside handler")));
    const f = await db.finding.findFirstOrThrow({where:{scanId:scan.id}});
    await call("/api/findings/" + f.id + "?view=handlers",{user:"outside",status:404});
  } finally {
    await db.scan.delete({where:{id:scan.id}});
  }
}
