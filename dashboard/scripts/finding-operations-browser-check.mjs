import assert from "node:assert/strict";

export async function checkFindingOperations(page, db, origin, call) {
  const project = await db.project.create({ data: { name: "Policy browser fixture", members: { create: [
    { userId: "alice", role: "admin" }, { userId: "bob", role: "viewer" },
  ] } } });
  const endpoint = "/api/projects/" + project.id + "/operations";
  const url = origin + "/projects/" + project.id + "/operations";
  try {
    await page.goto(url);
    await page.waitForSelector('textarea[name="services"]');
    assert.equal(await page.$eval("main h1", el => el.textContent), "Finding operations");
    await page.type('input[name="high"]', "14");
    await page.type('textarea[name="services"]', "Checkout | orders | src");
    const [response] = await Promise.all([
      page.waitForResponse(r => r.url() === origin + endpoint && r.request().method() === "PUT"),
      page.click('form:has(textarea[name="services"]) button[type="submit"]'),
    ]);
    assert.equal(response.status(), 200);
    await page.waitForFunction(() => globalThis.document.querySelector('p[role="status"]')?.textContent === "Policy saved");
    const saved = (await db.operationsPolicy.findUniqueOrThrow({ where: { projectId: project.id } })).configuration;
    const policy = JSON.parse(saved);
    assert.equal(policy.days.high, 14);
    assert.deepEqual(policy.services[0].sources, [{ repository: "orders", path: "src" }]);
    await call(endpoint, { method: "PUT", user: "bob", body: { previous: saved, policy }, status: 404 });
    await call(endpoint, { method: "PUT", requestOrigin: "https://another.example.test", body: { previous: saved, policy }, status: 403 });
    await call(endpoint, { method: "PUT", body: { previous: "stale", policy }, status: 409 });
    assert.equal(await db.auditEvent.count({ where: { projectId: project.id, action: "project.operations.updated" } }), 1);
    const scope = { repository: "orders", path: "src", files: 3 };
    const base = { projectId: project.id, repository: "commerce", branch: "main" };
    const covered = await db.scan.create({ data: { ...base, commitSha: "a".repeat(40), status: "completed",
      serviceCoverage: { create: { name: "Checkout", scopeDigest: "owned", state: "complete", details: JSON.stringify([{ ...scope, state: "complete" }]) } } } });
    const partial = await db.scan.create({ data: { ...base, status: "partial", serviceCoverage: { create: {
      name: "Checkout", scopeDigest: "owned", state: "needs_review", details: JSON.stringify([{ ...scope, state: "partial", stages: ["discovery"] }]),
    } } } });
    await page.goto(origin + "/service-map?scanId=" + partial.id);
    await page.click("main details summary, section details summary");
    await page.waitForFunction(() => globalThis.document.body.innerText.includes("orders/src"));
    assert.match(await page.$eval("details[open]", el => el.innerText), /discovery/);
    const link = await page.waitForSelector('details[open] a[href="/scans/' + covered.id + '"]');
    assert.equal(await link.evaluate(el => el.textContent), "a".repeat(40));
  } finally {
    await db.scan.deleteMany({ where: { projectId: project.id } });
    await db.project.delete({ where: { id: project.id } });
  }
}
