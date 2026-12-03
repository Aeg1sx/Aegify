import assert from "node:assert/strict";
import { join } from "node:path";
import process from "node:process";

export async function checkStyledPickers(context, origin) {
  const selector = '[data-slot="styled-select-trigger"][aria-label="Sort findings"]';
  for (const fallback of [false, true]) {
    const page = await context.newPage();
    try {
      if (fallback) {
        await page.evaluateOnNewDocument(() => {
          const supports = globalThis.CSS.supports.bind(globalThis.CSS);
          globalThis.CSS.supports = (...args) => args[0] === "appearance: base-select" ? false : supports(...args);
        });
        await page.setViewport({ width: 390, height: 844 });
      } else {
        await page.setViewport({ width: 1200, height: 820 });
      }
      await page.goto(origin + "/findings");
      await page.waitForSelector((fallback ? "button" : "") + selector, { visible: true });
      await page.click(selector);
      const native = await page.$eval(selector, element => element.tagName === "SELECT");
      if (native) {
        await page.waitForSelector("select:open");
        const picker = await page.$eval(selector, el => {
          const computed = globalThis.getComputedStyle(el, "::picker(select)");
          return { appearance: computed.appearance, padding: computed.paddingTop };
        });
        assert.equal(picker.appearance, "base-select");
        assert.ok(parseFloat(picker.padding) > 0);
      } else {
        await page.waitForSelector('[role="listbox"] [role="option"]', { visible: true });
      }
      if (process.env.AEGIFY_UI_ARTIFACTS) await page.screenshot({
        path: join(process.env.AEGIFY_UI_ARTIFACTS, "findings-picker-" + (fallback ? "fallback" : "default") + ".png"),
      });
      await page.keyboard.press("ArrowDown");
      if (!native) await page.waitForFunction(() => globalThis.document.activeElement?.textContent === "Oldest first");
      await page.keyboard.press("Enter");
      await page.waitForFunction(() => new globalThis.URL(globalThis.location.href).searchParams.get("sort") === "oldest");
      await page.focus(selector);
      await page.keyboard.press("Space");
      await page.keyboard.press("Escape");
      await page.waitForFunction(sel => globalThis.document.activeElement === globalThis.document.querySelector(sel)
        && !globalThis.document.querySelector('select:open, [role="listbox"]'), {}, selector);
      if (fallback) {
        await page.goto(origin + "/audit");
        const form = 'form[action="/audit"]';
        await page.waitForSelector(form + ' button[role="combobox"]');
        await page.click(form + ' button[role="combobox"]');
        const project = await page.waitForSelector('[role="option"][data-state="unchecked"]', { visible: true });
        await project.click();
        await page.waitForFunction(sel => Boolean(new globalThis.FormData(globalThis.document.querySelector(sel)).get("projectId")), {}, form);
        const selected = await page.$eval(form, element => new globalThis.FormData(element).get("projectId"));
        assert.ok(selected);
        await page.click(form + ' button[type="submit"]');
        await page.waitForFunction(id => new globalThis.URL(globalThis.location.href).searchParams.get("projectId") === id, {}, selected);
      }
    } finally { await page.close(); }
  }
}
