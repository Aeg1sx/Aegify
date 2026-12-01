import assert from "node:assert/strict";
import { test } from "node:test";
import { koSupplement } from "./i18n-ko-supplement.ts";
import { korean } from "./i18n-ko.ts";
import { dateFormatter, isLocale, translationsFor } from "./i18n.ts";

test("only supported cookie values select a language", () => {
  for (const value of [null, undefined, "", "fr", "__proto__", ["ko"]]) {
    assert.equal(isLocale(value), false);
    assert.equal(translationsFor(value).t("Settings"), "Settings");
  }
  assert.equal(translationsFor("ko").t("Settings"), "설정");
  assert.equal(translationsFor("en").t("Settings"), "Settings");
});

test("Korean messages preserve every named slot and raw evidence value", () => {
  const slots = (message: string) => [...message.matchAll(/\{(\w+)\}/g)].map(match => match[1]).sort();
  for (const [english, translated] of Object.entries({ ...koSupplement, ...korean })) {
    assert.deepEqual(slots(translated), slots(english), english);
  }
  const evidence = "teams/Settings/{record}/src/account.ts";
  assert.equal(translationsFor("ko").t("Inspect {repository}", {repository: evidence}), evidence + " 살펴보기");
  assert.equal(translationsFor("ko").t("constructor"), "constructor");
  assert.equal(translationsFor("ko").t("Page {page} of {pages}", {page: 2, pages: 4}), "전체 4페이지 중 2페이지");
});

test("date formatting follows the selected language", () => {
  const format = dateFormatter({year: "numeric", month: "long", timeZone: "UTC"});
  const date = new Date("2026-12-01T00:00:00Z");
  assert.match(format.ko.format(date), /12월/);
  assert.match(format.en.format(date), /December/);
});
