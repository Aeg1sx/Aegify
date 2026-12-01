import { koSupplement } from "./i18n-ko-supplement.ts";
import { korean } from "./i18n-ko.ts";

const koreanMessages = { ...koSupplement, ...korean };

export type Locale = "en" | "ko";
export const localeCookie = "aegify-locale";
export function isLocale(value: unknown): value is Locale {
  return value === "en" || value === "ko";
}

type Values = Readonly<Record<string, string | number>>;

function translator(locale: Locale) {
  return {
    locale,
    t(message: string, values?: Values) {
      const template = locale === "ko" && Object.hasOwn(koreanMessages, message) ? koreanMessages[message] : message;
      if (!values) return template;
      return template.replace(/\{(\w+)\}/g, (token, name: string) =>
        Object.hasOwn(values, name) ? String(values[name]) : token);
    },
  };
}

const translations = { en: translator("en"), ko: translator("ko") };
export function translationsFor(value: unknown) {
  return translations[isLocale(value) ? value : "en"];
}

export function dateFormatter(options: Intl.DateTimeFormatOptions) {
  return {
    en: new Intl.DateTimeFormat("en", options),
    ko: new Intl.DateTimeFormat("ko", options),
  };
}
