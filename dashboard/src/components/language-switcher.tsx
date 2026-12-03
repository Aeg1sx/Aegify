"use client";

import { Languages } from "lucide-react";
import { changeLanguage } from "@/app/language";
import { useI18n } from "./locale-provider";

export function LanguageSwitcher() {
  const { locale } = useI18n();
  const next = locale === "en" ? "ko" : "en";
  return <form action={changeLanguage}>
    <button type="submit" name="locale" value={next} lang={next}
      title={next === "ko" ? "한국어로 보기" : "Switch to English"}
      aria-label={next === "ko" ? "한국어로 보기" : "Switch to English"}
      className="inline-flex min-h-11 items-center gap-2 rounded-md px-3 text-sm text-muted-foreground hover:bg-accent hover:text-foreground">
      <Languages aria-hidden className="size-4" /><span>{next === "ko" ? "한국어" : "English"}</span>
    </button>
  </form>;
}
