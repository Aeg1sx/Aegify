"use client";

import { useI18n } from "@/components/locale-provider";
import Link from "next/link";

export function WorkspaceBrand({ signIn = false, onNavigate }: { signIn?: boolean; onNavigate?: () => void }) {
  const { t } = useI18n();
  return <Link href={signIn ? "/auth/signin" : "/"} onClick={onNavigate} aria-label={signIn ? t("Aegify sign in") : t("Aegify overview")} className="inline-flex min-h-11 items-center gap-2.5">
    <svg aria-hidden className="aegify-mark size-7 shrink-0" viewBox="0 0 32 32" fill="currentColor">
      <path d="M2 27 13 5h6L8 27H2Zm13-9 4-8 11 17h-7l-4-7-2 4h-5l3-6Z" />
    </svg>
    <span className="brand-name text-[1.45rem] font-semibold tracking-[-0.045em]">Aegify</span>
  </Link>;
}
