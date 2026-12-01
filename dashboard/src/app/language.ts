"use server";

import { cookies } from "next/headers";
import { isLocale, localeCookie } from "@/lib/i18n";

export async function changeLanguage(formData: FormData) {
  const locale = formData.get("locale");
  if (!isLocale(locale)) return;
  (await cookies()).set(localeCookie, locale, {
    path: "/", httpOnly: true, sameSite: "lax", maxAge: 60 * 60 * 24 * 365,
  });
}
