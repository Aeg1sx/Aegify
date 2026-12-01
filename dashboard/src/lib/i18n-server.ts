import { cookies } from "next/headers";
import { localeCookie, translationsFor } from "./i18n.ts";

export async function getTranslator() {
  const cookieStore = await cookies();
  return translationsFor(cookieStore.get(localeCookie)?.value);
}
