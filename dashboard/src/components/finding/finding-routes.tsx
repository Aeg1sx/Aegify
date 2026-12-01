"use client";

import { useI18n } from "@/components/locale-provider";
import Link from "next/link";
import { useEffect, useState } from "react";

type SourceRoute = { id: string; method: string; path: string; framework: string };
type RouteState = { handlers: SourceRoute[]; hasMore: boolean };

export function FindingRoutes({ findingId }: { findingId: string }) {
  const { t } = useI18n();
  const [state, setState] = useState<RouteState | "error" | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch("/api/findings/" + encodeURIComponent(findingId) + "?view=handlers", {signal:controller.signal, cache:"no-store"});
        if (!response.ok) throw new Error();
        const data: RouteState = await response.json();
        if (!controller.signal.aborted) setState(data);
      } catch {
        if (!controller.signal.aborted) setState("error");
      }
    }
    void load();
    return () => controller.abort();
  }, [findingId, attempt]);

  return <section className="source-route-list" aria-label={t("API paths")}>
    <h3>{t("API paths")}</h3>
    {state === "error" ? <p>{t("Couldn’t load API paths.")} <button type="button" onClick={() => {setState(null);setAttempt(n => n + 1);}}>{t("Retry")}</button></p> :
      !state ? <p role="status">{t("Loading routes…")}</p> :
      !state.handlers.length ? <p>{t("No recorded handler overlaps these source lines.")}</p> : <>
        <ul>{state.handlers.map(route => <li key={route.id}><Link href={"/endpoints/" + route.id}>
          <b>{route.method}</b><code>{route.path}</code><span>{route.framework}</span></Link></li>)}</ul>
        {state.hasMore && <p>{t("Showing the first five matching handlers.")}</p>}
      </>}
  </section>;
}
