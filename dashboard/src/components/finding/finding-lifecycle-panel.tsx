"use client";

import { useI18n } from "@/components/locale-provider";
interface TriageEvent {
  id: string;
  fromStatus: string;
  toStatus: string;
  reason: string;
  actor: string;
  createdAt: string;
}

export interface FindingIdentityView {
  firstSeenAt: string;
  lastSeenAt: string;
  occurrenceCount: number;
  absentAt: string | null;
  triageReason: string;
  triageActor: string;
  triageExpiresAt: string | null;
  triageEvents: TriageEvent[];
}

export function FindingLifecyclePanel({ baselineState, identity }: {
  baselineState: string;
  identity: FindingIdentityView | null;
}) {
  const { locale, t } = useI18n();
  return (
    <div className="space-y-3">
      <dl className="finding-facts">
        <div><dt>{t("Baseline change")}</dt><dd className={baselineState === "regressed" ? "font-semibold text-destructive" : "font-medium"}>
          {baselineState ? t(baselineState[0].toUpperCase() + baselineState.slice(1).replaceAll("_", " ")) : t("Unrecorded")}
        </dd></div>
        {identity && <>
          <div><dt>{t("Occurrences")}</dt><dd className="tabular-nums">{identity.occurrenceCount}</dd></div>
          <div><dt>{t("First seen")}</dt><dd><time dateTime={identity.firstSeenAt}>{new Date(identity.firstSeenAt).toLocaleString(locale)}</time></dd></div>
          <div><dt>{t("Last seen")}</dt><dd><time dateTime={identity.lastSeenAt}>{new Date(identity.lastSeenAt).toLocaleString(locale)}</time></dd></div>
          {identity.absentAt && <div><dt>{t("Absent since")}</dt><dd><time dateTime={identity.absentAt}>{new Date(identity.absentAt).toLocaleString(locale)}</time></dd></div>}
        </>}
      </dl>
      {!identity && <p className="text-sm text-muted-foreground">{t("No linked observations in other scans.")}</p>}
      {identity?.triageReason && <div className="space-y-1 text-sm">
        <h3 className="font-semibold">{t("Current triage rationale")}</h3>
        <p className="whitespace-pre-wrap wrap-anywhere">{identity.triageReason}</p>
        <p className="text-xs text-muted-foreground">{[identity.triageActor, identity.triageExpiresAt && `Expires ${new Date(identity.triageExpiresAt).toLocaleDateString(locale)}`].filter(Boolean).join(" · ")}</p>
      </div>}
      {identity && identity.triageEvents.length > 0 && <div>
        <h3 className="font-semibold text-sm">{t("Audit trail")}</h3>
        <ol className="mt-2 max-h-56 overflow-auto border-t border-border" aria-label={t("Triage events")} tabIndex={0}>
          {identity.triageEvents.map((event) => <li key={event.id} className="space-y-1 border-b border-border py-2 text-sm wrap-anywhere">
            <p>{event.fromStatus.replaceAll("_", " ")} → {event.toStatus.replaceAll("_", " ")}</p>
            {event.reason && <p className="whitespace-pre-wrap">{event.reason}</p>}
            <p className="text-xs text-muted-foreground">{event.actor} · <time dateTime={event.createdAt}>{new Date(event.createdAt).toLocaleString(locale)}</time></p>
          </li>)}
        </ol>
      </div>}
    </div>
  );
}
