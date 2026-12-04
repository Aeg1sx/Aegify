"use client";

import { useState, type FormEvent } from "react";
import { useI18n } from "@/components/locale-provider";
import { StyledSelect } from "@/components/ui/styled-select";
import { severities, type OperationsPolicy } from "@/lib/operations-policy";

export function ProjectOperationsPolicy({ projectId, initial }: { projectId: string; initial: OperationsPolicy }) {
  const { t } = useI18n();
  const [previous, setPrevious] = useState(JSON.stringify(initial));
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setBusy(true); setMessage("");
    try {
      const groups = new Map<string, { repository: string; path: string }[]>();
      for (const line of String(data.get("services")).split("\n").filter(s => s.trim())) {
        const parts = line.split("|").map(s => s.trim());
        if (parts.length !== 3) throw new Error(t("Use service | repository | directory on each line."));
        const [name, repository, path] = parts;
        groups.set(name, [...(groups.get(name) || []), { repository, path }]);
      }
      const policy = { approval: data.get("approval"), escalateAfter: Number(data.get("escalateAfter")),
        days: Object.fromEntries(severities.filter(k => data.get(k)).map(k => [k, Number(data.get(k))])),
        services: [...groups].map(([name, sources]) => ({ name, sources })) };
      const response = await fetch("/api/projects/" + projectId + "/operations", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ previous, policy }) });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error);
      setPrevious(result.configuration); setMessage(t("Policy saved"));
    } catch (error) { setMessage(error instanceof Error ? error.message : t("Unable to save policy")); }
    finally { setBusy(false); }
  }
  return <form onSubmit={save} className="space-y-4">
    <label className="block">{t("Require exception approval at or above")} <StyledSelect name="approval" defaultValue={initial.approval}>
      {["off", ...severities].map(level => <option key={level} value={level}>{t(level)}</option>)}</StyledSelect></label>
    <fieldset className="flex flex-wrap gap-3"><legend>{t("Default remediation days by severity")}</legend>
      {severities.map(level => <label key={level}>{t(level)} <input className="w-16" type="number" name={level} min={1} max={365} defaultValue={initial.days[level]}/></label>)}</fieldset>
    <label className="block">{t("Days overdue before escalation")} <input name="escalateAfter" type="number" className="w-16" min={1} max={365} required defaultValue={initial.escalateAfter}/></label>
    <label className="block">{t("Service scopes")}<span className="block text-sm text-muted-foreground">{t("Use service | repository | directory on each line.")} {t("Leave the directory empty for the entire repository.")}</span>
      <textarea name="services" className="mt-1 w-full border p-2 font-mono" rows={3} placeholder="Payments | orders | src" defaultValue={initial.services.flatMap(g => g.sources.map(s => [g.name,s.repository,s.path].join(" | "))).join("\n")} /></label>
    <button type="submit" className="rounded border px-4 py-2" disabled={busy}>{t("Save policy")}</button><p role="status">{message}</p>
  </form>;
}
