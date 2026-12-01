"use client";

import { useI18n } from "@/components/locale-provider";
import type { AIReviewEvidenceView } from "@/lib/ai-review-evidence";

const STOP_LABELS: Record<string, string> = {
  final_review: "Review returned",
  tool_limit: "Tool budget reached",
  round_limit: "Round budget reached",
  prompt_limit: "Prompt budget reached",
  evidence_limit: "Evidence budget reached",
  invalid_citation: "Unsupported source reference",
  invalid_response: "Invalid model response",
  model_error: "Model unavailable",
};

export function AIToolEvidence({ evidence }: { evidence: AIReviewEvidenceView }) {
  const { locale, t } = useI18n();
  if (!evidence.tools.length && !evidence.references.length && !evidence.modelCalls && !evidence.stopReason) return null;
  return (
    <section aria-label={t("AI source evidence and tool activity")} className="space-y-4 rounded-xl border p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h4 className="text-sm font-semibold">{t("Source evidence & tool activity")}</h4>
          <p className="mt-1 text-xs text-muted-foreground">
            {evidence.model || t("Scanner reviewer")} · {t("{count} model calls · {tools} tool calls", { count: evidence.modelCalls, tools: evidence.tools.length })}
          </p>
        </div>
        {evidence.stopReason && <span className="rounded-full bg-muted px-2.5 py-1 text-xs">{STOP_LABELS[evidence.stopReason] || t("Review stopped")}</span>}
      </div>
      <p className="text-xs text-muted-foreground">{t("Source references identify the code read during this review. They do not establish runtime impact.")}</p>
      {evidence.references.length > 0 ? (
        <div className="space-y-2" aria-label={t("Source references")}>
          {evidence.references.map((reference, index) => (
            <details key={`${reference.id}-${index}`} className="group rounded-lg border bg-muted/20">
              <summary className="cursor-pointer px-3 py-2 text-xs">
                <span className="font-mono break-all">{reference.repository} / {reference.path}:{reference.lineStart}–{reference.lineEnd}</span>
                <span className="ml-2 text-muted-foreground">{reference.requestId} {t("· Read code")}</span>
              </summary>
              <div className="space-y-2 border-t p-3">
                {reference.excerpt ? <pre className="max-h-72 overflow-auto rounded-md bg-muted p-3 text-xs">{reference.excerpt.split("\n").map((line, offset) => `${String(reference.lineStart + offset).padStart(4)}  ${line}`).join("\n")}</pre>
                  : <p className="text-xs text-muted-foreground">{t("The matching source excerpt was not retained in this report.")}</p>}
                <p className="break-all font-mono text-[11px] text-muted-foreground">{t("Source:")} {reference.sourceDigest}</p>
                <p className="break-all font-mono text-[11px] text-muted-foreground">{t("Excerpt:")} {reference.excerptDigest}</p>
              </div>
            </details>
          ))}
        </div>
      ) : <p className="text-xs text-muted-foreground">{t("No source references retained. Inspect the evidence gaps before triage.")}</p>}
      <div className="space-y-1.5" aria-label={t("Tool activity")}>
        {evidence.tools.map((tool, index) => (
          <details key={`${tool.requestId}-${index}`} className="rounded-md border">
            <summary className="cursor-pointer px-3 py-2 text-xs">
              <span className="font-mono">{tool.requestId || `Tool ${index + 1}`} · {tool.name}</span>
              <span className={`ml-2 ${!tool.ok || tool.truncated ? "text-amber-700 dark:text-amber-400" : "text-muted-foreground"}`}>
                {!tool.ok ? t("Failed") : tool.truncated ? t("Truncated") : t("Returned")}{tool.cached ? t(" · Cached") : ""} · {tool.durationMs.toFixed(1)} ms
              </span>
            </summary>
            <div className="space-y-2 border-t p-3 text-xs">
              <p>{t("Round")} {tool.round}{tool.summary ? ` · ${tool.summary}` : ""}</p>
              <pre className="max-h-48 overflow-auto rounded-md bg-muted p-3">{tool.arguments}</pre>
              {tool.inputDigest && <p className="break-all font-mono text-[11px] text-muted-foreground">{t("Input:")} {tool.inputDigest}</p>}
              {tool.outputDigest && <p className="break-all font-mono text-[11px] text-muted-foreground">{t("Result:")} {tool.outputDigest}</p>}
            </div>
          </details>
        ))}
      </div>
      {(evidence.sourceManifest || evidence.promptDigest) && <details className="text-xs text-muted-foreground">
        <summary className="cursor-pointer">{t("Review provenance")}</summary>
        <div className="mt-2 space-y-1 break-all font-mono text-[11px]">
          {evidence.sourceManifest && <p>{t("Source manifest:")} {evidence.sourceManifest}</p>}
          {evidence.promptDigest && <p>{t("Prompt:")} {evidence.promptDigest}</p>}
          <p>{t("Prompt bytes across calls:")} {evidence.promptBytes.toLocaleString(locale)}</p>
        </div>
      </details>}
    </section>
  );
}
