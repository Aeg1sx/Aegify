"use client";

import { StyledSelect } from "@/components/ui/styled-select";
import { useI18n } from "@/components/locale-provider";
import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { ArrowLeft, Plus, Code } from "lucide-react";
import { RuleEditor } from "@/components/rules/rule-editor";

const YAML_TEMPLATE = `id: AEG-CUSTOM-001
name: Custom Rule Name
description: Describe what this rule detects
severity: medium
confidence: 0.7
languages:
  - python
cwe_id: null
owasp_category: null

# Pattern-based detection
patterns:
  - callee: "dangerous_function"
    args_match: "(user_input|request)"

# Alternative: remove patterns above before enabling taint.
# These selectors filter flows recognized by the scanner models.
# taint:
#   source_types: [http_param, http_body]
#   sink_types: [sql_query]
#   sink_pattern: "execute|query"

message: "Security finding: {sink} called with untrusted input at line {sink_line}"
`;

export default function NewRulePage() {
  const { t } = useI18n();
  const router = useRouter();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [yamlValid, setYamlValid] = useState(false);

  const [form, setForm] = useState({
    id: "",
    name: "",
    severity: "medium",
    cweId: "",
    owaspCategory: "",
    languages: "",
    description: "",
    yamlContent: "",
    enabled: true,
  });

  const update = (field: string, value: string | boolean) => {
    setForm((prev) => ({ ...prev, [field]: value }));
  };

  const loadTemplate = () => {
    update("yamlContent", YAML_TEMPLATE);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");

    if (!form.id.trim() || !form.name.trim()) {
      setError("ID and Name are required");
      return;
    }

    setSaving(true);
    try {
      const res = await fetch("/api/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          id: form.id.trim(),
          name: form.name.trim(),
          severity: form.severity,
          cweId: form.cweId ? parseInt(form.cweId, 10) : null,
          owaspCategory: form.owaspCategory.trim() || null,
          languages: form.languages.trim(),
          description: form.description.trim(),
          yamlContent: form.yamlContent,
          enabled: form.enabled,
        }),
      });

      if (!res.ok) {
        const data = await res.json();
        setError(data.error || "Failed to create rule");
        setSaving(false);
        return;
      }

      const data = await res.json();
      router.push(`/rules/${encodeURIComponent(data.rule.id)}`);
    } catch {
      setError("Network error");
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <Link
        href="/rules"
        className="text-sm text-muted-foreground hover:text-foreground flex items-center gap-1"
      >
        <ArrowLeft className="h-4 w-4" /> {t("Back to rules")}
      </Link>

      <div>
        <h1 className="text-2xl font-bold">{t("Create Rule")}</h1>
        <p className="text-muted-foreground">{t("Add a new security rule")}</p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-6">
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">{t("Rule Metadata")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <label htmlFor="rule-id" className="text-sm font-medium">
                  {t("Rule ID")} <span className="text-red-400">*</span>
                </label>
                <Input
                  id="rule-id"
                  placeholder={t("e.g. AEG-CUSTOM-001")}
                  value={form.id}
                  onChange={(e) => update("id", e.target.value)}
                />
              </div>
              <div className="space-y-2">
                <label htmlFor="rule-name" className="text-sm font-medium">
                  {t("Name")} <span className="text-red-400">*</span>
                </label>
                <Input
                  id="rule-name"
                  placeholder={t("e.g. Hardcoded API Key")}
                  value={form.name}
                  onChange={(e) => update("name", e.target.value)}
                />
              </div>
            </div>

            <div className="space-y-2">
              <label htmlFor="rule-description" className="text-sm font-medium">{t("Description")}</label>
              <textarea
                id="rule-description"
                placeholder={t("Describe what this rule detects and why it matters...")}
                value={form.description}
                onChange={(e) => update("description", e.target.value)}
                className="w-full h-20 rounded-md border border-input bg-background px-3 py-2 text-sm resize-y focus:outline-none focus:ring-1 focus:ring-primary"
              />
            </div>

            <div className="grid grid-cols-3 gap-4">
              <div className="space-y-2">
                <label htmlFor="rule-severity" className="text-sm font-medium">{t("Severity")}</label>
                <StyledSelect
                  id="rule-severity"
                  value={form.severity}
                  onChange={(e) => update("severity", e.target.value)}
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
                >
                  <option value="critical">{t("Critical")}</option>
                  <option value="high">{t("High")}</option>
                  <option value="medium">{t("Medium")}</option>
                  <option value="low">{t("Low")}</option>
                </StyledSelect>
              </div>
              <div className="space-y-2">
                <label htmlFor="rule-cweId" className="text-sm font-medium">CWE ID</label>
                <Input
                  id="rule-cweId"
                  type="number"
                  placeholder={t("e.g. 79")}
                  value={form.cweId}
                  onChange={(e) => update("cweId", e.target.value)}
                />
              </div>
              <div className="space-y-2">
                <label htmlFor="rule-owaspCategory" className="text-sm font-medium">OWASP</label>
                <Input
                  id="rule-owaspCategory"
                  placeholder={t("e.g. A03:2021")}
                  value={form.owaspCategory}
                  onChange={(e) => update("owaspCategory", e.target.value)}
                />
              </div>
            </div>

            <div className="space-y-2">
              <label htmlFor="rule-languages" className="text-sm font-medium">{t("Languages")}</label>
              <Input
                id="rule-languages"
                placeholder={t("e.g. python, javascript (leave empty for all)")}
                value={form.languages}
                onChange={(e) => update("languages", e.target.value)}
              />
            </div>

            <div className="flex items-center gap-2">
              <input
                type="checkbox"
                id="enabled"
                checked={form.enabled}
                onChange={(e) => update("enabled", e.target.checked)}
                className="rounded border-input"
              />
              <label htmlFor="enabled" className="text-sm font-medium">
                {t("Enabled")}
              </label>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle className="text-lg flex items-center gap-2">
                <Code className="h-5 w-5" />
                {t("Rule Definition (YAML)")}
              </CardTitle>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={loadTemplate}
              >
                {t("Load Template")}
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            <RuleEditor value={form.yamlContent} expectedRuleId={form.id || undefined} onChange={(value) => update("yamlContent", value)} onValidityChange={setYamlValid} />
            <p className="text-xs text-muted-foreground mt-2">
              {t("Define detection patterns, taint sources/sinks, and message templates. Click \"Load Template\" for an example structure.")}
            </p>
          </CardContent>
        </Card>

        {error && (
          <div className="text-sm text-red-400 bg-red-400/10 rounded-md px-3 py-2">
            {t(error)}
          </div>
        )}

        <div className="flex items-center gap-3">
          <Button type="submit" disabled={saving || !yamlValid} className="flex items-center gap-2">
            <Plus className="h-4 w-4" />
            {saving ? t("Creating...") : t("Create Rule")}
          </Button>
          <Link href="/rules">
            <Button type="button" variant="outline">
              {t("Cancel")}
            </Button>
          </Link>
        </div>
      </form>
    </div>
  );
}
