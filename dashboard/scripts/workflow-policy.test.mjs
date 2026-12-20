// Validate parsed YAML so aliases, inline maps and list-style steps are covered.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { URL } from "node:url";
import { load } from "js-yaml";

const root = new URL("../../.github/workflows/", import.meta.url);
const read = (name) => load(readFileSync(new URL(name, root), "utf8"));
const trusted = "github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')";
const readOnly = { contents: "read" };

function checkWorkflow(name, workflow) {
  const trigger = workflow.on;
  const events = Array.isArray(trigger) ? trigger : typeof trigger === "string" ? [trigger] : Object.keys(trigger);
  for (const event of events) {
    assert.ok(["pull_request", "merge_group", "workflow_call", "schedule", "push",
      "workflow_dispatch", "branch_protection_rule"].includes(event), name + " event " + event);
  }
  const reviews = events.some(event => ["pull_request", "merge_group", "workflow_call"].includes(event));
  if (reviews) {
    assert.doesNotMatch(JSON.stringify(workflow), /\bsecrets\b\s*(?:\.|\[|":)/i, name);
    if (events.includes("workflow_call")) {
      assert.equal(name, "code-scanning.yml");
      assert.equal(workflow.permissions, undefined);
    } else {
      assert.deepEqual(workflow.permissions, readOnly, name);
    }
  }

  for (const [id, job] of Object.entries(workflow.jobs)) {
    const key = name + "/" + id;
    if (reviews) {
      if (["scan-entry.yml/publish", "workflow-security.yml/publish"].includes(key)) {
        assert.equal(job.if, trusted);
        assert.deepEqual(job.permissions, { ...readOnly, "security-events": "write" });
      } else {
        if (job.permissions) assert.deepEqual(job.permissions, readOnly, key);
        assert.equal(job.environment, undefined, key);
      }
    }
    if (job.uses) {
      assert.equal(name, "scan-entry.yml");
      assert.equal(job.uses, "./.github/workflows/code-scanning.yml");
      continue;
    }
    assert.match(job["runs-on"], /^ubuntu-(?:latest|\d+\.\d+)$/);
    assert.ok(Number.isInteger(job["timeout-minutes"]) && job["timeout-minutes"] <= 30, key);
    assert.match(job.steps[0].uses, /^step-security\/harden-runner@/);
    for (const step of job.steps) {
      if (!step.uses) continue;
      assert.match(step.uses, /^[\w./-]+@[0-9a-f]{40}$/);
      const action = step.uses.split("@")[0];
      if (action === "actions/checkout") {
        assert.equal(step.with?.["persist-credentials"], false);
        if (reviews) assert.equal(step.with.ref, undefined);
      }
      if (!reviews) continue;
      assert.doesNotMatch(action, /^actions\/(?:cache|download-artifact)\b/);
      if (action === "actions/setup-node") {
        assert.equal(step.with["package-manager-cache"], false);
        assert.equal(step.with.cache, undefined);
      }
      if (action === "astral-sh/setup-uv") assert.equal(step.with["enable-cache"], false);
      if (action === "actions/upload-artifact") {
        assert.match(step.if ?? "", /^(?:always\(\) && )?github.event_name == 'push' && github.ref == 'refs\/heads\/main'$/);
      }
    }
  }
}

for (const file of readdirSync(root).filter(name => /\.ya?ml$/.test(name))) {
  test("Workflow policy / " + file, () => checkWorkflow(file, read(file)));
}

test("PR checks reject privilege, runner, credential and artifact regressions", () => {
  for (const mutate of [
    w => { w.on = ["pull_request_target"]; },
    w => { w.on = "workflow_run"; },
    w => { w.jobs.dashboard.permissions = { contents: "write" }; },
    w => { w.jobs.dashboard["runs-on"] = "self-hosted"; },
    w => { w.jobs.dashboard.env.TOKEN = "${{ secrets.TEST }}"; },
    w => { w.jobs.dashboard.steps[1].with["persist-credentials"] = true; },
    w => { w.jobs.dashboard.steps.push({ uses: "actions/download-artifact@" + "a".repeat(40) }); },
    w => { w.jobs.dashboard.steps.push({ uses: "actions/upload-artifact@" + "a".repeat(40) }); },
  ]) {
    const workflow = read("ci.yml");
    mutate(workflow);
    assert.throws(() => checkWorkflow("ci.yml", workflow));
  }
});

test("Release publishes only the same run's assets on a fresh runner", () => {
  const { jobs, permissions, on } = read("release.yml");
  assert.deepEqual(on, { push: { tags: ["v*"] } });
  assert.deepEqual(permissions, readOnly);
  assert.equal(jobs.build.permissions, undefined);
  assert.equal(jobs.publish.needs, "build");
  assert.ok(!jobs.publish.steps.some(s => s.uses?.startsWith("actions/checkout@")));
  const fetch = jobs.publish.steps.find(s => s.uses?.startsWith("actions/download-artifact@"));
  assert.deepEqual(fetch.with, { "artifact-ids": "${{ needs.build.outputs.artifact }}", "digest-mismatch": "error", "merge-multiple": true });
});

test("The composite action declines privileged triggers and external model or comment requests", () => {
  const [preflight] = read("../../action.yml").runs.steps;
  const env = {
    GITHUB_REPOSITORY: "team/project", SOURCE: "other/project", AUTHOR: "user",
    EVENT: "pull_request", ENABLE_MODEL: "false", COMMENT: "false",
  };
  const run = (options) => spawnSync("bash", ["-eu", "-c", preflight.run], { env: { ...env, ...options } }).status;
  assert.equal(run({}), 0);
  assert.equal(run({ EVENT: "pull_request_target" }), 1);
  assert.equal(run({ ENABLE_MODEL: "true" }), 1);
  assert.equal(run({ COMMENT: "true" }), 1);
  assert.equal(run({ SOURCE: "team/project", AUTHOR: "dependabot[bot]", COMMENT: "true" }), 1);
  assert.equal(run({ SOURCE: "team/project", ENABLE_MODEL: "true", COMMENT: "true" }), 0);
});
