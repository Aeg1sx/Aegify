# Contributing to Aegify

Aegify welcomes focused fixes, language/framework models, rules, fixtures,
documentation, and performance improvements. The project is on the team self-hosting beta track; changes
should preserve explicit uncertainty, reproducible evidence and the scoped release contract.

## Development checks

```bash
cd scanner
uv sync --extra dev
.venv/bin/pytest -q
.venv/bin/ruff check src tests
.venv/bin/mypy --strict src/aegify

cd ../dashboard
npm ci
npx prisma generate
npm run test:migrations
npm run lint
npm run build
npm audit
```

Run new or changed YAML rules through the strict audit independently:

```bash
cd scanner
aegify audit-rules ../rules/path/to/changed-rule.yml --strict
```

The bundled rule tree must retain zero strict-audit issues. Do not add an
ignored field or copy an unsupported construct into another rule.

Exercise a single rule with owned positive and negative source fixtures:

```bash
cd scanner
uv run aegify test-rule examples/rule-fixtures/call.yml \
  --fixtures examples/rule-fixtures/call.fixtures.json
```

The source is parsed, never executed. Exit `0` requires all expected locations,
at least one positive and two negative cases, and no analysis gaps. Fixtures do
not replace the broader precision/recall evaluation or evidence-classification
tests. See the rule contract for limits, report digests and taint-field migration.

## Rules and framework models

Every detection change should include:

- a minimal true-positive fixture;
- at least two close negative fixtures;
- a guarded or sanitized case where applicable;
- supported language and framework versions;
- CWE, source, sink, prerequisite, and impact;
- the expected AST/graph/evidence path;
- a bounded finding count and a performance test for broad matches.

See [the rule contract](docs/analysis/rule-authoring.mdx) before introducing new DSL
fields.

## Security tests

Use synthetic or owned fixtures. Tests must not contact public targets, embed
working credentials, or rely on destructive payloads. Separate a static
candidate from runtime reachability and proved impact in test names and output.

## Pull requests

Keep changes reviewable, document compatibility or migration effects, and list
the exact checks you ran. When changing the Security Graph, SARIF properties,
or Prisma schema, include backward-compatibility handling and a fresh-database
migration test.

All changes target a non-default branch and merge through a pull request.
CODEOWNERS review and required CI apply to security-sensitive paths. Never add
live `.env` files, Vault tokens, customer fixtures, local databases, generated
SARIF, or build caches. See [secrets management](docs/operations/secrets-management.mdx) and
[governance](GOVERNANCE.md).

## CI trust boundaries

Use `pull_request` with a read-only token for contribution tests. The repository
requires approval for each external contributor's fork runs. Before approving,
check the workflow diff, test commands, package scripts and Docker build inputs.
Keep hosted runners disposable. Use generated test credentials, fresh databases
and loopback services for HTTP and browser tests. Keep deployment credentials,
persistent runners, cloud identity and shared caches out of these jobs.

Run `cd dashboard && node --test scripts/workflow-policy.test.mjs` after
changing workflows. The policy checks parsed YAML, including the read-only
caller of the CodeQL and self-scan jobs. Only protected main runs can request
publication permissions. The release workflow builds on a read-only runner.
A separate runner downloads the same run's artifact by ID and publishes it
without checking out or running project code.

When reviewing a Dependabot uv image update, verify the upstream tag and image
digest in `scanner/Dockerfile`, run `python scripts/sync_uv.py`, then run
`python scripts/verify_supply_chain.py`. Check the combined diff and require
the container job to pass. Keep the seven-day dependency cooldown, action SHA
pinning and CODEOWNERS checks enabled. Review and merge the exact tested commit.
