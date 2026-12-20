# Aegify Dashboard

The dashboard is the authenticated review surface for Aegify findings, evidence
graphs, rule management, scan history, AI suggestions, and auditable triage.

Start on **Overview** to see current risk across the projects you can access.
Choose a project to narrow the totals, or select an upstream repository in the
service map to inspect open critical and high findings from the mapped scan.
The [dashboard walkthrough](../docs/operations/finding-history.mdx#read-the-security-overview)
follows a finding from its repository to the reported source line.

Use **Code review** at `/code-review` to inspect a unified diff or compare two
excerpts in the current tab. Reviewers can comment on either side of a change,
resolve feedback and copy or download the review. [See the walkthrough](../docs/operations/finding-history.mdx#review-code-changes)
for file limits and how to open a saved fix from a finding.

Each project also has a **Rule lab** for testing one YAML rule against positive,
negative and multi-file source examples using the real scanner worker. Maintainers
can edit, queue, cancel, rerun and export inputs for `aegify test-rule` in CI;
viewers can inspect results, static data flow and job history. Inputs and full
reports are encrypted and retained for seven days after enqueue. Install the
matching source worker and apply migration `20260924080000_rule_fixture_jobs`.
See the [rule authoring contract](../docs/analysis/rule-authoring.mdx) for bounds
and the distinction between fixture scores and broader detector accuracy.

Repository AI scans resolve refs to immutable provider commit SHAs and retain
only model candidates whose file, line, and redacted snippet bind to the fetched
source. They are always advisory. A provider/file/model bound or failed batch is
reported as partial or failed and never causes unseen historical findings to be
marked absent. Project-level absence is reconciled only by an exhaustive,
successful default-branch snapshot.

## Local development

Use the repository-pinned Node and npm versions, then install exactly what is in
the lockfile:

```bash
corepack enable
npm ci
npm run dev
```

Open `http://localhost:3000`. Development may use the documented local auth
path; production deliberately fails closed when authentication, encryption, or
upload credentials are missing.

## Required production configuration

- `AUTH_SECRET`: high-entropy Auth.js session secret.
- `ENCRYPTION_SECRET`: independent secret for encrypted provider credentials.
- at least one configured OAuth provider.
- `AEGIFY_UPLOAD_TOKEN`: dedicated bearer token for SARIF ingestion; do not
  reuse an OAuth client secret or session secret.
- `DATABASE_URL`: persistent production database URL.
- `AEGIFY_LLM_REQUEST_TIMEOUT_MS`: optional provider request timeout from 1000
  to 300000 milliseconds; defaults to 60000.

Supply secrets through the deployment secret manager, never through committed
files or image build arguments. Rotate upload and provider credentials
independently.

## Verification

```bash
npm test
npm run lint
npm run build
npm audit --audit-level=high
```

For the authenticated code review browser test, build the dashboard, install
the locked docs dependencies with `npm ci --ignore-scripts` in `docs` and run
`node scripts/test-code-review-browser.mjs` in `dashboard`. Set `AEGIFY_TEST_BROWSER`
to a local Chrome executable if Puppeteer's browser is unavailable. The test
starts a loopback server and creates a disposable database and synthetic users.

The production container runs as a non-root user. Deployment should also keep
the root filesystem read-only where supported, drop Linux capabilities, set
`no-new-privileges`, and terminate TLS at the trusted ingress.
At startup the container applies committed Prisma migrations to `DATABASE_URL`
and refuses to start if migration fails; the database volume must remain
writable by UID/GID 1001.
