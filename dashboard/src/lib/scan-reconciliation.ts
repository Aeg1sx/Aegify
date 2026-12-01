import type { Prisma, PrismaClient } from "@prisma/client";
import { canReconcileScanAbsence, type ScanCoverage, type ScanHealth } from "./sarif-evidence.ts";

interface ImportedScan {
  scanId: string;
  projectId: string | null;
  branch: string;
  defaultBranch: string;
  health: ScanHealth;
  audit?: { actorId: string; findings: number; coverage?: ScanCoverage };
  publishBaseline?: boolean;
}

function chunks<T>(items: T[], size: number): T[][] {
  const result: T[][] = [];
  for (let index = 0; index < items.length; index += size) result.push(items.slice(index, index + size));
  return result;
}

// Files with the same withheld rules can share one bounded database update.
function* absenceScopes(health: ScanHealth) {
  const publication = health.reportingScope;
  const rules = publication?.withheldByFile ? publication.executedRules : health.evaluatedRules;
  const sources = health.sourceIdentityVersion === 1 ? health.analyzedSources : undefined;
  const groups = new Map<string, { repositoryId: string; paths: string[]; withheld?: Set<string> }>();
  function add(repositoryId: string, path: string, filePath: string) {
    const withheld = publication?.withheldByFile?.get(filePath);
    const key = JSON.stringify([repositoryId, ...(withheld ? [...withheld].sort() : [])]);
    const group = groups.get(key);
    if (group) group.paths.push(path);
    else groups.set(key, { repositoryId, paths: [path], withheld });
  }
  if (sources) {
    for (const source of sources) add(source.repositoryId, source.modulePath, source.filePath);
  } else {
    // Unqualified reports only establish coverage for unqualified identities.
    for (const path of health.analyzedFiles) add("", path, path);
  }
  for (const { repositoryId, paths, withheld } of groups.values()) {
    const ruleBatches = chunks(withheld ? rules.filter((id) => !withheld.has(id)) : rules, 100);
    for (const names of chunks(paths, 200)) {
      const source = sources ? { modulePath: { in: names } } : { filePath: { in: names } };
      for (const batch of ruleBatches) yield { repositoryId, ...source, ruleId: { in: batch } };
    }
  }
}

/** Publish absence and terminal status together, after every artifact was stored. */
export async function finalizeScanImport(prisma: PrismaClient, imported: ImportedScan): Promise<void> {
  await prisma.$transaction((tx) => publishScanImport(tx, imported), { timeout: 30_000 });
}

/** Compose with the complete artifact publication transaction. */
export async function publishScanImport(tx: Prisma.TransactionClient, imported: ImportedScan): Promise<void> {
  const { scanId, projectId, branch, defaultBranch, health } = imported;
  if (projectId && imported.publishBaseline !== false) {
    const previous = { scanId: { not: scanId }, scan: { projectId, branch }, isCurrent: true };
    // Observed logical identities supersede their old physical checkouts even
    // during partial scans. Do not rely on the old occurrence's v1 fingerprint.
    const observed = await tx.finding.findMany({ where: { scanId }, select: { fingerprint: true, identityId: true } });
    for (const identities of chunks([...new Set(observed.map((item) => item.identityId).filter(Boolean))], 200)) {
      await tx.finding.updateMany({ where: { ...previous, identityId: { in: identities } }, data: { isCurrent: false } });
    }
    for (const fingerprints of chunks([...new Set(observed.filter((item) => !item.identityId).map((item) => item.fingerprint).filter(Boolean))], 200)) {
      await tx.finding.updateMany({ where: { ...previous, fingerprint: { in: fingerprints } }, data: { isCurrent: false } });
    }
    if (canReconcileScanAbsence(health, branch, defaultBranch)) {
      for (const scope of absenceScopes(health)) {
        const unseen = { projectId, ...scope, absentAt: null, lastSeenScanId: { not: scanId } };
        if ("modulePath" in scope) {
          // Also retire legacy occurrences whose identity now has a logical module.
          while (true) {
            const absent = await tx.findingIdentity.findMany({
              where: unseen, select: { id: true }, take: 200, orderBy: { id: "asc" },
            });
            if (!absent.length) break;
            const ids = absent.map((row) => row.id);
            await tx.findingIdentity.updateMany({ where: { projectId, id: { in: ids } }, data: { absentAt: new Date(), workflowRevision: { increment: 1 } } });
            await tx.finding.updateMany({ where: { ...previous, identityId: { in: ids } }, data: { isCurrent: false } });
          }
        } else {
          await tx.findingIdentity.updateMany({ where: unseen, data: { absentAt: new Date(), workflowRevision: { increment: 1 } } });
        }
        await tx.finding.updateMany({ where: { ...previous, ...scope }, data: { isCurrent: false } });
      }
    }
  }
  const messages = health.gaps.map((gap) => gap.code === "taint_limit" && gap.stage === "taint"
    ? gap.message : `${gap.code}: ${gap.message} (${gap.affected_count})`);
  if (health.status === "completed") {
    if (health.reportingScope === null) {
      messages.push("This report predates output filter coverage. Earlier findings stay open when this report omits them.");
    } else if (health.reportingScope && health.reportingScope.executedRules.length > health.evaluatedRules.length) {
      messages.push("Output filters withheld findings. Earlier findings stay open where the report has incomplete output.");
    }
  }
  await tx.scan.update({
    where: { id: scanId },
    data: {
      status: health.status,
      progressPhaseName: health.status,
      progressPercent: 1,
      progressMessage: messages.join("\n").slice(0, 4000),
    },
  });
  if (imported.audit) await tx.auditEvent.create({ data: {
    projectId, actorId: imported.audit.actorId, action: "scan.import.finished", targetId: scanId,
    details: JSON.stringify({ status: health.status, findings: imported.audit.findings, coverage: imported.audit.coverage }),
  } });
}
