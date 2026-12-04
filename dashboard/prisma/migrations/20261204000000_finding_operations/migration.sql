-- CreateTable
CREATE TABLE "FixCheck" (
    "scanId" TEXT NOT NULL,
    "identityId" TEXT NOT NULL,
    "pullRequest" INTEGER NOT NULL,
    "verdict" TEXT NOT NULL,
    "reason" TEXT NOT NULL,

    PRIMARY KEY ("scanId", "identityId"),
    CONSTRAINT "FixCheck_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "FixCheck_identityId_fkey" FOREIGN KEY ("identityId") REFERENCES "FindingIdentity" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "ExceptionRequest" (
    "identityId" TEXT NOT NULL PRIMARY KEY,
    "requester" TEXT NOT NULL,
    "evidence" TEXT NOT NULL,
    "revision" INTEGER NOT NULL,
    "status" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "expiresAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ExceptionRequest_identityId_fkey" FOREIGN KEY ("identityId") REFERENCES "FindingIdentity" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "DeadlineNotice" (
    "projectId" TEXT NOT NULL,
    "identityId" TEXT NOT NULL,
    "recipient" TEXT NOT NULL,
    "day" TEXT NOT NULL,
    "stage" TEXT NOT NULL,

    PRIMARY KEY ("projectId", "recipient", "day", "identityId"),
    CONSTRAINT "DeadlineNotice_projectId_fkey" FOREIGN KEY ("projectId") REFERENCES "Project" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "DeadlineNotice_identityId_fkey" FOREIGN KEY ("identityId") REFERENCES "FindingIdentity" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "ServiceCoverage" (
    "scanId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "scopeDigest" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "details" TEXT NOT NULL,

    PRIMARY KEY ("scanId", "name"),
    CONSTRAINT "ServiceCoverage_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "OperationsPolicy" (
    "projectId" TEXT NOT NULL PRIMARY KEY,
    "configuration" TEXT NOT NULL,
    CONSTRAINT "OperationsPolicy_projectId_fkey" FOREIGN KEY ("projectId") REFERENCES "Project" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateIndex
CREATE INDEX "FixCheck_identityId_pullRequest_idx" ON "FixCheck"("identityId", "pullRequest");

-- CreateIndex
CREATE INDEX "ServiceCoverage_scopeDigest_state_idx" ON "ServiceCoverage"("scopeDigest", "state");

-- CreateIndex
CREATE INDEX "FindingIdentity_triageExpiresAt_idx" ON "FindingIdentity"("triageExpiresAt");

-- CreateIndex
CREATE INDEX "FindingIdentity_absentAt_status_dueAt_idx" ON "FindingIdentity"("absentAt", "status", "dueAt");
