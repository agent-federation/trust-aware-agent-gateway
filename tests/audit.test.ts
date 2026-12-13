// Audit trail tests (Issue #17 acceptance).

import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  type AuditRecord,
  decisionToRecord,
  FileAuditLedger,
  MemoryAuditLedger,
  verifyChain,
} from "../src/audit.js";
import { type DelegationDecision, evaluateDelegation } from "../src/orchestrator.js";

const DEMO_NOW = 1_700_000_000_000;
const CB_ROOT = process.env.GATEWAY_CB_ROOT;
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT;

function config(ledgerPath?: string) {
  return {
    now: DEMO_NOW,
    ...(CB_ROOT === undefined ? {} : { cbRepoRoot: CB_ROOT }),
    ...(UIA_ROOT === undefined ? {} : { uiaRoot: UIA_ROOT }),
    ...(ledgerPath === undefined ? {} : { auditLedgerPath: ledgerPath }),
  };
}

function request() {
  return {
    taskRef: "task:demo.analysis",
    targetRef: "target:demo.analysis-agent",
    invocations: [
      { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
    ],
    policyProfile: "demo.strict",
  };
}

function fakeDecision(
  decisionId: string,
  decision: "accepted" | "rejected" | "needs_review",
): DelegationDecision {
  return {
    decision,
    decisionId,
    evaluatedAt: new Date(DEMO_NOW).toISOString(),
    taskRef: "task:demo.analysis",
    targetRef: "target:demo.analysis-agent",
    policyProfile: "demo.strict",
    policyRevision: "v0.1",
    checks: [
      {
        check: "contract",
        status: "ok",
        source: "test",
        diagnostics: [],
        evidenceRefs: ["fixture"],
      },
    ],
    policy: null,
    resolutionErrors: [],
    reasons: [],
    limitations: [],
    reproducibility: {
      gatewaySource: "t",
      cbSource: "t",
      uiaSource: "t",
      wellknownSource: "t",
      trustedAssessor: "domain:demo.assessor",
      trustedAssessors: ["domain:demo.assessor"],
      assessorRegistry: "fixtures/assessors.json",
      assessorRegistryDigest: "sha256:test-fixture",
      targetRegistry: "built-in (src/targetRegistry.ts, reviewed demo fixtures)",
      targetRegistryDigest: "sha256:test-fixture",
      keyAuthorizationPolicy: "keyauth:v1",
      trustedKeyIds: "demo:evidence-key-2026-12",
      trustSnapshotSource: "fixtures/trust-snapshot.json",
      trustSnapshotStatus: "active",
      trustSnapshotDigest: "sha256:test-fixture",
      trustSnapshotEpoch: 1,
      trustSnapshotError: null,
      environment: "demo",
      gatewayDomain: "domain:demo.gateway",
      note: "n",
    },
  };
}

describe("audit ledger records", () => {
  test("append produces a chained record with full evidence provenance", () => {
    const ledger = new MemoryAuditLedger();
    const record = ledger.append(fakeDecision("decision:sha256:aaa1", "accepted"));
    expect(record.seq).toBe(0);
    expect(record.prevDigest).toBe("sha256:genesis");
    expect(record.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(record.checks[0]?.evidenceRefs).toEqual(["fixture"]);
    expect(record.ledgerVersion).toBe("audit:gateway:decisions:v1");

    const second = ledger.append(fakeDecision("decision:sha256:bbb2", "rejected"));
    expect(second.seq).toBe(1);
    expect(second.prevDigest).toBe(record.digest);
  });

  test("decisionToRecord preserves decision fields verbatim", () => {
    const record = decisionToRecord(
      fakeDecision("decision:sha256:ccc3", "needs_review"),
      0,
      "sha256:genesis",
      "t",
    );
    expect(record.decision).toBe("needs_review");
    expect(record.policyRevision).toBe("v0.1");
  });
});

describe("verifyChain (tamper detection)", () => {
  function chained(count: number): AuditRecord[] {
    const ledger = new MemoryAuditLedger();
    for (let index = 0; index < count; index += 1) {
      ledger.append(fakeDecision(`decision:sha256:${index}`, index % 2 === 0 ? "accepted" : "needs_review"));
    }
    return ledger.list().map((record) => ({ ...record }));
  }

  test("an intact chain verifies", () => {
    const verdict = verifyChain(chained(5));
    expect(verdict.valid).toBe(true);
    expect(verdict.records).toBe(5);
  });

  test("an edited record breaks the digest chain", () => {
    const records: AuditRecord[] = chained(3).map((record) => ({ ...record }));
    const target = records[1] as AuditRecord;
    records[1] = { ...target, decision: "accepted" };
    const verdict = verifyChain(records);
    expect(verdict.valid).toBe(false);
    if (!verdict.valid) {
      expect(verdict.reason).toBe("record-digest-mismatch");
      expect(verdict.firstBadIndex).toBe(1);
      expect(verdict.firstBadSeq).toBe(1);
    }
  });

  test("a deleted record breaks the sequence", () => {
    const records: AuditRecord[] = chained(3).filter((record) => record.seq !== 1);
    const verdict = verifyChain(records);
    expect(verdict.valid).toBe(false);
    if (!verdict.valid) {
      expect(verdict.reason).toBe("seq-mismatch");
      // The INDEX is what callers may slice with; the declared seq is not.
      expect(verdict.firstBadIndex).toBe(1);
      expect(verdict.firstBadSeq).toBe(2);
    }
  });

  test("a reordered chain breaks prevDigest links", () => {
    const records = chained(3);
    const reordered: AuditRecord[] = [
      records[2] as AuditRecord,
      records[1] as AuditRecord,
      records[0] as AuditRecord,
    ];
    const verdict = verifyChain(reordered);
    expect(verdict.valid).toBe(false);
    if (!verdict.valid) expect(verdict.reason).toBe("seq-mismatch");
  });

  test("an injected foreign record breaks the chain", () => {
    const records: AuditRecord[] = [...chained(2)];
    records.splice(
      1,
      0,
      decisionToRecord(fakeDecision("decision:sha256:evil", "accepted"), 1, "sha256:genesis", "t"),
    );
    const verdict = verifyChain(records);
    expect(verdict.valid).toBe(false);
    if (!verdict.valid) expect(["prev-digest-mismatch", "record-digest-mismatch"]).toContain(verdict.reason);
  });

  test("an empty ledger verifies trivially", () => {
    expect(verifyChain([])).toEqual({ valid: true, records: 0 });
  });
});

describe("FileAuditLedger persistence", () => {
  test("records persist across instances and are findable by decisionId", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "tagw-audit-"));
    try {
      const ledgerPath = path.join(dir, "audit.jsonl");
      const first = new FileAuditLedger(ledgerPath);
      first.append(fakeDecision("decision:sha256:aaa1", "accepted"));
      first.append(fakeDecision("decision:sha256:bbb2", "rejected"));

      const second = new FileAuditLedger(ledgerPath);
      expect(second.list()).toHaveLength(2);
      const found = second.findByDecisionId("decision:sha256:bbb2");
      expect(found?.decision).toBe("rejected");
      expect(second.findByDecisionId("decision:sha256:nope")).toBeNull();
      expect(verifyChain(second.list()).valid).toBe(true);
      const raw = await readFile(ledgerPath, "utf8");
      expect(raw.trim().split("\n")).toHaveLength(2);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("tampering with the persisted file is detected", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-audit-"));
    try {
      const ledgerPath = path.join(dir, "audit.jsonl");
      const ledger = new FileAuditLedger(ledgerPath);
      ledger.append(fakeDecision("decision:sha256:aaa1", "accepted"));
      ledger.append(fakeDecision("decision:sha256:bbb2", "needs_review"));

      const raw = await Bun.file(ledgerPath).text();
      const lines = raw
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as AuditRecord);
      lines[1] = { ...lines[1], decision: "accepted" } as AuditRecord;
      writeFileSync(ledgerPath, `${lines.map((line) => JSON.stringify(line)).join("\n")}\n`);

      const verdict = verifyChain(new FileAuditLedger(ledgerPath).list());
      expect(verdict.valid).toBe(false);
      if (!verdict.valid) expect(verdict.reason).toBe("record-digest-mismatch");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("orchestrator integration (real CB + UIA)", () => {
  test("every end-to-end decision is appended to the ledger", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "tagw-audit-e2e-"));
    try {
      const ledgerPath = path.join(dir, "audit.jsonl");
      const first = await evaluateDelegation(request(), config(ledgerPath));
      const second = await evaluateDelegation(request(), config(ledgerPath));

      const ledger = new FileAuditLedger(ledgerPath);
      const records = ledger.list();
      expect(records).toHaveLength(2);
      expect(records[0]?.decisionId).toBe(first.decisionId);
      expect(records[1]?.decisionId).toBe(second.decisionId);
      expect(records[1]?.prevDigest).toBe(records[0]?.digest);
      expect(verifyChain(records).valid).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
