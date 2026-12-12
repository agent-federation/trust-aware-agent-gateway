// Decision audit trail (Issue #17).
//
// Append-only JSONL ledger of gateway decisions with a hash chain: each
// record carries the sha256 digest of the previous record, so any tampering
// with history (edit, deletion, reordering) is detectable by verifyChain.
//
// Frozen boundary (Issue #17): the ledger RECORDS decisions; it never mutates
// them. New evidence changes future evaluations only — historical records
// stay intact (UIA principle #6). The ledger is evidence provenance, not a
// trust token and not an authorization store.

import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import type { DelegationDecision } from "./orchestrator.js";

export const AUDIT_LEDGER_VERSION = "audit:gateway:decisions:v1";

export interface AuditRecord {
  readonly ledgerVersion: typeof AUDIT_LEDGER_VERSION;
  readonly seq: number;
  readonly prevDigest: string;
  readonly digest: string;
  readonly recordedAt: string;
  readonly decisionId: string;
  readonly decision: string;
  readonly taskRef: string;
  readonly targetRef: string;
  readonly policyProfile: string;
  readonly policyRevision: string;
  readonly checks: readonly {
    readonly check: string;
    readonly status: string;
    readonly source: string;
    readonly evidenceRefs: readonly string[];
  }[];
  readonly reasons: readonly string[];
  readonly limitations: readonly string[];
  readonly resolutionErrors: readonly string[];
}

const GENESIS_DIGEST = "sha256:genesis";

function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(record[key])}`).join(",")}}`;
}

type AuditRecordBody = Omit<AuditRecord, "digest">;

function digestOf(prevDigest: string, body: Omit<AuditRecordBody, "prevDigest">): string {
  return `sha256:${createHash("sha256")
    .update(canonicalize({ ...body, prevDigest }))
    .digest("hex")}`;
}

/** Projects a decision to the auditable record body (no fabricated fields). */
export function decisionToRecord(
  decision: DelegationDecision,
  seq: number,
  prevDigest: string,
  recordedAt: string,
): AuditRecord {
  const body = {
    ledgerVersion: AUDIT_LEDGER_VERSION as typeof AUDIT_LEDGER_VERSION,
    seq,
    recordedAt,
    decisionId: decision.decisionId,
    decision: decision.decision,
    taskRef: decision.taskRef,
    targetRef: decision.targetRef,
    policyProfile: decision.policyProfile,
    policyRevision: decision.policyRevision,
    checks: decision.checks.map((check) => ({
      check: check.check,
      status: check.status,
      source: check.source,
      evidenceRefs: [...check.evidenceRefs],
    })),
    reasons: [...decision.reasons],
    limitations: [...decision.limitations],
    resolutionErrors: [...decision.resolutionErrors],
  };
  return { ...body, prevDigest, digest: digestOf(prevDigest, body) };
}

export interface AuditLedger {
  readonly append: (decision: DelegationDecision) => AuditRecord;
  readonly list: () => readonly AuditRecord[];
  readonly findByDecisionId: (decisionId: string) => AuditRecord | null;
}

/** Append-only JSONL ledger with a sha256 hash chain over records. */
export class FileAuditLedger implements AuditLedger {
  constructor(private readonly path: string) {}

  append(decision: DelegationDecision): AuditRecord {
    mkdirSync(path.dirname(this.path), { recursive: true });
    const previous = this.list();
    const last = previous.at(-1);
    const seq = previous.length;
    const prevDigest = last !== undefined ? last.digest : GENESIS_DIGEST;
    const record = decisionToRecord(decision, seq, prevDigest, new Date().toISOString());
    // The ledger is the caller's storage, so its directory is created on demand:
    // a fresh checkout has no data/ and a ledger append must not depend on it.
    const line = `${JSON.stringify(record)}\n`;
    mkdirSync(path.dirname(this.path), { recursive: true });
    // A file opened in append mode makes one write(2) per call, so a record is
    // never interleaved with a concurrent appender.
    appendFileSync(this.path, line);
    return record;
  }

  list(): readonly AuditRecord[] {
    if (!existsSync(this.path)) return [];
    return readFileSync(this.path, "utf8")
      .split("\n")
      .filter((line) => line.trim().length > 0)
      .map((line) => JSON.parse(line) as AuditRecord);
  }

  findByDecisionId(decisionId: string): AuditRecord | null {
    return this.list().find((record) => record.decisionId === decisionId) ?? null;
  }
}

/** In-memory ledger for tests. */
export class MemoryAuditLedger implements AuditLedger {
  private readonly records: AuditRecord[] = [];

  append(decision: DelegationDecision): AuditRecord {
    const last = this.records.at(-1);
    const record = decisionToRecord(
      decision,
      this.records.length,
      last !== undefined ? last.digest : GENESIS_DIGEST,
      new Date().toISOString(),
    );
    this.records.push(record);
    return record;
  }

  list(): readonly AuditRecord[] {
    return [...this.records];
  }

  findByDecisionId(decisionId: string): AuditRecord | null {
    return this.records.find((record) => record.decisionId === decisionId) ?? null;
  }
}

export type ChainVerdict =
  | { readonly valid: true; readonly records: number }
  | {
      readonly valid: false;
      readonly records: number;
      readonly firstBadSeq: number;
      readonly reason:
        | "seq-mismatch"
        | "prev-digest-mismatch"
        | "record-digest-mismatch"
        | "unparsable-record";
    };

/**
 * Verifies the full chain: sequence numbers, prevDigest links and per-record
 * digests. Any edit, deletion, reordering or injection breaks the verdict.
 */
export function verifyChain(records: readonly AuditRecord[]): ChainVerdict {
  let prevDigest = GENESIS_DIGEST;
  for (let index = 0; index < records.length; index += 1) {
    const record = records[index];
    if (record === undefined) break;
    if (record.seq !== index) {
      return { valid: false, records: records.length, firstBadSeq: record.seq, reason: "seq-mismatch" };
    }
    const { digest, ...body } = record;
    if (body.prevDigest !== prevDigest) {
      return {
        valid: false,
        records: records.length,
        firstBadSeq: record.seq,
        reason: "prev-digest-mismatch",
      };
    }
    if (digestOf(body.prevDigest, body) !== digest) {
      return {
        valid: false,
        records: records.length,
        firstBadSeq: record.seq,
        reason: "record-digest-mismatch",
      };
    }
    prevDigest = digest;
  }
  return { valid: true, records: records.length };
}
