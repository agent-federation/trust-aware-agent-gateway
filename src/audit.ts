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
//
// Issue #62 adds a second record kind to the SAME chain: a trust-snapshot head
// record, appended when a snapshot is accepted. Decision records also carry the
// trust snapshot they were evaluated under. The head survives a restart because
// it is in the append-only ledger, and the chain covers both kinds.

import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import type { DelegationDecision } from "./orchestrator.js";
import type { TrustConfigSnapshot } from "./trustSnapshot.js";

export const AUDIT_LEDGER_VERSION = "audit:gateway:decisions:v1";
/** Record kind for an accepted trust-config snapshot (Issue #62). */
export const TRUST_SNAPSHOT_LEDGER_VERSION = "audit:gateway:trust-snapshot:v1";

/** The chaining fields both record kinds share. */
export interface ChainedRecord {
  readonly seq: number;
  readonly prevDigest: string;
  readonly digest: string;
}

export interface AuditRecord extends ChainedRecord {
  readonly ledgerVersion: typeof AUDIT_LEDGER_VERSION;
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
  /**
   * Issue #62: the trust-config snapshot this decision was evaluated under.
   *
   * The digest is the signed payload identity, not a path: the same path holds a
   * different key set after a rotation. Null only for records written before
   * this field existed (or a decision made with no snapshot at all) — never a
   * silently substituted key set.
   */
  readonly trustSnapshotDigest: string | null;
  readonly trustSnapshotEpoch: number | null;
  /** `active` or `invalid`; null on legacy records. */
  readonly trustSnapshotStatus: string | null;
}

/**
 * One accepted trust-snapshot head, recorded in the same append-only chain.
 *
 * WHY A RECORD AND NOT JUST A FIELD ON DECISIONS: a hot reload that is followed
 * by a crash before the next evaluation would otherwise lose the head, and the
 * old snapshot could be replayed after restart.
 */
export interface TrustSnapshotLedgerRecord extends ChainedRecord {
  readonly ledgerVersion: typeof TRUST_SNAPSHOT_LEDGER_VERSION;
  readonly recordedAt: string;
  readonly trustSnapshotDigest: string;
  readonly trustSnapshotEpoch: number;
  readonly trustSnapshotIssuedAt: string | null;
  readonly trustSnapshotExpiresAt: string | null;
  /**
   * The signed snapshot document itself, stored in the SAME record as its head.
   *
   * Head and snapshot must be one recoverable logical state: after a restart the
   * gateway can continue from the last accepted snapshot without asking an
   * operator to deliver it again. The document is signed, so recovering a
   * tampered copy still fails verification. Absent for a record written without
   * a document (legacy records, or a caller that only records the head).
   */
  readonly trustSnapshotDocument?: TrustConfigSnapshot;
  /** Where the head came from: the startup load or an accepted hot reload. */
  readonly reason: "startup" | "hot-reload";
}

export type LedgerRecord = AuditRecord | TrustSnapshotLedgerRecord;

/** True for decision records (the historical meaning of `list()`). */
export function isDecisionRecord(record: LedgerRecord): record is AuditRecord {
  return record.ledgerVersion === AUDIT_LEDGER_VERSION;
}

const GENESIS_DIGEST = "sha256:genesis";

function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(record[key])}`).join(",")}}`;
}

function digestOf<T extends object>(prevDigest: string, body: T): string {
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
    trustSnapshotDigest: decision.trustSnapshot?.digest ?? null,
    trustSnapshotEpoch: decision.trustSnapshot?.epoch ?? null,
    trustSnapshotStatus: decision.trustSnapshot?.status ?? null,
  };
  return { ...body, prevDigest, digest: digestOf(prevDigest, body) };
}

/** What a trust-snapshot head record stores. */
export interface TrustSnapshotHeadEntry {
  readonly digest: string;
  readonly epoch: number;
  readonly issuedAt: string | null;
  readonly expiresAt: string | null;
  /** The signed document that produced this head, so a restart can recover it. */
  readonly snapshot?: TrustConfigSnapshot;
  readonly reason: "startup" | "hot-reload";
}

/** Builds one head record (no I/O). */
export function trustSnapshotToRecord(
  entry: TrustSnapshotHeadEntry,
  seq: number,
  prevDigest: string,
  recordedAt: string,
): TrustSnapshotLedgerRecord {
  const body = {
    ledgerVersion: TRUST_SNAPSHOT_LEDGER_VERSION as typeof TRUST_SNAPSHOT_LEDGER_VERSION,
    seq,
    recordedAt,
    trustSnapshotDigest: entry.digest,
    trustSnapshotEpoch: entry.epoch,
    trustSnapshotIssuedAt: entry.issuedAt,
    trustSnapshotExpiresAt: entry.expiresAt,
    ...(entry.snapshot === undefined ? {} : { trustSnapshotDocument: entry.snapshot }),
    reason: entry.reason,
  };
  return { ...body, prevDigest, digest: digestOf(prevDigest, body) };
}

export interface AuditLedger {
  readonly append: (decision: DelegationDecision) => AuditRecord;
  /** Appends an accepted trust-snapshot head and returns its chained record. */
  readonly appendTrustSnapshot: (entry: TrustSnapshotHeadEntry) => TrustSnapshotLedgerRecord;
  /** Decision records only (the historical meaning). */
  readonly list: () => readonly AuditRecord[];
  /** Every record, both kinds, in append order. */
  readonly listAll: () => readonly LedgerRecord[];
  readonly findByDecisionId: (decisionId: string) => AuditRecord | null;
}

/** Append-only JSONL ledger with a sha256 hash chain over records. */
export class FileAuditLedger implements AuditLedger {
  constructor(private readonly path: string) {}

  append(decision: DelegationDecision): AuditRecord {
    const previous = this.listAll();
    const last = previous.at(-1);
    const record = decisionToRecord(
      decision,
      previous.length,
      last !== undefined ? last.digest : GENESIS_DIGEST,
      new Date().toISOString(),
    );
    this.appendRecord(record);
    return record;
  }

  appendTrustSnapshot(entry: TrustSnapshotHeadEntry): TrustSnapshotLedgerRecord {
    const previous = this.listAll();
    const last = previous.at(-1);
    const record = trustSnapshotToRecord(
      entry,
      previous.length,
      last !== undefined ? last.digest : GENESIS_DIGEST,
      new Date().toISOString(),
    );
    this.appendRecord(record);
    return record;
  }

  private appendRecord(record: LedgerRecord): void {
    // The ledger is the caller's storage, so its directory is created on demand:
    // a fresh checkout has no data/ and an append must not depend on it.
    mkdirSync(path.dirname(this.path), { recursive: true });
    // A file opened in append mode makes one write(2) per call, so a record is
    // never interleaved with a concurrent appender.
    appendFileSync(this.path, `${JSON.stringify(record)}\n`);
  }

  listAll(): readonly LedgerRecord[] {
    if (!existsSync(this.path)) return [];
    return readFileSync(this.path, "utf8")
      .split("\n")
      .filter((line) => line.trim().length > 0)
      .map((line) => JSON.parse(line) as LedgerRecord);
  }

  /**
   * Reads every record up to the first unparsable line.
   *
   * A crash during an append can leave a torn trailing record. Treating that as
   * "the whole ledger is unreadable" would throw away rollback protection that
   * is still valid in the prefix; the torn line is reported instead.
   */
  listPrefix(): {
    readonly records: readonly LedgerRecord[];
    readonly unparsableLine: number | null;
  } {
    if (!existsSync(this.path)) return { records: [], unparsableLine: null };
    const lines = readFileSync(this.path, "utf8")
      .split("\n")
      .filter((line) => line.trim().length > 0);
    const records: LedgerRecord[] = [];
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index];
      if (line === undefined) continue;
      try {
        records.push(JSON.parse(line) as LedgerRecord);
      } catch {
        return { records, unparsableLine: index };
      }
    }
    return { records, unparsableLine: null };
  }

  list(): readonly AuditRecord[] {
    return this.listAll().filter(isDecisionRecord);
  }

  findByDecisionId(decisionId: string): AuditRecord | null {
    return this.list().find((record) => record.decisionId === decisionId) ?? null;
  }
}

/** In-memory ledger for tests. */
export class MemoryAuditLedger implements AuditLedger {
  private readonly records: LedgerRecord[] = [];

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

  appendTrustSnapshot(entry: TrustSnapshotHeadEntry): TrustSnapshotLedgerRecord {
    const last = this.records.at(-1);
    const record = trustSnapshotToRecord(
      entry,
      this.records.length,
      last !== undefined ? last.digest : GENESIS_DIGEST,
      new Date().toISOString(),
    );
    this.records.push(record);
    return record;
  }

  listAll(): readonly LedgerRecord[] {
    return [...this.records];
  }

  list(): readonly AuditRecord[] {
    return this.records.filter(isDecisionRecord);
  }

  findByDecisionId(decisionId: string): AuditRecord | null {
    return this.list().find((record) => record.decisionId === decisionId) ?? null;
  }
}

export type ChainVerdict =
  | { readonly valid: true; readonly records: number }
  | {
      readonly valid: false;
      readonly records: number;
      /**
       * ARRAY INDEX of the first bad record. This is what a caller must slice
       * with; `firstBadSeq` is the record's own declared sequence number and is
       * untrusted (a forged record can claim any seq).
       */
      readonly firstBadIndex: number;
      /** The bad record's declared seq, for reporting only. Never an index. */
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
 * Accepts both record kinds: the chain is over the shared fields.
 */
export function verifyChain(records: readonly ChainedRecord[]): ChainVerdict {
  let prevDigest = GENESIS_DIGEST;
  for (let index = 0; index < records.length; index += 1) {
    const record = records[index];
    if (record === undefined) break;
    if (record.seq !== index) {
      return {
        valid: false,
        records: records.length,
        firstBadIndex: index,
        firstBadSeq: record.seq,
        reason: "seq-mismatch",
      };
    }
    const { digest, ...body } = record;
    if (body.prevDigest !== prevDigest) {
      return {
        valid: false,
        records: records.length,
        firstBadIndex: index,
        firstBadSeq: record.seq,
        reason: "prev-digest-mismatch",
      };
    }
    if (digestOf(body.prevDigest, body) !== digest) {
      return {
        valid: false,
        records: records.length,
        firstBadIndex: index,
        firstBadSeq: record.seq,
        reason: "record-digest-mismatch",
      };
    }
    prevDigest = digest;
  }
  return { valid: true, records: records.length };
}

/** The highest trust-snapshot head recorded in a ledger, and any disagreement. */
export interface TrustHeadRead {
  readonly epoch: number;
  readonly digest: string | null;
  /**
   * The signed snapshot document recorded for the accepted head, when the
   * ledger carries it. This is what lets a restart continue from the last
   * accepted configuration instead of falling back to an older file.
   */
  readonly snapshot: TrustConfigSnapshot | null;
  /**
   * Set when the ledger holds more than one digest for ANY epoch. The head is
   * then unusable: accepting a digest would be picking a side of an
   * equivocation. Callers must fail closed.
   */
  readonly problem: string | null;
  /** Set when the chain is broken; the head comes from the verified prefix. */
  readonly warning: string | null;
}

/** The snapshot document a record carries, if any (decision records carry none). */
function snapshotDocumentOf(record: LedgerRecord): TrustConfigSnapshot | null {
  return record.ledgerVersion === TRUST_SNAPSHOT_LEDGER_VERSION
    ? (record.trustSnapshotDocument ?? null)
    : null;
}

/**
 * Extracts the trust head from ledger records (already in append order).
 *
 * The highest epoch wins. Equivocation is judged over the WHOLE history, not
 * only against the current maximum: an epoch that was seen with two different
 * digests stays a conflict even after a higher epoch arrives. Otherwise
 * `1 -> A, 2 -> C, 1 -> B` would hide the epoch-1 fork behind the epoch-2 head.
 *
 * A repeat of the same (epoch, digest) pair is idempotent and not a conflict.
 */
export function trustSnapshotHeadOf(records: readonly LedgerRecord[]): TrustHeadRead {
  // epoch -> every digest ever recorded for it.
  const digestsByEpoch = new Map<number, Set<string>>();
  let head: { epoch: number; digest: string } | null = null;
  let headSnapshot: TrustConfigSnapshot | null = null;
  for (const record of records) {
    const epoch = record.trustSnapshotEpoch;
    const digest = record.trustSnapshotDigest;
    if (typeof epoch !== "number" || typeof digest !== "string") continue;
    if (!Number.isSafeInteger(epoch) || epoch < 1) continue;
    const digests = digestsByEpoch.get(epoch) ?? new Set<string>();
    digests.add(digest);
    digestsByEpoch.set(epoch, digests);
    if (head === null || epoch > head.epoch) {
      head = { epoch, digest };
      headSnapshot = snapshotDocumentOf(record);
    } else if (epoch === head.epoch && headSnapshot === null) {
      headSnapshot = snapshotDocumentOf(record);
    }
  }
  const conflicts = [...digestsByEpoch.entries()]
    .filter(([, digests]) => digests.size > 1)
    .map(([epoch]) => epoch)
    .sort((left, right) => left - right);
  const problem =
    conflicts.length === 0
      ? null
      : `the ledger records more than one trust snapshot digest at epoch(s) ${conflicts.join(", ")}${
          conflicts.includes(head?.epoch ?? -1)
            ? "; the accepted head itself is ambiguous"
            : " (historical epochs below the accepted head)"
        }; refusing to choose one`;
  return {
    epoch: head?.epoch ?? 0,
    digest: head?.digest ?? null,
    // An ambiguous head has no recoverable document: choosing one would be
    // choosing a side.
    snapshot: conflicts.includes(head?.epoch ?? -1) ? null : headSnapshot,
    problem,
    warning: null,
  };
}

/**
 * Reads the persisted trust head from a ledger file.
 *
 * A broken chain does not erase the head: only the verified prefix is trusted,
 * and the break is reported as a warning. An equivocation is a problem, because
 * there is no honest value to return.
 *
 * LIMITATION: the chain is unanchored. `verifyChain` detects edits, deletions
 * and reorderings INSIDE the records it is given, but any valid prefix of the
 * file is itself a valid chain: truncating the newest records at a record
 * boundary is not detectable from the file alone. The recovered head is
 * therefore only as fresh as the ledger file; detecting a truncated-but-valid
 * prefix would need an external anchor (a pinned head digest), which this MVP
 * does not have.
 */
export function readTrustSnapshotHeadFromLedger(ledgerPath: string): TrustHeadRead {
  let prefix: { records: readonly LedgerRecord[]; unparsableLine: number | null };
  try {
    prefix = new FileAuditLedger(ledgerPath).listPrefix();
  } catch (error) {
    return {
      epoch: 0,
      digest: null,
      snapshot: null,
      problem: null,
      warning: `the audit ledger could not be read (${error instanceof Error ? error.name : typeof error}); no persisted trust head is available`,
    };
  }
  const records = prefix.records;
  const verdict = verifyChain(records);
  const base = verdict.valid
    ? trustSnapshotHeadOf(records)
    : {
        // SLICE BY INDEX, never by the record's declared seq: a forged record
        // can claim seq 99 at index 1, and `slice(0, 99)` would put it inside the
        // "verified" prefix.
        ...trustSnapshotHeadOf(records.slice(0, verdict.firstBadIndex)),
        warning: `the audit ledger chain is broken (${verdict.reason} at index ${String(verdict.firstBadIndex)}, seq ${String(verdict.firstBadSeq)}); only the verified prefix is trusted for the trust head`,
      };
  if (prefix.unparsableLine === null) return base;
  const torn = `the audit ledger has an unparsable record at line ${String(prefix.unparsableLine)} (a torn append?); only the parseable prefix is trusted for the trust head`;
  return { ...base, warning: base.warning === null ? torn : `${base.warning}; ${torn}` };
}
