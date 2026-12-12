// Operator review store (Issue #18, human review loop).
//
// Records a human operator's verdict on a `needs_review` decision as a real
// UIA LocalAcceptanceRecord (validated by the pinned UIA library) and consults
// it later as explicit, source-labelled evidence.
//
// Frozen context (Issue #5 decision 5 + Issue #18):
// - accepting domain: domain:demo.gateway — the operator acts for the gateway's
//   owner as a LOCAL domain decision; it is not self-attestation of identity
//   evidence and never satisfies the identity binding rule;
// - context scope: delegation:evaluate_delegation:v0;
// - subject binding: the exact target identity version under review;
// - grounding assessments: the assessment IDs from the provenance check;
// - policy_rule_ref: demo.strict:human-review:v0.1;
// - POLICY_REQUIRED / NOT_APPLICABLE are never positive evidence.
//
// The store is append-only JSONL; records are never rewritten.

import { appendFileSync, existsSync, readFileSync } from "node:fs";
import type { UiaModule } from "./adapters/uiaAdapter.js";

export const ACCEPTING_DOMAIN = "domain:demo.gateway";
export const REVIEW_CONTEXT_SCOPE = "delegation:evaluate_delegation:v0";
export const REVIEW_POLICY_RULE = "demo.strict:human-review:v0.1";
export const REVIEW_SOURCE = "operator-review";

export interface OperatorVerdictInput {
  /** Target registry ref the verdict applies to. */
  readonly targetRef: string;
  /** The exact identity version under review (subject binding). */
  readonly identityVersionId: string;
  readonly verdict: "ACCEPTED" | "REJECTED";
  /** Human principal recording the decision. */
  readonly decidedBy: string;
  /** Milliseconds since epoch; injectable for deterministic tests. */
  readonly decidedAt: number;
  /** Assessment IDs that grounded the provenance check being reviewed. */
  readonly groundingAssessmentIds: readonly string[];
  /** Free-text justification preserved verbatim in the record note field... */
  readonly justification: string;
  /** Acceptance id; defaults to a deterministic value derived from the input. */
  readonly acceptanceId?: string;
}

export interface StoredAcceptanceRecord {
  readonly acceptanceId: string;
  readonly record: Record<string, unknown>;
  readonly lifecycleState: "ACTIVE" | "SUSPENDED" | "REINSTATED" | "REVOKED" | "EXPIRED";
}

/** Deterministic acceptance id from the verdict input. */
export function acceptanceIdFor(input: OperatorVerdictInput): string {
  const basis = JSON.stringify({
    at: input.decidedAt,
    by: input.decidedBy,
    subject: input.identityVersionId,
    verdict: input.verdict,
  });
  let hash = 0;
  for (const byte of Buffer.from(basis)) {
    hash = ((hash << 5) - hash + byte) | 0;
  }
  return `acceptance:operator:${(hash >>> 0).toString(16).padStart(8, "0")}`;
}

/**
 * Builds and validates a UIA LocalAcceptanceRecord via the pinned library's
 * boundary validator. Malformed input is rejected, never coerced.
 */
export function buildAcceptanceRecord(
  input: OperatorVerdictInput,
  uia: UiaModule,
): { readonly acceptanceId: string; readonly record: Record<string, unknown> } {
  const acceptanceId = input.acceptanceId ?? acceptanceIdFor(input);
  const record = {
    acceptance_id: acceptanceId,
    subject_version_id: input.identityVersionId,
    accepting_domain: ACCEPTING_DOMAIN,
    context_scope: REVIEW_CONTEXT_SCOPE,
    grounding_assessments: [...input.groundingAssessmentIds],
    decision: input.verdict,
    policy_rule_ref: REVIEW_POLICY_RULE,
    decided_by_principal: input.decidedBy,
    decided_at: input.decidedAt,
  };
  const validated = (
    uia as unknown as {
      createLocalAcceptanceRecord: (value: unknown) => { ok: boolean; error?: { message: string } };
    }
  ).createLocalAcceptanceRecord(record);
  if (!validated.ok) {
    throw new Error(
      `Operator verdict rejected by UIA boundary validation: ${validated.error?.message ?? "unknown"}`,
    );
  }
  return { acceptanceId, record };
}

export interface ReviewStore {
  readonly append: (entry: StoredAcceptanceRecord) => void;
  readonly list: () => readonly StoredAcceptanceRecord[];
}

/** Append-only JSONL store. Missing files start empty; records never rewritten. */
export class FileReviewStore implements ReviewStore {
  constructor(private readonly path: string) {}

  append(entry: StoredAcceptanceRecord): void {
    appendFileSync(this.path, `${JSON.stringify(entry)}\n`);
  }

  list(): readonly StoredAcceptanceRecord[] {
    if (!existsSync(this.path)) {
      return [];
    }
    const lines = readFileSync(this.path, "utf8")
      .split("\n")
      .filter((line) => line.trim().length > 0);
    return lines.map((line) => JSON.parse(line) as StoredAcceptanceRecord);
  }
}

/** In-memory store for tests. */
export class MemoryReviewStore implements ReviewStore {
  private readonly entries: StoredAcceptanceRecord[] = [];

  append(entry: StoredAcceptanceRecord): void {
    this.entries.push(entry);
  }

  list(): readonly StoredAcceptanceRecord[] {
    return [...this.entries];
  }
}

/**
 * Records one operator verdict. The UIA boundary validator decides whether the
 * record is well-formed; the store never rewrites history.
 */
export function recordOperatorReview(
  input: OperatorVerdictInput,
  uia: UiaModule,
  store: ReviewStore,
): StoredAcceptanceRecord {
  const built = buildAcceptanceRecord(input, uia);
  const entry: StoredAcceptanceRecord = {
    acceptanceId: built.acceptanceId,
    record: built.record,
    lifecycleState: "ACTIVE",
  };
  store.append(entry);
  return entry;
}
