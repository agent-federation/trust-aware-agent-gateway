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
import type {
  AcceptanceLifecycleState,
  LifecycleTransitionRule,
  LocalAcceptanceProfile,
} from "./registry.js";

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

// ---------------------------------------------------------------------------
// Lifecycle (Issue #24): transitions go through the pinned UIA library's
// applyLifecycle with an explicit policy built from profile data — never a
// homemade state machine. REVOKED/EXPIRED are terminal: UIA reports them as
// NOT_APPLICABLE, so a revoked record can never upgrade provenance again.
// ---------------------------------------------------------------------------

export interface LifecycleEventInput {
  readonly acceptanceId: string;
  readonly newState: AcceptanceLifecycleState;
  readonly transitionReason: string;
  readonly evidenceRefs?: readonly string[];
  /** Milliseconds since epoch; injectable for deterministic tests. */
  readonly effectiveAt: number;
}

/**
 * Builds and validates a UIA §9.3 lifecycle event via the pinned library.
 * Returns the **validated** UIA event (`validated.value`), not the raw input:
 * downstream `applyLifecycle` must consume exactly what the boundary accepted,
 * so a coercible-but-invalid input can never reach the transition engine.
 */
export function buildLifecycleEvent(
  input: LifecycleEventInput,
  uia: UiaModule,
): { readonly event: Record<string, unknown>; readonly newState: AcceptanceLifecycleState } {
  const event = {
    event_id: `event:acceptance:${input.acceptanceId}:${input.newState.toLowerCase()}:${input.effectiveAt}`,
    acceptance_id: input.acceptanceId,
    new_state: input.newState,
    transition_reason: input.transitionReason,
    evidence_refs: [...(input.evidenceRefs ?? [])],
    effective_at: input.effectiveAt,
  };
  const validated = uia.createLocalAcceptanceLifecycleEvent(event);
  if (!validated.ok) {
    throw new Error(
      `Lifecycle event rejected by UIA boundary validation: ${validated.error?.message ?? "unknown"}`,
    );
  }
  return { event: validated.value as Record<string, unknown>, newState: input.newState };
}

/**
 * The gateway's explicit lifecycle policy, derived from the profile's
 * transition table. A transition is allowed only when the table lists
 * `previousState → newState`; terminal states (REVOKED, EXPIRED) list no
 * outgoing transitions, so a revoked record cannot be resurrected.
 */
export function lifecyclePolicyFor(
  profile: Pick<LocalAcceptanceProfile, "lifecycleTransitions" | "temporalBasis">,
): { readonly allowsTransition: (input: unknown) => boolean } {
  const transitions = profile.lifecycleTransitions;
  return {
    allowsTransition: (input: unknown) => {
      const { previousState, event } = input as {
        previousState: AcceptanceLifecycleState;
        event: { readonly new_state: AcceptanceLifecycleState };
      };
      return transitions.some(
        (rule: LifecycleTransitionRule) => rule.to === event.new_state && rule.from.includes(previousState),
      );
    },
  };
}

export interface LifecycleApplyResult {
  readonly status: "TRANSITIONED" | "REJECTED" | "POLICY_REQUIRED";
  readonly state: AcceptanceLifecycleState;
  readonly previousState: AcceptanceLifecycleState;
}

/**
 * Applies one lifecycle event to the latest stored entry with the given
 * acceptance id, through UIA applyLifecycle under the profile's explicit
 * policy. On TRANSITIONED the updated state is appended as a new entry (the
 * store is append-only; the latest entry per acceptance id is authoritative).
 */
export function applyAcceptanceLifecycle(
  store: ReviewStore,
  input: LifecycleEventInput,
  uia: UiaModule,
  profile: Pick<LocalAcceptanceProfile, "lifecycleTransitions" | "temporalBasis">,
): LifecycleApplyResult {
  const entry = store
    .list()
    .filter((candidate) => candidate.acceptanceId === input.acceptanceId)
    .at(-1);
  if (entry === undefined) {
    throw new Error(`Unknown acceptance id: ${input.acceptanceId}`);
  }
  const built = buildLifecycleEvent(input, uia);
  const result = uia.applyLifecycle(
    entry.record,
    built.event,
    entry.lifecycleState,
    { basis: profile.temporalBasis, declared: {}, trust: {} },
    lifecyclePolicyFor(profile),
  );
  if (!result.ok) {
    throw new Error(`UIA lifecycle mechanism failure: ${result.error?.message ?? "unknown"}`);
  }
  const transition = result.value as {
    status: "TRANSITIONED" | "REJECTED" | "POLICY_REQUIRED";
    state?: AcceptanceLifecycleState;
  };
  if (transition.status === "TRANSITIONED" && transition.state !== undefined) {
    store.append({ ...entry, lifecycleState: transition.state });
    return {
      status: "TRANSITIONED",
      state: transition.state,
      previousState: entry.lifecycleState,
    };
  }
  return { status: transition.status, state: entry.lifecycleState, previousState: entry.lifecycleState };
}

/**
 * Convenience revocation: one call turns the latest entry for an acceptance id
 * into REVOKED, verifiable by reading the store back. POLICY_REQUIRED or a
 * rejected transition are surfaced as thrown errors, never as a silent no-op.
 */
export function revokeAcceptance(
  store: ReviewStore,
  acceptanceId: string,
  uia: UiaModule,
  profile: Pick<LocalAcceptanceProfile, "lifecycleTransitions" | "temporalBasis">,
  options: {
    readonly reason?: string;
    readonly effectiveAt?: number;
    readonly evidenceRefs?: readonly string[];
  } = {},
): LifecycleApplyResult {
  const result = applyAcceptanceLifecycle(
    store,
    {
      acceptanceId,
      newState: "REVOKED",
      transitionReason: options.reason ?? "revoked by operator request",
      ...(options.evidenceRefs === undefined ? {} : { evidenceRefs: options.evidenceRefs }),
      effectiveAt: options.effectiveAt ?? Date.now(),
    },
    uia,
    profile,
  );
  if (result.status !== "TRANSITIONED" || result.state !== "REVOKED") {
    throw new Error(
      `Revocation did not complete: ${result.status} (state ${result.state}, previous ${result.previousState})`,
    );
  }
  return result;
}
