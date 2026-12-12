// Evidence status vocabulary (Issue #5, Slice 1).
// One gateway-owned vocabulary for every evidence check. Adapter mapping rules
// are frozen in Issue #5 and must not be reinterpreted per check.

export const EVIDENCE_STATUSES = [
  "ok",
  "failed",
  "insufficient",
  "unavailable",
  "error",
  "not_requested",
  "unknown",
] as const;

export type EvidenceStatus = (typeof EVIDENCE_STATUSES)[number];

/** A required check is one the policy needs to reach `accepted`. */
export function isRequiredStatusDeterminate(status: EvidenceStatus): boolean {
  return status === "ok" || status === "failed";
}

/** A required check that cannot be established must lead to `needs_review`. */
export function isUnestablishableStatus(status: EvidenceStatus): boolean {
  return status === "insufficient" || status === "unavailable" || status === "error" || status === "unknown";
}

export interface EvidenceCheck {
  /** Gateway-owned check group, e.g. "contract", "identity", "provenance". */
  readonly check: "contract" | "identity" | "provenance" | "discovery_observation";
  readonly status: EvidenceStatus;
  /** Source label, e.g. "contract-builder-cli", "uia-refimpl", "wellknown-fixture". */
  readonly source: string;
  /** Adapter or source revision label when applicable (pin/SHA/version). */
  readonly sourceRevision?: string;
  /** Human-readable diagnostics preserved from the source; never fabricated. */
  readonly diagnostics: readonly string[];
  /** References to the evidence objects used (fixture paths, record IDs). */
  readonly evidenceRefs: readonly string[];
}

/** Gateway decisions. Contextual outcomes, never universal trust judgments. */
export type Decision = "accepted" | "rejected" | "needs_review";
