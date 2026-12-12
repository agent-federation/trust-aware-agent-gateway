// Normalized evidence construction helpers (Slice 1).
//
// Adapters (Slices 2–3) will produce EvidenceCheck values through these
// constructors so the frozen mapping rules stay in one place. Slice 1 uses
// them in fixtures and tests only; no CB/UIA imports are allowed here.

import type { EvidenceCheck, EvidenceStatus } from "./types.js";

export interface CheckInput {
  readonly check: EvidenceCheck["check"];
  readonly status: EvidenceStatus;
  readonly source: string;
  readonly sourceRevision?: string;
  readonly diagnostics?: readonly string[];
  readonly evidenceRefs?: readonly string[];
}

export function makeCheck(input: CheckInput): EvidenceCheck {
  return Object.freeze({
    check: input.check,
    status: input.status,
    source: input.source,
    ...(input.sourceRevision === undefined ? {} : { sourceRevision: input.sourceRevision }),
    diagnostics: Object.freeze(input.diagnostics ?? []),
    evidenceRefs: Object.freeze(input.evidenceRefs ?? []),
  });
}
