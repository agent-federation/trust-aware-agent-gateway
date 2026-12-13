// demo.strict policy v0 (frozen, Issue #5).
//
// Gateway-owned demo policy. It is not a CB, UIA or Wellknown policy.
//
// Decision rules (frozen):
// - rejected only when a required rule is demonstrably violated (status `failed`);
// - needs_review when no required rule is violated but a required rule cannot
//   be established (insufficient/unavailable/error/unknown);
// - accepted only when every required rule is `ok`.
//
// Optional evidence (discovery_observation) never affects the decision.

import type { PolicyProfileEntry } from "./registry.js";
import type { Decision, EvidenceCheck, EvidenceStatus } from "./types.js";
import { isUnestablishableStatus } from "./types.js";

export const POLICY_PROFILE = "demo.strict";
export const POLICY_REVISION = "v0.1";

/**
 * Required checks for demo.strict v0, in evaluation order. The order is
 * presentation order only: the decision does not depend on it, because a
 * demonstrable violation dominates an unestablishable rule.
 */
export const REQUIRED_CHECKS = [
  "contract",
  "identity",
  "provenance",
] as const satisfies readonly EvidenceCheck["check"][];

export type RequiredCheck = (typeof REQUIRED_CHECKS)[number];

export interface PolicyRuleOutcome {
  readonly rule: RequiredCheck;
  readonly required: true;
  readonly status: EvidenceStatus;
  readonly matched: boolean;
  /** Why the rule was not satisfied, when it was not. */
  readonly reason?: string;
}

export interface PolicyEvaluation {
  readonly decision: Decision;
  readonly profile: string;
  readonly policyRevision: string;
  readonly matchedRules: readonly PolicyRuleOutcome[];
  readonly unmetRules: readonly PolicyRuleOutcome[];
  readonly reasons: readonly string[];
  readonly limitations: readonly string[];
}

function isRequired(check: EvidenceCheck): check is EvidenceCheck & { check: RequiredCheck } {
  return (REQUIRED_CHECKS as readonly string[]).includes(check.check);
}

/**
 * Pure, deterministic decision function over normalized evidence checks.
 *
 * Priority (frozen): a demonstrable violation (`failed`) of any required rule
 * dominates an unestablishable required rule. Missing evidence never becomes a
 * rejection, and unknown/optional evidence never becomes acceptance.
 *
 * Issue #24: `profileEntry` names the registered profile being evaluated. It
 * changes only the reported profile/revision labels; the decision math is
 * identical for every profile. Profile-specific provenance semantics (the
 * local-acceptance path) live in the UIA adapter, before this function runs:
 * an acceptance record may raise provenance from `insufficient` to `ok` and
 * never touches `failed`/`error`/`unavailable` — so `failed` still dominates
 * and missing evidence is never positive, for every profile.
 */
/**
 * A ceiling imposed on the verdict by something OUTSIDE the evidence checks.
 *
 * Issue #45 (invariant I): a runtime-registry target whose evidence is
 * `attestation: "none"` can never reach `accepted`, whatever the checks say.
 * This is deliberately a policy input rather than something an evaluator adds
 * to its own result: the ceiling is applied where the verdict is computed, so a
 * new adapter or profile cannot bypass it by simply not knowing about it.
 */
export interface VerdictCeiling {
  /**
   * The strongest verdict still permitted.
   *
   * Narrowed to `needs_review` on purpose (audit F-04): `rejected` would let a
   * ceiling make a verdict STRICTER than the evidence justifies — turning
   * needs_review into rejected — which contradicts "a ceiling only lowers".
   * Allowing a ceiling to reject would also mean a trust-configuration cap could
   * assert a demonstrable violation that was never demonstrated.
   */
  readonly maxDecision: "needs_review";
  /** Why the ceiling applies. Becomes a reason and a limitation of the decision. */
  readonly reason: string;
}

/**
 * Reads a ceiling that arrived from outside the type system (Issue #79).
 *
 * The declared type allows one value — `needs_review` — but an exported function
 * is reachable with anything, and `undefined` is a decision while `undefined` is
 * not a verdict. So a ceiling that cannot be understood is **ignored and
 * reported**, never obeyed and never allowed to throw:
 *
 * - absent (`undefined`/`null`), or a non-object → no ceiling, and a limitation
 *   if the caller passed something that was not absent;
 * - `maxDecision` other than `needs_review` → ignored, because a ceiling that
 *   could say `accepted` would be a ceiling that does not cap anything, and one
 *   that said `rejected` would assert a violation nobody demonstrated;
 * - a `reason` that is not a string → replaced with a stated placeholder, since
 *   the reason is quoted into the decision's own reasons.
 *
 * Fail-closed in the direction that matters: dropping a ceiling can only make the
 * verdict more permissive, so an unusable ceiling that was silently obeyed would
 * be the worse failure — which is why the drop is recorded as a limitation
 * rather than being silent.
 */
function normalizeCeiling(ceiling: unknown): {
  readonly ceiling?: VerdictCeiling;
  readonly malformed?: string;
} {
  if (ceiling === undefined || ceiling === null) return {};
  if (typeof ceiling !== "object") {
    return {
      malformed: `A verdict ceiling of type ${typeof ceiling} was ignored: it is not a ceiling object.`,
    };
  }
  const candidate = ceiling as Partial<VerdictCeiling>;
  if (candidate.maxDecision !== "needs_review") {
    // Do NOT clamp to needs_review here: a ceiling claiming `accepted` was not
    // asking for more review, and silently turning it into one would invent a
    // reason the caller never gave. Ignoring it keeps the decision driven by the
    // evidence, which is the safer direction.
    return {
      malformed: `A verdict ceiling with maxDecision ${JSON.stringify(candidate.maxDecision)} was ignored: only "needs_review" can cap a verdict.`,
    };
  }
  return {
    ceiling: {
      maxDecision: "needs_review",
      reason:
        typeof candidate.reason === "string" && candidate.reason !== ""
          ? candidate.reason
          : "(no reason given)",
    },
  };
}

export function evaluatePolicy(
  checks: readonly EvidenceCheck[],
  profileEntry?: Pick<PolicyProfileEntry, "policyProfile" | "revision">,
  ceiling?: VerdictCeiling,
): PolicyEvaluation {
  const matched: PolicyRuleOutcome[] = [];
  const unmet: PolicyRuleOutcome[] = [];
  const reasons: string[] = [];
  const limitations: string[] = [];

  const byCheck = new Map<RequiredCheck, EvidenceCheck>();
  const duplicates: string[] = [];
  for (const check of checks) {
    if (!isRequired(check)) {
      // Optional evidence never affects the decision.
      if (check.status === "not_requested") {
        continue;
      }
      limitations.push(
        check.status === "ok"
          ? `Optional evidence ${check.check} from ${check.source} is present but supplementary; it does not affect the decision.`
          : `Optional evidence ${check.check} from ${check.source} is ${check.status}; it does not affect the decision.`,
      );
      continue;
    }
    if (byCheck.has(check.check)) {
      duplicates.push(check.check);
      continue;
    }
    byCheck.set(check.check, check);
  }

  let violated = false;
  let unestablishable = false;

  for (const rule of REQUIRED_CHECKS) {
    const check = byCheck.get(rule);
    if (check === undefined) {
      unestablishable = true;
      unmet.push({
        rule,
        required: true,
        status: "unavailable",
        matched: false,
        reason: `Required check "${rule}" was not evaluated: no evidence submitted.`,
      });
      reasons.push(`Required check "${rule}" has no evidence; the condition cannot be established.`);
      continue;
    }
    if (check.status === "ok") {
      matched.push({ rule, required: true, status: "ok", matched: true });
      continue;
    }
    if (check.status === "failed") {
      violated = true;
      unmet.push({
        rule,
        required: true,
        status: "failed",
        matched: false,
        reason: `Required check "${rule}" demonstrably failed.`,
      });
      reasons.push(
        `Required check "${rule}" demonstrably failed${
          check.diagnostics.length > 0 ? `: ${check.diagnostics[0]}` : ""
        }.`,
      );
      continue;
    }
    if (isUnestablishableStatus(check.status)) {
      unestablishable = true;
      unmet.push({
        rule,
        required: true,
        status: check.status,
        matched: false,
        reason: `Required check "${rule}" could not be established (${check.status}).`,
      });
      reasons.push(
        `Required check "${rule}" cannot be established (${check.status})${
          check.diagnostics.length > 0 ? `: ${check.diagnostics[0]}` : ""
        }. Human review is required.`,
      );
      continue;
    }
    // 'not_requested' is not a valid status for a required check: treating it
    // as unestablishable keeps the policy fail-closed.
    unestablishable = true;
    unmet.push({
      rule,
      required: true,
      status: "unknown",
      matched: false,
      reason: `Required check "${rule}" was not requested; a required check must always be evaluated.`,
    });
    reasons.push(`Required check "${rule}" was not requested; this is treated as unestablishable evidence.`);
  }

  if (duplicates.length > 0) {
    limitations.push(`Duplicate required checks ignored: ${[...new Set(duplicates)].sort().join(", ")}.`);
  }

  let decision: Decision;
  if (violated) {
    decision = "rejected";
  } else if (unestablishable) {
    decision = "needs_review";
  } else {
    decision = "accepted";
  }

  // Issue #45: an external ceiling can only lower the verdict, never raise it.
  // A demonstrable violation still wins (rejected is already below the ceiling),
  // and a ceiling can never turn needs_review into accepted.
  //
  // Issue #79: the guarantee above is enforced HERE, not by the type annotation
  // at the one call site. `evaluatePolicy` is exported and its callers are not
  // all the orchestrator; a hand-built ceiling reached it and produced a decision
  // of `undefined`, an `accepted` raised over missing evidence, or a throw. A
  // function that owns a guarantee has to check it rather than trust its caller.
  let ceilingApplied = false;
  const ceilingInstruction = normalizeCeiling(ceiling);
  if (ceilingInstruction.malformed) limitations.push(ceilingInstruction.malformed);
  const effectiveCeiling = ceilingInstruction.ceiling;
  if (
    effectiveCeiling !== undefined &&
    decision !== "rejected" &&
    decision !== effectiveCeiling.maxDecision
  ) {
    decision = effectiveCeiling.maxDecision;
    ceilingApplied = true;
  }

  if (ceilingApplied && effectiveCeiling !== undefined) {
    reasons.push(`Verdict capped at ${effectiveCeiling.maxDecision}: ${effectiveCeiling.reason}`);
    limitations.push(
      `The strongest verdict this decision could reach was ${effectiveCeiling.maxDecision}, independently of the evidence checks: ${effectiveCeiling.reason}`,
    );
  }

  if (decision === "needs_review" && !ceilingApplied) {
    reasons.push(
      "Human review is required because required evidence is missing, unavailable or unevaluable.",
    );
  }

  return Object.freeze({
    decision,
    profile: profileEntry?.policyProfile ?? POLICY_PROFILE,
    policyRevision: profileEntry?.revision ?? POLICY_REVISION,
    matchedRules: Object.freeze(matched),
    unmetRules: Object.freeze(unmet),
    reasons: Object.freeze(reasons),
    limitations: Object.freeze(limitations),
  });
}
