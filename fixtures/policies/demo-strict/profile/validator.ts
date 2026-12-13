// Profile-owned checks for the DECLARED demo.strict policy document.
//
// Scope, deliberately: this validator checks that the document is INTERNALLY
// coherent. It does NOT compare the declaration against the gateway's code,
// because the Contract Builder engine gives a profile a view and source text
// only — there is no channel for code constants — and faking one (writing the
// expected values into the document) would let the declaration agree with
// itself.
//
// The cross-check lives in `src/policyContract.ts` in the gateway, where the
// declaration and the enforced policy are both visible. Two halves, each honest
// about what it can see:
//
//   CB build  -> the document is well-formed and self-consistent
//   gateway   -> the document describes the policy that is actually enforced
export const validate = async (_model, ctx) => {
  const view = ctx.view;
  const findings = [];
  const policies = view.policies ?? [];
  if (policies.length === 0) {
    return [
      {
        code: "demo.strict-policy.missing",
        entityId: "demo.strict",
        location: { file: "policy.yml", pointer: "/policies" },
        data: {},
      },
    ];
  }

  // AUDIT FIX: every declared profile is checked, not just the first. The
  // document declares one entry per registered profile, so checking [0] left
  // every subsequent profile unvalidated while the build still passed.
  const ids = policies.map((entry) => entry.profile);
  const duplicated = ids.filter((id) => id !== null && ids.indexOf(id) !== ids.lastIndexOf(id));
  if (duplicated.length > 0) {
    findings.push({
      code: "demo.strict-policy.duplicate-profile",
      entityId: "demo.strict",
      location: { file: "policy.yml", pointer: "/policies" },
      data: { profiles: [...new Set(duplicated)].join(", ") },
    });
  }

  for (const policy of policies) {
    findings.push(...checkPolicy(policy));
  }
  return findings;
};

/**
 * Internal coherence of ONE declared profile.
 *
 * Separate from `validate` so every entry is checked: an earlier version ran
 * these rules against `view.policies[0]` only, and a second profile could carry
 * any inconsistency and still build.
 */
function checkPolicy(policy) {
  const findings = [];

  // Rule 1: dominance must be total over the declared vocabulary. A policy that
  // does not say what to do with a status it names is not a policy: evidence
  // would arrive and the document would have no answer for it.
  const vocabulary = new Set(policy.status_vocabulary ?? []);
  const dominance = policy.dominance ?? {};
  const covered = new Set([
    dominance.violated,
    dominance.satisfied,
    ...(dominance.unestablishable ?? []),
  ]);
  const uncovered = [...vocabulary].filter((status) => !covered.has(status));
  const invented = [...covered].filter((status) => status !== undefined && !vocabulary.has(status));
  if (uncovered.length > 0 || invented.length > 0) {
    findings.push({
      code: "demo.strict-policy.dominance-incomplete",
      entityId: "demo.strict",
      location: { file: "policy.yml", pointer: "/dominance" },
      data: {
        uncovered: uncovered.join(","),
        invented: invented.join(","),
      },
    });
  }

  // Rule 2: the three dominance classes must be disjoint. A status that is both
  // "violated" and "unestablishable" makes the decision order ambiguous, and an
  // ambiguous order is how a policy starts answering differently on two runs.
  const unestablishable = new Set(dominance.unestablishable ?? []);
  const overlaps = [];
  if (dominance.violated !== undefined && unestablishable.has(dominance.violated)) {
    overlaps.push(`${dominance.violated} (violated + unestablishable)`);
  }
  if (dominance.satisfied !== undefined && unestablishable.has(dominance.satisfied)) {
    overlaps.push(`${dominance.satisfied} (satisfied + unestablishable)`);
  }
  if (dominance.violated !== undefined && dominance.violated === dominance.satisfied) {
    overlaps.push(`${dominance.violated} (violated + satisfied)`);
  }
  if (overlaps.length > 0) {
    findings.push({
      code: "demo.strict-policy.dominance-overlap",
      entityId: "demo.strict",
      location: { file: "policy.yml", pointer: "/dominance" },
      data: { overlaps: overlaps.join("; ") },
    });
  }

  // Rule 3: required and optional evidence must be disjoint. Evidence that is
  // both required and optional is exactly the ambiguity the frozen policy
  // forbids — optional evidence "never affects the decision".
  const required = new Set(policy.required_rules ?? []);
  const both = (policy.optional_evidence ?? []).filter((item) => required.has(item));
  if (both.length > 0) {
    findings.push({
      code: "demo.strict-policy.required-and-optional",
      entityId: "demo.strict",
      location: { file: "policy.yml", pointer: "/optional_evidence" },
      data: { overlap: both.join(",") },
    });
  }

  // Rule 4: a ceiling may only lower a verdict. Declaring otherwise describes a
  // policy the gateway refuses to implement, so the declaration is checked.
  const ceiling = policy.ceiling ?? {};
  if (ceiling.may_raise !== false || ceiling.may_reject !== false) {
    findings.push({
      code: "demo.strict-policy.ceiling-escalates",
      entityId: String(policy.profile ?? "demo.strict"),
      location: { file: "policy.yml", pointer: "/ceiling" },
      data: { may_raise: String(ceiling.may_raise), may_reject: String(ceiling.may_reject) },
    });
  }

  return findings;
}