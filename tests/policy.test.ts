// Policy decision matrix (Issue #5, Slice 1 acceptance criteria).
//
// Case IDs follow the frozen test matrix:
// A1 accepted; R1–R4 rejected; N1–N5 needs_review; plus invariants.

import { describe, expect, test } from "bun:test";
import type { EvidenceCheck } from "../src/index.js";
import {
  evaluatePolicy,
  GATEWAY_DOMAIN,
  makeCheck,
  RegistryResolutionError,
  resolvePolicyProfile,
  resolveTargetRef,
  resolveTaskRef,
  TRUSTED_ASSESSOR,
} from "../src/index.js";

const CB = "contract-builder-cli";
const UIA = "uia-refimpl";
const WK = "wellknown-fixture";
const PIN_CB = "cb@<pinned-sha>";
const PIN_UIA = "uia@<pinned-sha>";

function okContract(): EvidenceCheck {
  return makeCheck({
    check: "contract",
    status: "ok",
    source: CB,
    sourceRevision: PIN_CB,
    diagnostics: [],
    evidenceRefs: ["fixtures/contracts/demo-analysis"],
  });
}

function failedContract(): EvidenceCheck {
  return makeCheck({
    check: "contract",
    status: "failed",
    source: CB,
    sourceRevision: PIN_CB,
    diagnostics: ["ERR_UNKNOWN_REF: /provisions/3 references unknown term /terms/9"],
    evidenceRefs: ["fixtures/contracts/demo-analysis"],
  });
}

function errorContract(): EvidenceCheck {
  return makeCheck({
    check: "contract",
    status: "error",
    source: CB,
    sourceRevision: PIN_CB,
    diagnostics: ["CLI emitted an error document; no build result was produced"],
  });
}

function okIdentity(): EvidenceCheck {
  return makeCheck({
    check: "identity",
    status: "ok",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: [],
    evidenceRefs: ["idv:demo.analysis-agent@1", "participant:demo.analysis-agent"],
  });
}

function failedIdentity(): EvidenceCheck {
  return makeCheck({
    check: "identity",
    status: "failed",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: ["Presented identity idv:demo.other-agent@1 does not match local binding"],
    evidenceRefs: ["idv:demo.other-agent@1"],
  });
}

function unavailableIdentity(): EvidenceCheck {
  return makeCheck({
    check: "identity",
    status: "unavailable",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: ["No identity-version fixture for target"],
  });
}

function okProvenance(): EvidenceCheck {
  return makeCheck({
    check: "provenance",
    status: "ok",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: [],
    evidenceRefs: [`assessment by ${TRUSTED_ASSESSOR}`, "claim:target_binding", "claim:lineage_continuity"],
  });
}

function failedProvenanceCycle(): EvidenceCheck {
  return makeCheck({
    check: "provenance",
    status: "failed",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: ["CYCLE_DETECTED breaks the required lineage proof"],
  });
}

function failedProvenanceMalformed(): EvidenceCheck {
  return makeCheck({
    check: "provenance",
    status: "failed",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: ["Assessment record invalid: same claim both verified and unverified"],
  });
}

function insufficientProvenanceContested(): EvidenceCheck {
  return makeCheck({
    check: "provenance",
    status: "insufficient",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: ["Required claim unverified; no applicable trusted assessment"],
  });
}

function insufficientProvenanceUnresolved(): EvidenceCheck {
  return makeCheck({
    check: "provenance",
    status: "insufficient",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: ["Unresolved parent blocks the required lineage proof"],
  });
}

function unavailableProvenance(): EvidenceCheck {
  return makeCheck({
    check: "provenance",
    status: "unavailable",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: ["No assessment evidence available"],
  });
}

function errorProvenance(): EvidenceCheck {
  return makeCheck({
    check: "provenance",
    status: "error",
    source: UIA,
    sourceRevision: PIN_UIA,
    diagnostics: ["Adapter mechanism failure; assurance could not be evaluated"],
  });
}

function wellknownLive(): EvidenceCheck {
  return makeCheck({
    check: "discovery_observation",
    status: "ok",
    source: WK,
    diagnostics: ["record_control_verified (control of record, not runtime identity); endpoint live"],
  });
}

function wellknownUnavailable(): EvidenceCheck {
  return makeCheck({
    check: "discovery_observation",
    status: "unavailable",
    source: WK,
    diagnostics: ["Fixture source unavailable"],
  });
}

describe("policy decision matrix", () => {
  test("A1 accepted: happy path with Wellknown omitted", () => {
    const result = evaluatePolicy([okContract(), okIdentity(), okProvenance()]);
    expect(result.decision).toBe("accepted");
    expect(result.matchedRules.map((rule) => rule.rule).sort()).toEqual([
      "contract",
      "identity",
      "provenance",
    ]);
    expect(result.unmetRules).toEqual([]);
    expect(result.reasons).toEqual([]);
  });

  test("A1b accepted: Wellknown unavailable does not affect the decision", () => {
    const result = evaluatePolicy([okContract(), okIdentity(), okProvenance(), wellknownUnavailable()]);
    expect(result.decision).toBe("accepted");
    expect(result.limitations.some((line) => line.includes("discovery_observation"))).toBe(true);
  });

  test("R1 rejected: CB completed build with blocking diagnostics failure", () => {
    const result = evaluatePolicy([failedContract(), okIdentity(), okProvenance()]);
    expect(result.decision).toBe("rejected");
    expect(result.unmetRules.map((rule) => rule.rule)).toEqual(["contract"]);
    expect(result.reasons.some((line) => line.includes("ERR_UNKNOWN_REF"))).toBe(true);
  });

  test("R2 rejected: identity mismatch with local target binding", () => {
    const result = evaluatePolicy([okContract(), failedIdentity(), okProvenance()]);
    expect(result.decision).toBe("rejected");
    expect(result.unmetRules.map((rule) => rule.rule)).toEqual(["identity"]);
  });

  test("R3 rejected: cycle breaks the required lineage proof", () => {
    const result = evaluatePolicy([okContract(), okIdentity(), failedProvenanceCycle()]);
    expect(result.decision).toBe("rejected");
    expect(result.unmetRules.map((rule) => rule.rule)).toEqual(["provenance"]);
  });

  test("R4 rejected: malformed required assessment record (demonstrably invalid)", () => {
    const result = evaluatePolicy([okContract(), okIdentity(), failedProvenanceMalformed()]);
    expect(result.decision).toBe("rejected");
    expect(result.unmetRules.map((rule) => rule.rule)).toEqual(["provenance"]);
  });

  test("N1 needs_review: missing identity evidence", () => {
    const result = evaluatePolicy([okContract(), unavailableIdentity(), okProvenance()]);
    expect(result.decision).toBe("needs_review");
    expect(result.reasons.some((line) => line.includes("Human review"))).toBe(true);
  });

  test("N2 needs_review: CB cannot produce a build result (no fabricated failure)", () => {
    const result = evaluatePolicy([errorContract(), okIdentity(), okProvenance()]);
    expect(result.decision).toBe("needs_review");
    expect(result.decision).not.toBe("rejected");
    expect(result.unmetRules.map((rule) => rule.rule)).toEqual(["contract"]);
  });

  test("N3 needs_review: unresolved parent blocks the required proof", () => {
    const result = evaluatePolicy([okContract(), okIdentity(), insufficientProvenanceUnresolved()]);
    expect(result.decision).toBe("needs_review");
    expect(result.decision).not.toBe("rejected");
  });

  test("N4 needs_review: conflicting/missing trusted assessment (unverified required claim)", () => {
    const result = evaluatePolicy([okContract(), okIdentity(), insufficientProvenanceContested()]);
    expect(result.decision).toBe("needs_review");
  });

  test("N5 needs_review: Wellknown live but provenance unavailable — liveness never substitutes", () => {
    const result = evaluatePolicy([okContract(), okIdentity(), unavailableProvenance(), wellknownLive()]);
    expect(result.decision).toBe("needs_review");
    expect(result.decision).not.toBe("accepted");
    expect(result.unmetRules.map((rule) => rule.rule)).toEqual(["provenance"]);
    expect(result.limitations.some((line) => line.includes("discovery_observation"))).toBe(true);
  });

  test("needs_review: provenance adapter mechanism error", () => {
    const result = evaluatePolicy([okContract(), okIdentity(), errorProvenance()]);
    expect(result.decision).toBe("needs_review");
  });
});

describe("policy invariants", () => {
  test("missing/unavailable/error/unknown required evidence never yields accepted", () => {
    const statuses = ["failed", "insufficient", "unavailable", "error", "unknown", "not_requested"] as const;
    for (const status of statuses) {
      const result = evaluatePolicy([
        okContract(),
        okIdentity(),
        makeCheck({ check: "provenance", status, source: UIA }),
      ]);
      expect(result.decision).not.toBe("accepted");
    }
  });

  test("Wellknown ok never satisfies a missing required check", () => {
    const result = evaluatePolicy([okContract(), okIdentity(), wellknownLive()]);
    expect(result.decision).toBe("needs_review");
    expect(result.unmetRules.map((rule) => rule.rule)).toEqual(["provenance"]);
  });

  test("a demonstrable violation dominates an unestablishable rule", () => {
    const result = evaluatePolicy([failedContract(), unavailableIdentity(), okProvenance()]);
    expect(result.decision).toBe("rejected");
    expect(result.unmetRules.map((rule) => rule.rule).sort()).toEqual(["contract", "identity"]);
  });

  test("a required check that was never evaluated is unestablishable, not accepted", () => {
    const result = evaluatePolicy([okContract(), okIdentity()]);
    expect(result.decision).toBe("needs_review");
    expect(result.unmetRules.map((rule) => rule.rule)).toEqual(["provenance"]);
  });

  test("not_requested is invalid for a required check and keeps the decision fail-closed", () => {
    const result = evaluatePolicy([
      okContract(),
      okIdentity(),
      makeCheck({ check: "provenance", status: "not_requested", source: UIA }),
    ]);
    expect(result.decision).toBe("needs_review");
  });

  test("needs_review always explains why human review is required", () => {
    const result = evaluatePolicy([okContract(), unavailableIdentity(), okProvenance()]);
    expect(result.decision).toBe("needs_review");
    expect(result.reasons.length).toBeGreaterThan(0);
    expect(result.unmetRules.every((rule) => rule.reason !== undefined)).toBe(true);
  });

  test("duplicate required checks are ignored and recorded as limitations", () => {
    const result = evaluatePolicy([okContract(), okContract(), okIdentity(), okProvenance()]);
    expect(result.decision).toBe("accepted");
    expect(result.limitations.some((line) => line.includes("Duplicate required checks"))).toBe(true);
  });

  test("evaluation is deterministic across orderings", () => {
    const a = evaluatePolicy([okContract(), failedIdentity(), insufficientProvenanceContested()]);
    const b = evaluatePolicy([
      insufficientProvenanceContested(),
      okIdentity(),
      failedContract(),
      okContract(),
    ]);
    expect(a.decision).toBe(b.decision);
    expect(a.decision).toBe("rejected");
  });
});

describe("local registries", () => {
  test("resolves the demo task/target/policy refs", () => {
    expect(resolveTaskRef("task:demo.analysis").contractFixturePath).toBe("fixtures/contracts/demo-analysis");
    expect(resolveTargetRef("target:demo.analysis-agent").identityVersionId).toBe(
      "idv:demo.analysis-agent@1",
    );
    expect(resolvePolicyProfile("demo.strict").revision).toBe("v0.1");
  });

  test("unknown refs fail closed with a typed error", () => {
    expect(() => resolveTaskRef("task:nope")).toThrow(RegistryResolutionError);
    expect(() => resolveTargetRef("target:nope")).toThrow(RegistryResolutionError);
    expect(() => resolvePolicyProfile("nope")).toThrow(RegistryResolutionError);
  });

  test("the trusted assessor is not the gateway domain", () => {
    expect(TRUSTED_ASSESSOR).not.toBe(GATEWAY_DOMAIN);
    expect(TRUSTED_ASSESSOR).toBe("domain:demo.assessor");
  });
});
