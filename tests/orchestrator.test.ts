// Orchestrator end-to-end tests (Issue #9, Slice 5 acceptance).
//
// Runs the real CB and real UIA through evaluateDelegation and verifies the
// three decisions plus response invariants.

import { describe, expect, test } from "bun:test";
import { type DelegationDecision, evaluateDelegation } from "../src/orchestrator.js";

const REPO_ROOT = import.meta.dir + "/..";
const DEMO_NOW = 1_700_000_000_000;
const CB_ROOT = process.env.GATEWAY_CB_ROOT;
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT;

const VALID = [
  { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
];
const INVALID = [
  { id: "INVOKE-001", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
];

function config() {
  return {
    now: DEMO_NOW,
    ...(CB_ROOT === undefined ? {} : { cbRepoRoot: CB_ROOT }),
    ...(UIA_ROOT === undefined ? {} : { uiaRoot: UIA_ROOT }),
  };
}

describe("evaluateDelegation (end-to-end, real CB + UIA)", () => {
  test("accepted: valid delegation", async () => {
    const result = await evaluateDelegation(
      {
        taskRef: "task:demo.analysis",
        targetRef: "target:demo.analysis-agent",
        invocations: VALID,
        policyProfile: "demo.strict",
      },
      config(),
    );
    expect(result.decision).toBe("accepted");
    expect(result.policy?.profile).toBe("demo.strict");
    expect(result.policy?.policyRevision).toBe("v0");
    const statuses = Object.fromEntries(result.checks.map((check) => [check.check, check.status]));
    expect(statuses["contract"]).toBe("ok");
    expect(statuses["identity"]).toBe("ok");
    expect(statuses["provenance"]).toBe("ok");
    expect(statuses["discovery_observation"]).toBe("not_requested");
    expect(result.reasons).toEqual([]);
    expect(result.resolutionErrors).toEqual([]);
  });

  test("rejected: invalid contract input (real CB diagnostics preserved)", async () => {
    const result = await evaluateDelegation(
      {
        taskRef: "task:demo.analysis",
        targetRef: "target:demo.analysis-agent",
        invocations: INVALID,
        policyProfile: "demo.strict",
      },
      config(),
    );
    expect(result.decision).toBe("rejected");
    expect(result.policy?.unmetRules.map((rule) => rule.rule)).toEqual(["contract"]);
    expect(result.reasons.some((line) => line.includes("payload kind"))).toBe(true);
  });

  test("rejected: identity mismatch with local binding", async () => {
    const result = await evaluateDelegation(
      {
        taskRef: "task:demo.analysis",
        targetRef: "target:demo.mismatched-agent",
        invocations: VALID,
        policyProfile: "demo.strict",
      },
      config(),
    );
    expect(result.decision).toBe("rejected");
    // The demonstrable identity violation dominates; provenance stays
    // unestablishable ("error": not evaluated) and is reported as unmet too.
    expect(result.policy?.unmetRules.map((rule) => rule.rule)).toContain("identity");
    expect(result.checks.find((check) => check.check === "identity")?.status).toBe("failed");
    expect(result.checks.find((check) => check.check === "provenance")?.status).toBe("error");
  });

  test("needs_review: insufficient provenance with live Wellknown observation", async () => {
    const result = await evaluateDelegation(
      {
        taskRef: "task:demo.analysis",
        targetRef: "target:demo.analysis-agent-insufficient",
        invocations: VALID,
        policyProfile: "demo.strict",
        includeWellknownObservation: true,
      },
      config(),
    );
    expect(result.decision).toBe("needs_review");
    const statuses = Object.fromEntries(result.checks.map((check) => [check.check, check.status]));
    expect(statuses["provenance"]).toBe("insufficient");
    expect(statuses["discovery_observation"]).toBe("ok");
    // Liveness is supplementary: it is recorded as a limitation and never satisfies the rule.
    expect(result.limitations.some((line) => line.includes("discovery_observation"))).toBe(true);
    expect(result.policy?.unmetRules.map((rule) => rule.rule)).toEqual(["provenance"]);
    expect(result.reasons.some((line) => line.includes("Human review"))).toBe(true);
  });

  test("fail-closed: unknown task_ref yields needs_review, not an accept", async () => {
    const result = await evaluateDelegation(
      {
        taskRef: "task:nope",
        targetRef: "target:demo.analysis-agent",
        invocations: VALID,
        policyProfile: "demo.strict",
      },
      config(),
    );
    expect(result.decision).toBe("needs_review");
    expect(result.resolutionErrors[0]).toContain("Unknown task_ref");
    expect(result.policy).toBeNull();
  });

  test("fail-closed: unknown target_ref yields needs_review", async () => {
    const result = await evaluateDelegation(
      {
        taskRef: "task:demo.analysis",
        targetRef: "target:nope",
        invocations: VALID,
        policyProfile: "demo.strict",
      },
      config(),
    );
    expect(result.decision).toBe("needs_review");
    expect(result.resolutionErrors[0]).toContain("Unknown target_ref");
  });
});

describe("decision response invariants", () => {
  test("decisionId is deterministic and content-bound", async () => {
    const request = {
      taskRef: "task:demo.analysis",
      targetRef: "target:demo.analysis-agent",
      invocations: VALID,
      policyProfile: "demo.strict",
    };
    const a: DelegationDecision = await evaluateDelegation(request, config());
    const b: DelegationDecision = await evaluateDelegation(request, config());
    expect(a.decisionId).toMatch(/^decision:sha256:[0-9a-f]{16}$/);
    expect(a.decisionId).toBe(b.decisionId);
  });

  test("every check is source-labelled and carries evidence provenance", async () => {
    const result = await evaluateDelegation(
      {
        taskRef: "task:demo.analysis",
        targetRef: "target:demo.analysis-agent",
        invocations: VALID,
        policyProfile: "demo.strict",
        includeWellknownObservation: true,
      },
      config(),
    );
    for (const check of result.checks) {
      expect(check.source.length).toBeGreaterThan(0);
      expect(Array.isArray(check.evidenceRefs) || check.status === "not_requested").toBe(true);
    }
  });

  test("reproducibility metadata names the pins and the trust basis", async () => {
    const result = await evaluateDelegation(
      {
        taskRef: "task:demo.analysis",
        targetRef: "target:demo.analysis-agent",
        invocations: VALID,
        policyProfile: "demo.strict",
      },
      config(),
    );
    expect(result.reproducibility.trustedAssessor).toBe("domain:demo.assessor");
    expect(result.reproducibility.gatewayDomain).toBe("domain:demo.gateway");
    expect(result.reproducibility.note).toContain("local demo anchor");
    expect(result.reproducibility.wellknownSource).toContain("no network");
  });
});
