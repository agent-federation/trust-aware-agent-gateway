// demo.strict.local_acceptance profile tests (Issue #24, UIA §9).
//
// One case per frozen rule:
// 1. an applicable ACTIVE record with correct grounding upgrades
//    insufficient → ok under the new profile (accepted);
// 2. REVOKED / EXPIRED records never upgrade (NOT_APPLICABLE, not accepted);
// 3. domain / context / subject mismatch → UIA NOT_APPLICABLE, not accepted;
// 4. empty grounding → no upgrade;
// 5. POLICY_REQUIRED (no applicability policy) is never positive evidence:
//    the decision is needs_review, never ok-by-default;
// 6. demo.strict regression: the legacy acceptance path behaves exactly as
//    before the profile existed.

import { describe, expect, test } from "bun:test";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  applyAcceptanceUpgrade,
  defaultUiaRoot,
  evaluateUiaProof,
  loadUia,
  type UiaModule,
} from "../src/adapters/uiaAdapter.js";
import { makeCheck } from "../src/evidence.js";
import { evaluateDelegation } from "../src/orchestrator.js";
import { LOCAL_ACCEPTANCE_PROFILE, resolvePolicyProfile } from "../src/registry.js";
import {
  applyAcceptanceLifecycle,
  buildLifecycleEvent,
  FileReviewStore,
  lifecyclePolicyFor,
  MemoryReviewStore,
  recordOperatorReview,
  revokeAcceptance,
} from "../src/reviews.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const UIA_ROOT_STRING = typeof UIA_ROOT === "string" ? UIA_ROOT : null;
const UIA_AVAILABLE =
  UIA_ROOT_STRING !== null ? await Bun.file(path.join(UIA_ROOT_STRING, "src", "index.ts")).exists() : false;

function uiaConfig(): { uiaRoot: string; trustedAssessors: string[] } {
  if (UIA_ROOT_STRING === null) throw new Error("UIA checkout not found");
  // Assessors are data since Issue #22: state the list this test means.
  return { uiaRoot: UIA_ROOT_STRING, trustedAssessors: [ASSESSOR] };
}

const PARTICIPANT = "participant:demo.analysis-agent";
const BOUND_VERSION = "idv:demo.analysis-agent@1";
const ORIGIN_VERSION = "idv:demo.analysis-agent@origin";
const ASSESSOR = "domain:demo.assessor";
const BASE_TIME = 1_700_000_000_000;
const REVIEW_AT = BASE_TIME + 60_000;

function descriptor(input: {
  id: string;
  participant: string;
  parents?: readonly { parent: string; relation: "CONTINUATION" }[];
}): unknown {
  return {
    id: input.id,
    participant_id: input.participant,
    version_label: "1.0.0",
    version_scheme: "SEMVER_2",
    declared_protocols: ["mcp"],
    public_credentials: [],
    lineage: (input.parents ?? []).map((link) => ({
      parent_version_id: link.parent,
      relation: link.relation,
    })),
    published_at: BASE_TIME,
  };
}

function assessment(id: string, subject: string, parent: string, verified: readonly string[]): unknown {
  return {
    assessment_id: id,
    subject_version_id: subject,
    parent_version_ids: [parent],
    declared_relation: "CONTINUATION",
    assessment_profile_ref: "profile:demo.strict",
    assessment_method_version: "method:demo:v0",
    verified_claims: [...verified],
    unverified_claims: [],
    evidence_refs: ["evidence:demo"],
    assessed_by: ASSESSOR,
    assessed_at: BASE_TIME,
  };
}

/** Valid lineage with a partially verified assessment: provenance insufficient. */
function partialRequest(): Parameters<typeof evaluateUiaProof>[0] {
  return {
    binding: { participantId: PARTICIPANT, identityVersionId: BOUND_VERSION },
    originVersionId: ORIGIN_VERSION,
    descriptors: [
      descriptor({
        id: BOUND_VERSION,
        participant: PARTICIPANT,
        parents: [{ parent: ORIGIN_VERSION, relation: "CONTINUATION" }],
      }),
      descriptor({ id: ORIGIN_VERSION, participant: PARTICIPANT }),
    ],
    assessments: [
      assessment("assess:demo.assessor:partial", BOUND_VERSION, ORIGIN_VERSION, ["claim:target_binding"]),
    ],
  };
}

async function operatorRecord(
  uia: Awaited<ReturnType<typeof loadUia>>,
  overrides: {
    verdict?: "ACCEPTED" | "REJECTED";
    subject?: string;
    domain?: string;
    scope?: string;
    grounding?: readonly string[];
    state?: "ACTIVE" | "SUSPENDED" | "REINSTATED" | "REVOKED" | "EXPIRED";
  } = {},
): Promise<{ record: unknown; lifecycleState: string }> {
  const entry = recordOperatorReview(
    {
      targetRef: "target:demo.analysis-agent",
      identityVersionId: overrides.subject ?? BOUND_VERSION,
      verdict: overrides.verdict ?? "ACCEPTED",
      decidedBy: "operator:demo.human",
      decidedAt: REVIEW_AT,
      groundingAssessmentIds: overrides.grounding ?? [],
      justification: "Operator reviewed the delegation context and approved it.",
    },
    uia,
    new MemoryReviewStore(),
  );
  const record = entry.record as Record<string, unknown>;
  return {
    record:
      overrides.domain === undefined && overrides.scope === undefined
        ? record
        : {
            ...record,
            accepting_domain: overrides.domain ?? record.accepting_domain,
            context_scope: overrides.scope ?? record.context_scope,
          },
    lifecycleState: overrides.state ?? entry.lifecycleState,
  };
}

describe("registry profile data (Issue #24)", () => {
  test("the local_acceptance profile is registered as data with its frozen semantics", () => {
    const entry = resolvePolicyProfile("demo.strict.local_acceptance");
    expect(entry.revision).toBe("v0.1");
    expect(entry.localAcceptance).toBeDefined();
    const profile = entry.localAcceptance;
    expect(profile?.acceptingDomain).toBe("domain:demo.gateway");
    expect(profile?.contextScope).toBe("delegation:evaluate_delegation:v0");
    expect(profile?.temporalBasis).toBe("DECIDED_AT");
    expect(profile?.groundingPolicy).toBe("ALL_GROUNDED_IN_EVALUATION");
    // SUSPENDED is a documented, conservative non-applicable choice.
    expect(profile?.applicableLifecycleStates).toEqual(["ACTIVE", "REINSTATED"]);
    expect(profile?.applicableLifecycleStates).not.toContain("SUSPENDED");
    expect(profile?.applicableLifecycleStates).not.toContain("REVOKED");
    expect(profile?.applicableLifecycleStates).not.toContain("EXPIRED");
    // Terminal states have no outgoing transitions.
    for (const terminal of ["REVOKED", "EXPIRED"] as const) {
      expect(profile?.lifecycleTransitions.some((rule) => rule.from.includes(terminal))).toBe(false);
    }
  });

  test("demo.strict v0.1 is unchanged: no local-acceptance data attached", () => {
    const entry = resolvePolicyProfile("demo.strict");
    expect(entry.revision).toBe("v0.1");
    expect(entry.localAcceptance).toBeUndefined();
  });
});

describe("profile-driven provenance path over the real UIA (Issue #24)", () => {
  const profile = LOCAL_ACCEPTANCE_PROFILE;

  test.skipIf(!UIA_AVAILABLE)(
    "applicable ACTIVE record with correct grounding upgrades insufficient → ok",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const result = await evaluateUiaProof(
        {
          ...partialRequest(),
          acceptanceRecords: [await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"] })],
          reviewContextScope: profile.contextScope,
          localAcceptance: profile,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(result.provenance.status).toBe("ok");
      expect(result.provenance.evidenceRefs).toContain("operator-review");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "REVOKED and EXPIRED records are NOT_APPLICABLE, never an upgrade",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      for (const state of ["REVOKED", "EXPIRED"] as const) {
        const result = await evaluateUiaProof(
          {
            ...partialRequest(),
            acceptanceRecords: [
              await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"], state }),
            ],
            reviewContextScope: profile.contextScope,
            localAcceptance: profile,
          },
          REPO_ROOT,
          uiaConfig(),
        );
        expect(result.provenance.status).toBe("insufficient");
        expect(result.provenance.diagnostics.some((line) => line.includes("NOT_APPLICABLE"))).toBe(true);
      }
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "domain / context / subject mismatch → UIA NOT_APPLICABLE with the matching reason",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const cases = [
        {
          overrides: { domain: "domain:other.gateway", grounding: ["assess:demo.assessor:partial"] },
          reason: "DOMAIN_MISMATCH",
        },
        {
          overrides: { scope: "delegation:other:v9", grounding: ["assess:demo.assessor:partial"] },
          reason: "CONTEXT_MISMATCH",
        },
        {
          overrides: { subject: "idv:demo.other-agent@1", grounding: ["assess:demo.assessor:partial"] },
          reason: "SUBJECT_MISMATCH",
        },
      ] as const;
      for (const { overrides, reason } of cases) {
        const result = await evaluateUiaProof(
          {
            ...partialRequest(),
            acceptanceRecords: [await operatorRecord(uia, { ...overrides })],
            reviewContextScope: profile.contextScope,
            localAcceptance: profile,
          },
          REPO_ROOT,
          uiaConfig(),
        );
        expect(result.provenance.status).toBe("insufficient");
        expect(
          result.provenance.diagnostics.some((line) => line.includes(`NOT_APPLICABLE (${reason})`)),
        ).toBe(true);
      }
    },
  );

  test.skipIf(!UIA_AVAILABLE)("empty grounding never upgrades the provenance rule", async () => {
    const uia = await loadUia(REPO_ROOT, uiaConfig());
    const result = await evaluateUiaProof(
      {
        ...partialRequest(),
        acceptanceRecords: [await operatorRecord(uia, { grounding: [] })],
        reviewContextScope: profile.contextScope,
        localAcceptance: profile,
      },
      REPO_ROOT,
      uiaConfig(),
    );
    expect(result.provenance.status).toBe("insufficient");
    expect(result.provenance.diagnostics.some((line) => line.includes("grounding assessments"))).toBe(true);
  });

  test.skipIf(!UIA_AVAILABLE)(
    "SUSPENDED stays not applicable under the profile's documented choice",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const result = await evaluateUiaProof(
        {
          ...partialRequest(),
          acceptanceRecords: [
            await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"], state: "SUSPENDED" }),
          ],
          reviewContextScope: profile.contextScope,
          localAcceptance: profile,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(result.provenance.status).toBe("insufficient");
      expect(result.provenance.diagnostics.some((line) => line.includes("POLICY_REJECTED"))).toBe(true);
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "POLICY_REQUIRED is never positive evidence: provenance stays insufficient (needs_review)",
    async () => {
      // UIA layer: calling isAcceptable with no applicability policy returns
      // POLICY_REQUIRED — the absence of a policy must not make the profile
      // softer, so the gateway records it and refuses the upgrade.
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const record = (await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"] })).record;
      const direct = uia.isAcceptable(
        record,
        "ACTIVE",
        {
          accepting_domain: profile.acceptingDomain,
          context_scope: profile.contextScope,
          subject_version_id: BOUND_VERSION,
        },
        { basis: profile.temporalBasis, declared: {}, trust: {} },
      );
      expect(direct.ok).toBe(true);
      expect((direct.value as { status: string }).status).toBe("POLICY_REQUIRED");

      // Gateway layer: a POLICY_REQUIRED outcome (stubbed UIA without a
      // policy) keeps provenance insufficient and is recorded as a marker.
      const stubNoPolicy = {
        isAcceptable: () => ({ ok: true, value: { status: "POLICY_REQUIRED" } }),
      } as unknown as UiaModule;
      const base = makeCheck({
        check: "provenance",
        status: "insufficient",
        source: "uia-refimpl",
        diagnostics: ["required proof not satisfied"],
      });
      const upgraded = applyAcceptanceUpgrade(base, [{ record, lifecycleState: "ACTIVE" }], {
        uia: stubNoPolicy,
        identityVersionId: BOUND_VERSION,
        assessmentIds: new Set(["assess:demo.assessor:partial"]),
        scope: profile.contextScope,
        profile,
      });
      expect(upgraded.status).toBe("insufficient");
      expect(upgraded.diagnostics.some((line) => line.includes("local-acceptance:POLICY_REQUIRED"))).toBe(
        true,
      );
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "the upgrade path is a hard guard: a non-insufficient status is never touched",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const record = (await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"] })).record;
      for (const status of ["failed", "error", "unavailable"] as const) {
        const base = makeCheck({
          check: "provenance",
          status,
          source: "uia-refimpl",
          diagnostics: ["demonstrable failure or tooling error"],
        });
        const result = applyAcceptanceUpgrade(base, [{ record, lifecycleState: "ACTIVE" }], {
          uia,
          identityVersionId: BOUND_VERSION,
          assessmentIds: new Set(["assess:demo.assessor:partial"]),
          scope: profile.contextScope,
          profile,
        });
        expect(result.status).toBe(status);
        expect(result.diagnostics).toEqual(base.diagnostics);
      }
    },
  );

  test.skipIf(!UIA_AVAILABLE)("REJECTED verdict can never upgrade provenance (audit)", async () => {
    const uia = await loadUia(REPO_ROOT, uiaConfig());
    const result = await evaluateUiaProof(
      {
        ...partialRequest(),
        acceptanceRecords: [
          await operatorRecord(uia, { verdict: "REJECTED", grounding: ["assess:demo.assessor:partial"] }),
        ],
        reviewContextScope: profile.contextScope,
        localAcceptance: profile,
      },
      REPO_ROOT,
      uiaConfig(),
    );
    expect(result.provenance.status).toBe("insufficient");
    expect(
      result.provenance.diagnostics.some((line) => line.includes("NOT_APPLICABLE (DECISION_REJECTED)")),
    ).toBe(true);
  });

  test.skipIf(!UIA_AVAILABLE)(
    "UIA errors fail closed: an errored applicability result is never positive (audit)",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const record = (await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"] })).record;
      const stubFailingUia = {
        isAcceptable: () => ({ ok: false, error: { message: "E_UNKNOWN_BOUNDARY_REJECTED: boom" } }),
      } as unknown as UiaModule;
      const base = makeCheck({
        check: "provenance",
        status: "insufficient",
        source: "uia-refimpl",
        diagnostics: ["required proof not satisfied"],
      });
      const result = applyAcceptanceUpgrade(base, [{ record, lifecycleState: "ACTIVE" }], {
        uia: stubFailingUia,
        identityVersionId: BOUND_VERSION,
        assessmentIds: new Set(["assess:demo.assessor:partial"]),
        scope: profile.contextScope,
        profile,
      });
      expect(result.status).toBe("insufficient");
      expect(result.diagnostics.some((line) => line.includes("could not be evaluated"))).toBe(true);
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "an unsupported grounding policy fails closed: no record may upgrade (audit)",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const record = (await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"] })).record;
      const base = makeCheck({
        check: "provenance",
        status: "insufficient",
        source: "uia-refimpl",
        diagnostics: ["required proof not satisfied"],
      });
      const forgedProfile = {
        ...profile,
        groundingPolicy: "ANY_SINGLE_GROUNDED",
      } as unknown as typeof profile;
      const result = applyAcceptanceUpgrade(base, [{ record, lifecycleState: "ACTIVE" }], {
        uia,
        identityVersionId: BOUND_VERSION,
        assessmentIds: new Set(["assess:demo.assessor:partial"]),
        scope: profile.contextScope,
        profile: forgedProfile,
      });
      expect(result.status).toBe("insufficient");
      expect(result.diagnostics.some((line) => line.includes("not supported"))).toBe(true);
    },
  );
});

describe("lifecycle through the pinned UIA library (Issue #24)", () => {
  const profile = LOCAL_ACCEPTANCE_PROFILE;

  test.skipIf(!UIA_AVAILABLE)(
    "buildLifecycleEvent returns the UIA-validated event, not the raw input (audit)",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const built = buildLifecycleEvent(
        {
          acceptanceId: "acceptance:operator:test",
          newState: "REVOKED",
          transitionReason: "audit: validated event boundary",
          evidenceRefs: ["evidence:audit"],
          effectiveAt: REVIEW_AT,
        },
        uia,
      );
      // The validated value is the frozen, UIA-owned copy: it re-validates at
      // the boundary and is not the caller's raw object.
      const revalidated = uia.createLocalAcceptanceLifecycleEvent(built.event);
      expect(revalidated.ok).toBe(true);
      expect((built.event as Record<string, unknown>).transition_reason).toBe(
        "audit: validated event boundary",
      );
      expect(Object.isFrozen(built.event)).toBe(true);
      // And applyLifecycle receives exactly the validated event: it accepts
      // it without a mechanism failure (event must reference the record's
      // own acceptance id, per UIA).
      const record = recordOperatorReview(
        {
          targetRef: "t",
          identityVersionId: BOUND_VERSION,
          verdict: "ACCEPTED",
          decidedBy: "operator:demo.human",
          decidedAt: REVIEW_AT,
          groundingAssessmentIds: ["a1"],
          justification: "approved",
        },
        uia,
        new MemoryReviewStore(),
      );
      const builtForRecord = buildLifecycleEvent(
        {
          acceptanceId: record.acceptanceId,
          newState: "REVOKED",
          transitionReason: "audit: validated event boundary",
          evidenceRefs: ["evidence:audit"],
          effectiveAt: REVIEW_AT,
        },
        uia,
      );
      const result = uia.applyLifecycle(
        record.record,
        builtForRecord.event,
        "ACTIVE",
        { basis: profile.temporalBasis, declared: {}, trust: {} },
        lifecyclePolicyFor(profile),
      );
      expect(result.ok).toBe(true);
      expect((result.value as { status: string }).status).toBe("TRANSITIONED");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "a corrupt latest entry fails closed and never falls back to an earlier ACTIVE entry (audit)",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const valid = (await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"] })).record;
      const corrupt = {
        ...(valid as Record<string, unknown>),
        acceptance_id: (valid as Record<string, unknown>).acceptance_id,
        grounding_assessments: "not-an-array",
      } as Record<string, unknown>;
      // The orchestrator passes one entry per acceptance id (latest wins);
      // model that contract directly: only the corrupt entry is evaluated.
      const result = await evaluateUiaProof(
        {
          ...partialRequest(),
          acceptanceRecords: [{ record: corrupt, lifecycleState: "ACTIVE" }],
          reviewContextScope: profile.contextScope,
          localAcceptance: profile,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(result.provenance.status).toBe("insufficient");
      // And when only the valid-but-superseded entry is present alongside a
      // corrupt latest one under the same acceptance id, the upgrade loop
      // records the corrupt one and never resurrects the superseded state.
      const superseded = applyAcceptanceUpgrade(
        makeCheck({
          check: "provenance",
          status: "insufficient",
          source: "uia-refimpl",
          diagnostics: ["required proof not satisfied"],
        }),
        [
          { record: valid, lifecycleState: "REVOKED" },
          { record: corrupt, lifecycleState: "REVOKED" },
        ],
        {
          uia,
          identityVersionId: BOUND_VERSION,
          assessmentIds: new Set(["assess:demo.assessor:partial"]),
          scope: profile.contextScope,
          profile,
        },
      );
      expect(superseded.status).toBe("insufficient");
      expect(superseded.diagnostics.some((line) => line.includes("grounding assessments"))).toBe(true);
    },
  );

  test.skipIf(!UIA_AVAILABLE)("revokeAcceptance moves the latest entry to REVOKED, verifiably", async () => {
    const uia = await loadUia(REPO_ROOT, uiaConfig());
    const store = new MemoryReviewStore();
    const entry = recordOperatorReview(
      {
        targetRef: "target:demo.analysis-agent",
        identityVersionId: BOUND_VERSION,
        verdict: "ACCEPTED",
        decidedBy: "operator:demo.human",
        decidedAt: REVIEW_AT,
        groundingAssessmentIds: ["assess:demo.assessor:partial"],
        justification: "approved",
      },
      uia,
      store,
    );
    const result = revokeAcceptance(store, entry.acceptanceId, uia, profile, {
      reason: "operator revoked the delegation acceptance",
      effectiveAt: REVIEW_AT + 1_000,
    });
    expect(result.status).toBe("TRANSITIONED");
    expect(result.state).toBe("REVOKED");
    const latest = store.list().at(-1);
    expect(latest?.lifecycleState).toBe("REVOKED");
    // Append-only: the original ACTIVE entry is preserved in history.
    expect(store.list()[0]?.lifecycleState).toBe("ACTIVE");
    // A revoked record can never upgrade provenance again.
    const evaluation = await evaluateUiaProof(
      {
        ...partialRequest(),
        acceptanceRecords: [{ record: latest?.record, lifecycleState: latest?.lifecycleState ?? "REVOKED" }],
        reviewContextScope: profile.contextScope,
        localAcceptance: profile,
      },
      REPO_ROOT,
      uiaConfig(),
    );
    expect(evaluation.provenance.status).toBe("insufficient");
  });

  test.skipIf(!UIA_AVAILABLE)(
    "terminal states reject further transitions through applyLifecycle",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const store = new MemoryReviewStore();
      const entry = recordOperatorReview(
        {
          targetRef: "t",
          identityVersionId: BOUND_VERSION,
          verdict: "ACCEPTED",
          decidedBy: "operator:demo.human",
          decidedAt: REVIEW_AT,
          groundingAssessmentIds: ["a1"],
          justification: "approved",
        },
        uia,
        store,
      );
      revokeAcceptance(store, entry.acceptanceId, uia, profile, { effectiveAt: REVIEW_AT + 1_000 });
      const resurrect = applyAcceptanceLifecycle(
        store,
        {
          acceptanceId: entry.acceptanceId,
          newState: "REINSTATED",
          transitionReason: "attempt to resurrect a revoked acceptance",
          effectiveAt: REVIEW_AT + 2_000,
        },
        uia,
        profile,
      );
      expect(resurrect.status).toBe("REJECTED");
      expect(store.list().at(-1)?.lifecycleState).toBe("REVOKED");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "missing lifecycle policy is POLICY_REQUIRED, never a silent transition",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const store = new MemoryReviewStore();
      const entry = recordOperatorReview(
        {
          targetRef: "t",
          identityVersionId: BOUND_VERSION,
          verdict: "ACCEPTED",
          decidedBy: "operator:demo.human",
          decidedAt: REVIEW_AT,
          groundingAssessmentIds: ["a1"],
          justification: "approved",
        },
        uia,
        store,
      );
      const event = uia.createLocalAcceptanceLifecycleEvent({
        event_id: "event:x",
        acceptance_id: entry.acceptanceId,
        new_state: "REVOKED",
        transition_reason: "no policy supplied",
        evidence_refs: [],
        effective_at: REVIEW_AT + 1_000,
      });
      expect(event.ok).toBe(true);
      const result = uia.applyLifecycle(entry.record, event.value, "ACTIVE", {
        basis: profile.temporalBasis,
        declared: {},
        trust: {},
      });
      expect(result.ok).toBe(true);
      expect((result.value as { status: string }).status).toBe("POLICY_REQUIRED");
      // The store is untouched: no state change without an explicit policy.
      expect(store.list()).toHaveLength(1);
      expect(store.list()[0]?.lifecycleState).toBe("ACTIVE");
    },
  );
});

describe("orchestrator latest-entry selection (second audit: latest before subject filter)", () => {
  const partialFixture = path.join(REPO_ROOT, "fixtures/targets/demo-analysis-agent-partial.json");

  async function partialAssessmentIds(): Promise<readonly string[]> {
    const fixture = JSON.parse(await readFile(partialFixture, "utf8")) as {
      assessments: { assessment_id: string }[];
    };
    return fixture.assessments.map((assessment) => assessment.assessment_id);
  }

  /** Fresh store with one valid ACTIVE record for the partial target's subject. */
  async function seededStore(
    storePath: string,
    overrides: { decidedAt?: number; grounding?: readonly string[] } = {},
  ) {
    const uia = await loadUia(REPO_ROOT, uiaConfig());
    const grounding = overrides.grounding ?? (await partialAssessmentIds());
    return recordOperatorReview(
      {
        targetRef: "target:demo.analysis-agent-partial",
        identityVersionId: BOUND_VERSION,
        verdict: "ACCEPTED",
        decidedBy: "operator:demo.human",
        decidedAt: overrides.decidedAt ?? REVIEW_AT,
        groundingAssessmentIds: [...grounding],
        justification: "Human review: approved, then superseded by a newer entry.",
      },
      uia,
      new FileReviewStore(storePath),
    );
  }

  function evaluationConfig(storePath: string) {
    return {
      now: BASE_TIME,
      ...(process.env.GATEWAY_CB_ROOT === undefined ? {} : { cbRepoRoot: process.env.GATEWAY_CB_ROOT }),
      ...uiaConfig(),
      reviewStorePath: storePath,
    };
  }

  function profileRequest() {
    return {
      taskRef: "task:demo.analysis",
      targetRef: "target:demo.analysis-agent-partial",
      invocations: [
        { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
      ],
      policyProfile: "demo.strict.local_acceptance",
    };
  }

  test.skipIf(!UIA_AVAILABLE)(
    "newer same-id entry with a foreign subject suppresses the older ACTIVE record (no upgrade)",
    async () => {
      const dir = await mkdtemp(path.join(tmpdir(), "tagw-audit2-subject-"));
      try {
        const storePath = path.join(dir, "reviews.jsonl");
        const first = await seededStore(storePath);
        // Tampered/newer entry: same acceptance id, different subject. The
        // orchestrator must select THIS entry as authoritative and then find
        // it inapplicable — never fall back to the older ACTIVE record.
        new FileReviewStore(storePath).append({
          acceptanceId: first.acceptanceId,
          record: {
            ...(first.record as Record<string, unknown>),
            subject_version_id: "idv:demo.other-agent@1",
          },
          lifecycleState: "ACTIVE",
        });

        const result = await evaluateDelegation(profileRequest(), evaluationConfig(storePath));
        expect(result.decision).toBe("needs_review");
        const provenance = result.checks.find((check) => check.check === "provenance");
        expect(provenance?.status).toBe("insufficient");
        // Append-only history intact: both entries are still stored.
        const store = new FileReviewStore(storePath);
        expect(store.list()).toHaveLength(2);
        expect(store.list()[0]?.lifecycleState).toBe("ACTIVE");
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
    30_000,
  );

  test.skipIf(!UIA_AVAILABLE)(
    "newer same-id malformed record suppresses the older ACTIVE record (no fallback, no upgrade)",
    async () => {
      const dir = await mkdtemp(path.join(tmpdir(), "tagw-audit2-malformed-"));
      try {
        const storePath = path.join(dir, "reviews.jsonl");
        const first = await seededStore(storePath);
        new FileReviewStore(storePath).append({
          acceptanceId: first.acceptanceId,
          record: { garbage: true, not_a_record: 42 },
          lifecycleState: "ACTIVE",
        });

        const result = await evaluateDelegation(profileRequest(), evaluationConfig(storePath));
        expect(result.decision).toBe("needs_review");
        const provenance = result.checks.find((check) => check.check === "provenance");
        expect(provenance?.status).toBe("insufficient");
        // Append-only history intact: both entries are still stored.
        expect(new FileReviewStore(storePath).list()).toHaveLength(2);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
    30_000,
  );

  test.skipIf(!UIA_AVAILABLE)(
    "latest valid entry for the correct subject upgrades normally (behaviour unchanged)",
    async () => {
      const dir = await mkdtemp(path.join(tmpdir(), "tagw-audit2-normal-"));
      try {
        const storePath = path.join(dir, "reviews.jsonl");
        const first = await seededStore(storePath);
        // A lifecycle update appends a newer valid entry with the same id and
        // subject: latest-wins keeps it authoritative and applicable.
        new FileReviewStore(storePath).append({ ...first, lifecycleState: "ACTIVE" });

        const result = await evaluateDelegation(profileRequest(), evaluationConfig(storePath));
        expect(result.decision).toBe("accepted");
        const provenance = result.checks.find((check) => check.check === "provenance");
        expect(provenance?.status).toBe("ok");
        expect(provenance?.evidenceRefs).toContain("operator-review");
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
    30_000,
  );

  test.skipIf(!UIA_AVAILABLE)(
    "different acceptance ids stay independent: a corrupt id does not poison a valid one",
    async () => {
      const dir = await mkdtemp(path.join(tmpdir(), "tagw-audit2-independent-"));
      try {
        const storePath = path.join(dir, "reviews.jsonl");
        await seededStore(storePath, { decidedAt: REVIEW_AT });
        // A corrupt entry under its own distinct acceptance id: the valid
        // record must still upgrade.
        new FileReviewStore(storePath).append({
          acceptanceId: "acceptance:operator:corrupt-other",
          record: { garbage: true },
          lifecycleState: "ACTIVE",
        });

        const result = await evaluateDelegation(profileRequest(), evaluationConfig(storePath));
        expect(result.decision).toBe("accepted");
        expect(result.checks.find((check) => check.check === "provenance")?.status).toBe("ok");
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
    30_000,
  );
});

describe("demo.strict regression (mechanism unchanged by Issue #24)", () => {
  test.skipIf(!UIA_AVAILABLE)(
    "legacy demo.strict path still upgrades ACTIVE records with grounding",
    async () => {
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const result = await evaluateUiaProof(
        {
          ...partialRequest(),
          acceptanceRecords: [await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"] })],
          reviewContextScope: "delegation:evaluate_delegation:v0",
          localAcceptance: null,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(result.provenance.status).toBe("ok");
      expect(result.provenance.evidenceRefs).toContain("operator-review");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "end-to-end: partial target accepted under the new profile, needs_review under demo.strict",
    async () => {
      const dir = await mkdtemp(path.join(tmpdir(), "tagw-issue24-"));
      try {
        const storePath = path.join(dir, "reviews.jsonl");
        const config = {
          now: BASE_TIME,
          ...(process.env.GATEWAY_CB_ROOT === undefined ? {} : { cbRepoRoot: process.env.GATEWAY_CB_ROOT }),
          ...uiaConfig(),
        };
        const baseRequest = {
          taskRef: "task:demo.analysis",
          targetRef: "target:demo.analysis-agent-partial",
          invocations: [
            { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
          ],
        };
        const uia = await loadUia(REPO_ROOT, uiaConfig());
        const assessments = (
          JSON.parse(
            await readFile(path.join(REPO_ROOT, "fixtures/targets/demo-analysis-agent-partial.json"), "utf8"),
          ) as { assessments: { assessment_id: string }[] }
        ).assessments;
        recordOperatorReview(
          {
            targetRef: "target:demo.analysis-agent-partial",
            identityVersionId: BOUND_VERSION,
            verdict: "ACCEPTED",
            decidedBy: "operator:demo.human",
            decidedAt: REVIEW_AT,
            groundingAssessmentIds: assessments.map((assessment) => assessment.assessment_id),
            justification: "Human review: operator confirmed lineage continuity out-of-band.",
          },
          uia,
          new FileReviewStore(storePath),
        );

        // Under demo.strict the same store also upgrades: the legacy path is
        // unchanged (frozen behaviour, Issue #5 decision 5).
        const strict = await evaluateDelegation(
          { ...baseRequest, policyProfile: "demo.strict" },
          { ...config, reviewStorePath: storePath },
        );
        expect(strict.decision).toBe("accepted");
        expect(strict.policyProfile).toBe("demo.strict");
        expect(strict.policyRevision).toBe("v0.1");

        // The explicit profile reports itself and reaches the same decision.
        const explicit = await evaluateDelegation(
          { ...baseRequest, policyProfile: "demo.strict.local_acceptance" },
          { ...config, reviewStorePath: storePath },
        );
        expect(explicit.decision).toBe("accepted");
        expect(explicit.policyProfile).toBe("demo.strict.local_acceptance");
        expect(explicit.policyRevision).toBe("v0.1");
        const provenance = explicit.checks.find((check) => check.check === "provenance");
        expect(provenance?.status).toBe("ok");
        expect(provenance?.evidenceRefs).toContain("operator-review");
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
    30_000,
  );

  test.skipIf(!UIA_AVAILABLE)(
    "end-to-end: revoked record → needs_review under the new profile, never accepted",
    async () => {
      const dir = await mkdtemp(path.join(tmpdir(), "tagw-issue24-revoked-"));
      try {
        const storePath = path.join(dir, "reviews.jsonl");
        const config = {
          now: BASE_TIME,
          ...(process.env.GATEWAY_CB_ROOT === undefined ? {} : { cbRepoRoot: process.env.GATEWAY_CB_ROOT }),
          ...uiaConfig(),
        };
        const request = {
          taskRef: "task:demo.analysis",
          targetRef: "target:demo.analysis-agent-partial",
          invocations: [
            { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
          ],
          policyProfile: "demo.strict.local_acceptance",
        };
        const uia = await loadUia(REPO_ROOT, uiaConfig());
        const assessments = (
          JSON.parse(
            await readFile(path.join(REPO_ROOT, "fixtures/targets/demo-analysis-agent-partial.json"), "utf8"),
          ) as { assessments: { assessment_id: string }[] }
        ).assessments;
        const entry = recordOperatorReview(
          {
            targetRef: "target:demo.analysis-agent-partial",
            identityVersionId: BOUND_VERSION,
            verdict: "ACCEPTED",
            decidedBy: "operator:demo.human",
            decidedAt: REVIEW_AT,
            groundingAssessmentIds: assessments.map((assessment) => assessment.assessment_id),
            justification: "Human review: approved, then revoked.",
          },
          uia,
          new FileReviewStore(storePath),
        );
        const before = await evaluateDelegation(request, { ...config, reviewStorePath: storePath });
        expect(before.decision).toBe("accepted");

        revokeAcceptance(new FileReviewStore(storePath), entry.acceptanceId, uia, LOCAL_ACCEPTANCE_PROFILE, {
          reason: "operator revoked the delegation acceptance",
          effectiveAt: REVIEW_AT + 1_000,
        });

        const after = await evaluateDelegation(request, { ...config, reviewStorePath: storePath });
        expect(after.decision).toBe("needs_review");
        const provenance = after.checks.find((check) => check.check === "provenance");
        expect(provenance?.status).toBe("insufficient");
        expect(provenance?.diagnostics.some((line) => line.includes("NOT_APPLICABLE"))).toBe(true);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
    30_000,
  );
});
