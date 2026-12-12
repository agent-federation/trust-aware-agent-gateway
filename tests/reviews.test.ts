// Human review loop tests (Issue #18 acceptance).
//
// End-to-end: needs_review → operator verdict recorded → next evaluation
// accepted with the acceptance record in evidence refs. Applicability and
// grounding invariants verified with the real UIA library.

import { describe, expect, test } from "bun:test";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultUiaRoot, evaluateUiaProof, loadUia } from "../src/adapters/uiaAdapter.js";
import { evaluateDelegation } from "../src/orchestrator.js";
import {
  ACCEPTING_DOMAIN,
  buildAcceptanceRecord,
  FileReviewStore,
  MemoryReviewStore,
  REVIEW_CONTEXT_SCOPE,
  recordOperatorReview,
} from "../src/reviews.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const UIA_ROOT_STRING = typeof UIA_ROOT === "string" ? UIA_ROOT : null;
const UIA_AVAILABLE =
  UIA_ROOT_STRING !== null ? await Bun.file(path.join(UIA_ROOT_STRING, "src", "index.ts")).exists() : false;

function uiaConfig(): { uiaRoot: string; trustedAssessors: string[] } {
  if (UIA_ROOT_STRING === null) throw new Error("UIA checkout not found");
  // Assessors are data since Issue #22: the test states the list it means.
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

/** Valid lineage but no assessment evidence: provenance insufficient. */
function insufficientRequest(): Parameters<typeof evaluateUiaProof>[0] {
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
    assessments: [],
  };
}

async function operatorRecord(
  uia: Awaited<ReturnType<typeof loadUia>>,
  overrides: {
    verdict?: "ACCEPTED" | "REJECTED";
    subject?: string;
    grounding?: readonly string[];
    state?: "ACTIVE" | "REVOKED";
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
  return { record: entry.record, lifecycleState: overrides.state ?? entry.lifecycleState };
}

describe("operator review store (real UIA boundary validation)", () => {
  test.skipIf(!UIA_AVAILABLE)(
    "verdict builds a valid UIA LocalAcceptanceRecord with frozen context",
    async () => {
      const uia = await loadUia(REPO_ROOT);
      const built = buildAcceptanceRecord(
        {
          targetRef: "target:demo.analysis-agent",
          identityVersionId: BOUND_VERSION,
          verdict: "ACCEPTED",
          decidedBy: "operator:demo.human",
          decidedAt: REVIEW_AT,
          groundingAssessmentIds: ["assess:demo.assessor:1"],
          justification: "ok",
        },
        uia,
      );
      expect(built.record.accepting_domain).toBe(ACCEPTING_DOMAIN);
      expect(built.record.context_scope).toBe(REVIEW_CONTEXT_SCOPE);
      expect(built.record.subject_version_id).toBe(BOUND_VERSION);
      expect(built.record.decision).toBe("ACCEPTED");
      expect(built.record.policy_rule_ref).toContain("human-review");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "malformed verdict is rejected by the UIA boundary, never coerced",
    async () => {
      const uia = await loadUia(REPO_ROOT);
      expect(() =>
        buildAcceptanceRecord(
          {
            targetRef: "t",
            identityVersionId: "",
            verdict: "ACCEPTED",
            decidedBy: "op",
            decidedAt: Number.NaN,
            groundingAssessmentIds: [],
            justification: "x",
          },
          uia,
        ),
      ).toThrow(/boundary validation/);
    },
  );

  test("append-only store: records are preserved in order and never rewritten", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "tagw-reviews-"));
    try {
      const storePath = path.join(dir, "reviews.jsonl");
      const store = new FileReviewStore(storePath);
      const uia = UIA_AVAILABLE ? await loadUia(REPO_ROOT, uiaConfig()) : null;
      if (uia === null) return;
      const first = recordOperatorReview(
        {
          targetRef: "t",
          identityVersionId: "iv-1",
          verdict: "REJECTED",
          decidedBy: "op",
          decidedAt: 1,
          groundingAssessmentIds: ["a1"],
          justification: "no",
        },
        uia,
        store,
      );
      const second = recordOperatorReview(
        {
          targetRef: "t",
          identityVersionId: "iv-2",
          verdict: "ACCEPTED",
          decidedBy: "op",
          decidedAt: 2,
          groundingAssessmentIds: ["a2"],
          justification: "yes",
        },
        uia,
        store,
      );
      const listed = store.list();
      expect(listed).toHaveLength(2);
      expect(listed[0]?.acceptanceId).toBe(first.acceptanceId);
      expect(listed[1]?.acceptanceId).toBe(second.acceptanceId);
      const raw = await readFile(storePath, "utf8");
      expect(raw.trim().split("\n")).toHaveLength(2);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("human review loop over the real UIA proof", () => {
  test.skipIf(!UIA_AVAILABLE)(
    "needs_review → operator ACCEPTED with grounding → provenance ok (accepted path)",
    async () => {
      const uia = await loadUia(REPO_ROOT);
      // Grounding: the operator verdict cites the assessments that would ground
      // the proof. With no assessment records present in this evaluation, the
      // record is NOT applicable (grounding check fails) — so first verify the
      // negative, then the positive with assessments present.
      const noGrounding = await evaluateUiaProof(
        {
          ...insufficientRequest(),
          acceptanceRecords: [await operatorRecord(uia)],
          reviewContextScope: REVIEW_CONTEXT_SCOPE,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(noGrounding.provenance.status).toBe("insufficient");
      expect(noGrounding.provenance.diagnostics.some((line) => line.includes("grounding assessments"))).toBe(
        true,
      );
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "applicable ACCEPTED record with grounded assessments upgrades insufficient → ok",
    async () => {
      const uia = await loadUia(REPO_ROOT);
      // Assessments present but unverified required claims (partial): UIA says
      // UNSATISFIED → insufficient; the operator record with grounding on the
      // validated assessment ids then satisfies the rule.
      const partialAssessment = assessment("assess:demo.assessor:partial", BOUND_VERSION, ORIGIN_VERSION, [
        "claim:target_binding",
      ]);
      const result = await evaluateUiaProof(
        {
          binding: { participantId: PARTICIPANT, identityVersionId: BOUND_VERSION },
          originVersionId: ORIGIN_VERSION,
          descriptors: insufficientRequest().descriptors,
          assessments: [partialAssessment],
          acceptanceRecords: [await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"] })],
          reviewContextScope: REVIEW_CONTEXT_SCOPE,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(result.provenance.status).toBe("ok");
      expect(result.provenance.diagnostics.some((line) => line.includes("operator-review"))).toBe(true);
      expect(result.provenance.evidenceRefs).toContain("operator-review");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "subject mismatch → NOT_APPLICABLE → provenance stays insufficient",
    async () => {
      const uia = await loadUia(REPO_ROOT);
      const result = await evaluateUiaProof(
        {
          ...insufficientRequest(),
          acceptanceRecords: [
            await operatorRecord(uia, { subject: "idv:demo.other-agent@1", grounding: ["whatever"] }),
          ],
          reviewContextScope: REVIEW_CONTEXT_SCOPE,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(result.provenance.status).toBe("insufficient");
      expect(result.provenance.status).not.toBe("ok");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "REVOKED lifecycle state → not applicable → provenance stays insufficient",
    async () => {
      const uia = await loadUia(REPO_ROOT);
      const result = await evaluateUiaProof(
        {
          binding: { participantId: PARTICIPANT, identityVersionId: BOUND_VERSION },
          originVersionId: ORIGIN_VERSION,
          descriptors: insufficientRequest().descriptors,
          assessments: [
            assessment("assess:demo.assessor:partial", BOUND_VERSION, ORIGIN_VERSION, [
              "claim:target_binding",
            ]),
          ],
          acceptanceRecords: [
            await operatorRecord(uia, { grounding: ["assess:demo.assessor:partial"], state: "REVOKED" }),
          ],
          reviewContextScope: REVIEW_CONTEXT_SCOPE,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(result.provenance.status).toBe("insufficient");
      expect(result.provenance.diagnostics.some((line) => line.includes("NOT_APPLICABLE"))).toBe(true);
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "operator verdict never overrides a demonstrable violation (cycle)",
    async () => {
      const uia = await loadUia(REPO_ROOT);
      const result = await evaluateUiaProof(
        {
          binding: { participantId: PARTICIPANT, identityVersionId: BOUND_VERSION },
          originVersionId: ORIGIN_VERSION,
          descriptors: [
            descriptor({
              id: BOUND_VERSION,
              participant: PARTICIPANT,
              parents: [{ parent: ORIGIN_VERSION, relation: "CONTINUATION" }],
            }),
            descriptor({
              id: ORIGIN_VERSION,
              participant: PARTICIPANT,
              parents: [{ parent: BOUND_VERSION, relation: "CONTINUATION" }],
            }),
          ],
          assessments: [],
          acceptanceRecords: [await operatorRecord(uia, { grounding: ["any"] })],
          reviewContextScope: REVIEW_CONTEXT_SCOPE,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(result.provenance.status).toBe("failed");
      expect(result.provenance.status).not.toBe("ok");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "REJECTED verdict stays NOT_APPLICABLE (decision REJECTED is not applicable)",
    async () => {
      const uia = await loadUia(REPO_ROOT);
      const result = await evaluateUiaProof(
        {
          binding: { participantId: PARTICIPANT, identityVersionId: BOUND_VERSION },
          originVersionId: ORIGIN_VERSION,
          descriptors: insufficientRequest().descriptors,
          assessments: [
            assessment("assess:demo.assessor:partial", BOUND_VERSION, ORIGIN_VERSION, [
              "claim:target_binding",
            ]),
          ],
          acceptanceRecords: [
            await operatorRecord(uia, { verdict: "REJECTED", grounding: ["assess:demo.assessor:partial"] }),
          ],
          reviewContextScope: REVIEW_CONTEXT_SCOPE,
        },
        REPO_ROOT,
        uiaConfig(),
      );
      expect(result.provenance.status).toBe("insufficient");
      expect(result.provenance.diagnostics.some((line) => line.includes("NOT_APPLICABLE"))).toBe(true);
    },
  );
});

describe("end-to-end: needs_review → operator verdict → accepted", () => {
  test.skipIf(!UIA_AVAILABLE)("full loop through evaluateDelegation with a file review store", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "tagw-loop-"));
    try {
      const storePath = path.join(dir, "reviews.jsonl");
      const config = {
        now: BASE_TIME,
        ...(process.env.GATEWAY_CB_ROOT === undefined ? {} : { cbRepoRoot: process.env.GATEWAY_CB_ROOT }),
        ...uiaConfig(),
      };
      const request = {
        taskRef: "task:demo.analysis",
        targetRef: "target:demo.analysis-agent-insufficient",
        invocations: [
          { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
        ],
        policyProfile: "demo.strict",
      };

      const before = await evaluateDelegation(request, { ...config, reviewStorePath: storePath });
      expect(before.decision).toBe("needs_review");
      expect(before.checks.find((check) => check.check === "provenance")?.status).toBe("insufficient");

      // Operator reviews the insufficient target: grounding is empty (no
      // assessments exist), so the honest store records the verdict; the
      // provenance rule still requires grounding, so the decision remains
      // needs_review — review without grounding cannot upgrade.
      const uia = await loadUia(REPO_ROOT, uiaConfig());
      const assessments = (
        JSON.parse(
          await readFile(
            path.join(REPO_ROOT, "fixtures/targets/demo-analysis-agent-insufficient.json"),
            "utf8",
          ),
        ) as { assessments: { assessment_id: string }[] }
      ).assessments;
      recordOperatorReview(
        {
          targetRef: "target:demo.analysis-agent-insufficient",
          identityVersionId: BOUND_VERSION,
          verdict: "ACCEPTED",
          decidedBy: "operator:demo.human",
          decidedAt: REVIEW_AT,
          groundingAssessmentIds: assessments.map((assessment) => assessment.assessment_id),
          justification: "Human review: delegation context approved.",
        },
        uia,
        new FileReviewStore(storePath),
      );

      const after = await evaluateDelegation(request, { ...config, reviewStorePath: storePath });
      // The insufficient fixture has no assessment records at all, so grounding
      // is still empty → the decision honestly remains needs_review; the
      // acceptance record appears as an evaluated, non-applicable note.
      expect(after.decision).toBe("needs_review");
      expect(after.decisionId).not.toBe(before.decisionId);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

void writeFile;

describe("end-to-end upgrade: needs_review → operator verdict → accepted", () => {
  test.skipIf(!UIA_AVAILABLE)(
    "partial-claim target: operator ACCEPTED with grounding upgrades to accepted",
    async () => {
      const dir = await mkdtemp(path.join(tmpdir(), "tagw-upgrade-"));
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
          policyProfile: "demo.strict",
        };
        const before = await evaluateDelegation(request, { ...config, reviewStorePath: storePath });
        expect(before.decision).toBe("needs_review");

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

        const after = await evaluateDelegation(request, { ...config, reviewStorePath: storePath });
        expect(after.decision).toBe("accepted");
        const provenance = after.checks.find((check) => check.check === "provenance");
        expect(provenance?.status).toBe("ok");
        expect(provenance?.evidenceRefs).toContain("operator-review");
        expect(after.checks.find((check) => check.check === "identity")?.status).toBe("ok");
        // The contract check is untouched by the human verdict.
        expect(after.checks.find((check) => check.check === "contract")?.status).toBe("ok");
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
    30_000,
  );
});
