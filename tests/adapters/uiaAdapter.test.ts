// UIA adapter tests (Issue #5, Slice 3 acceptance).
//
// Integration tests run the real UIA library in-process from the pinned
// checkout (../uia or GATEWAY_UIA_ROOT) and cover the frozen acceptance cases:
// valid proof (accepted), binding mismatch (rejected), cycle breaking the
// required proof (rejected), unresolved parent blocking proof (needs_review),
// malformed assessment record (rejected), missing evidence (needs_review).

import { describe, expect, test } from "bun:test";
import path from "node:path";
import { defaultUiaRoot, evaluateUiaProof, type UiaProofRequest } from "../../src/adapters/uiaAdapter.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..", "..");
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const UIA_AVAILABLE =
  typeof UIA_ROOT === "string" && UIA_ROOT !== null
    ? await Bun.file(path.join(UIA_ROOT, "src", "index.ts")).exists()
    : false;

const PARTICIPANT = "participant:demo.analysis-agent";
const BOUND_VERSION = "idv:demo.analysis-agent@1";
const ORIGIN_VERSION = "idv:demo.analysis-agent@origin";
const ASSESSOR = "domain:demo.assessor";
const BASE_TIME = 1_700_000_000_000;

function descriptor(input: {
  id: string;
  participant: string;
  parents?: readonly { parent: string; relation: "CONTINUATION" | "FORKED_FROM" | "MERGED_FROM" }[];
}): unknown {
  return {
    id: input.id,
    participant_id: input.participant,
    version_label: "1.0.0",
    version_scheme: "SEMVER_2",
    declared_protocols: ["mcp"],
    public_credentials: [
      {
        credential_id: "cred:demo.signing",
        issuer_domain: ASSESSOR,
        usage: ["SIGNING"],
        algorithm_family: "ed25519",
        public_key_canonical: "pk-demo-analysis",
        not_before: BASE_TIME,
      },
    ],
    lineage: (input.parents ?? []).map((link) => ({
      parent_version_id: link.parent,
      relation: link.relation,
    })),
    published_at: BASE_TIME,
  };
}

function assessment(input: {
  id: string;
  subject: string;
  parent: string;
  verified?: readonly string[];
  unverified?: readonly string[];
  assessedBy?: string;
}): unknown {
  return {
    assessment_id: input.id,
    subject_version_id: input.subject,
    parent_version_ids: [input.parent],
    declared_relation: "CONTINUATION",
    assessment_profile_ref: "profile:demo.strict",
    assessment_method_version: "method:demo:v0",
    verified_claims: input.verified ?? ["claim:target_binding", "claim:lineage_continuity"],
    unverified_claims: input.unverified ?? [],
    evidence_refs: ["evidence:demo:bundle-1"],
    assessed_by: input.assessedBy ?? ASSESSOR,
    assessed_at: BASE_TIME,
  };
}

const VALID_DESCRIBERS = () => [
  descriptor({
    id: BOUND_VERSION,
    participant: PARTICIPANT,
    parents: [{ parent: ORIGIN_VERSION, relation: "CONTINUATION" }],
  }),
  descriptor({ id: ORIGIN_VERSION, participant: PARTICIPANT }),
];

const VALID_ASSESSMENTS = () => [
  assessment({ id: "assess:demo.assessor:1", subject: BOUND_VERSION, parent: ORIGIN_VERSION }),
];

function validRequest(): UiaProofRequest {
  return {
    binding: { participantId: PARTICIPANT, identityVersionId: BOUND_VERSION },
    originVersionId: ORIGIN_VERSION,
    descriptors: VALID_DESCRIBERS(),
    assessments: VALID_ASSESSMENTS(),
  };
}

describe("evaluateUiaProof (real pinned UIA library)", () => {
  test.skipIf(!UIA_AVAILABLE)("valid proof -> identity ok + provenance ok (accepted path)", async () => {
    const outcome = await evaluateUiaProof(validRequest(), REPO_ROOT, { trustedAssessors: [ASSESSOR] });
    expect(outcome.identity.status).toBe("ok");
    expect(outcome.provenance.status).toBe("ok");
    expect(outcome.provenance.evidenceRefs.some((ref) => ref.startsWith("assessment:"))).toBe(true);
  });

  test.skipIf(!UIA_AVAILABLE)("binding mismatch -> identity failed (rejected path)", async () => {
    const request = {
      ...validRequest(),
      descriptors: [
        descriptor({
          id: BOUND_VERSION,
          participant: "participant:demo.other-agent",
          parents: [{ parent: ORIGIN_VERSION, relation: "CONTINUATION" }],
        }),
        descriptor({ id: ORIGIN_VERSION, participant: "participant:demo.other-agent" }),
      ],
    };
    const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
    expect(outcome.identity.status).toBe("failed");
    expect(outcome.identity.diagnostics[0]).toContain("does not match the local binding");
  });

  test.skipIf(!UIA_AVAILABLE)(
    "missing identity record -> identity unavailable (needs_review path)",
    async () => {
      const request = { ...validRequest(), descriptors: [] as unknown[] };
      const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
      expect(outcome.identity.status).toBe("unavailable");
    },
  );

  test.skipIf(!UIA_AVAILABLE)("malformed descriptor -> identity failed (rejected path)", async () => {
    const request = {
      ...validRequest(),
      descriptors: [{ id: BOUND_VERSION, participant_id: PARTICIPANT, unexpected_field: true }],
    };
    const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
    expect(outcome.identity.status).toBe("failed");
    expect(outcome.identity.diagnostics[0]).toContain("demonstrably invalid");
  });

  test.skipIf(!UIA_AVAILABLE)(
    "cycle breaking the required proof -> provenance failed (rejected path)",
    async () => {
      const request = {
        ...validRequest(),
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
      };
      const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
      expect(outcome.provenance.status).toBe("failed");
      expect(outcome.provenance.diagnostics.some((line) => line.includes("CYCLE_DETECTED"))).toBe(true);
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "unresolved parent blocking the proof -> provenance insufficient (needs_review path)",
    async () => {
      const request = {
        ...validRequest(),
        descriptors: [
          descriptor({
            id: BOUND_VERSION,
            participant: PARTICIPANT,
            parents: [{ parent: "idv:demo.missing@1", relation: "CONTINUATION" }],
          }),
        ],
        assessments: [
          assessment({
            id: "assess:demo.assessor:missing-parent",
            subject: BOUND_VERSION,
            parent: "idv:demo.missing@1",
          }),
        ],
      };
      const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
      expect(outcome.provenance.status).toBe("insufficient");
      expect(outcome.provenance.diagnostics.some((line) => line.includes("unresolved parent"))).toBe(true);
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "missing assessment -> provenance insufficient (needs_review path)",
    async () => {
      const request = { ...validRequest(), assessments: [] as unknown[] };
      const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
      expect(outcome.provenance.status).toBe("insufficient");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "required claim only unverified -> provenance insufficient, never accepted",
    async () => {
      const request = {
        ...validRequest(),
        assessments: [
          assessment({
            id: "assess:demo.assessor:partial",
            subject: BOUND_VERSION,
            parent: ORIGIN_VERSION,
            verified: ["claim:target_binding"],
            unverified: ["claim:lineage_continuity"],
          }),
        ],
      };
      const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
      expect(outcome.provenance.status).toBe("insufficient");
      expect(outcome.provenance.status).not.toBe("ok");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "assessment by an untrusted assessor -> provenance insufficient (no self-attestation)",
    async () => {
      const request = {
        ...validRequest(),
        assessments: [
          assessment({
            id: "assess:target:1",
            subject: BOUND_VERSION,
            parent: ORIGIN_VERSION,
            assessedBy: PARTICIPANT,
          }),
        ],
      };
      const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
      expect(outcome.provenance.status).toBe("insufficient");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "disallowed claim verified -> provenance insufficient/failed, never accepted",
    async () => {
      const request = {
        ...validRequest(),
        assessments: [
          assessment({
            id: "assess:demo.assessor:bad",
            subject: BOUND_VERSION,
            parent: ORIGIN_VERSION,
            verified: ["claim:target_binding", "claim:lineage_continuity", "CYCLE_DETECTED"],
          }),
        ],
      };
      const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
      expect(outcome.provenance.status).not.toBe("ok");
    },
  );

  test.skipIf(!UIA_AVAILABLE)(
    "malformed assessment record -> provenance failed (rejected path)",
    async () => {
      const request = {
        ...validRequest(),
        assessments: [
          assessment({
            id: "assess:demo.assessor:malformed",
            subject: BOUND_VERSION,
            parent: ORIGIN_VERSION,
            verified: ["claim:lineage_continuity"],
            unverified: ["claim:lineage_continuity"],
          }),
        ],
      };
      const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
      expect(outcome.provenance.status).toBe("failed");
      expect(outcome.provenance.diagnostics[0]).toContain("demonstrably invalid");
    },
  );

  test.skipIf(!UIA_AVAILABLE)("cycles outside the required proof do not flip the decision", async () => {
    // Cycle between two unrelated versions, required proof unaffected.
    const request = {
      ...validRequest(),
      descriptors: [
        ...VALID_DESCRIBERS(),
        descriptor({
          id: "idv:demo.unrelated-a@1",
          participant: PARTICIPANT,
          parents: [{ parent: "idv:demo.unrelated-b@1", relation: "CONTINUATION" }],
        }),
        descriptor({
          id: "idv:demo.unrelated-b@1",
          participant: PARTICIPANT,
          parents: [{ parent: "idv:demo.unrelated-a@1", relation: "CONTINUATION" }],
        }),
      ],
    };
    const outcome = await evaluateUiaProof(request, REPO_ROOT, { trustedAssessors: [ASSESSOR] });
    expect(outcome.provenance.status).toBe("ok");
    expect(outcome.provenance.diagnostics.some((line) => line.includes("Lineage graph contains cycle"))).toBe(
      true,
    );
  });
});
