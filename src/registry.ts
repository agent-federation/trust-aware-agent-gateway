// Local demo registries (Issue #5, Slice 1).
//
// task_ref / target_ref are local registry keys resolved against checked-in
// registries only. No dynamic discovery exists in the evaluation path; a
// wellknown_handle is optional metadata and never resolves or overrides the
// UIA identity binding.

export const TRUSTED_ASSESSOR = "domain:demo.assessor";
/** Never a trusted assessor: the gateway must not self-attest. */
export const GATEWAY_DOMAIN = "domain:demo.gateway";

/** Frozen required claims for the demo.strict provenance proof. */
export const REQUIRED_CLAIMS = ["claim:target_binding", "claim:lineage_continuity"] as const;
export const DISALLOWED_CLAIMS = ["PARENT_UNRESOLVED", "CYCLE_DETECTED"] as const;

/** One invocation entity as the task-contract CB profile reads it. */
export interface InvocationEntity {
  readonly id: string;
  readonly payload_kind: string;
  readonly relations: { readonly target_task: string };
}

export interface TaskContractEntry {
  readonly taskRef: string;
  /** Checked-in CB project/profile fixture directory (repo-relative). */
  readonly contractFixturePath: string;
  readonly description: string;
  /**
   * The reference invocation this task's contract is written against (Issue
   * #25). It is the checked-in `invocation.yml` example, not a copy: the
   * conformance baseline must be the fixture's own document. Conformance
   * diffing is only available for a task that declares one.
   */
  readonly baselineInvocation?: {
    readonly invocations: readonly InvocationEntity[];
    readonly description: string;
  };
}

export interface TargetEntry {
  readonly targetRef: string;
  readonly participantId: string;
  readonly identityVersionId: string;
  /** Trust-anchor origin version the required lineage proof must reach. */
  readonly originVersionId: string;
  /** Repo-relative UIA evidence fixture (descriptors + assessments). */
  readonly evidenceFixturePath: string;
  readonly description: string;
  /** Optional metadata only; never resolves the identity binding. */
  readonly wellknownHandle?: string;
}

export interface PolicyProfileEntry {
  readonly policyProfile: string;
  readonly revision: string;
  /**
   * Issue #24: local-acceptance semantics as data (UIA §9). Present only on
   * profiles that make the human-acceptance path explicit; absent on
   * `demo.strict`, which keeps its frozen v0 behaviour unchanged.
   */
  readonly localAcceptance?: LocalAcceptanceProfile;
}

/**
 * Lifecycle states of a UIA LocalAcceptanceRecord (UIA §9.2). The states are
 * the pinned UIA library's vocabulary, mirrored here as data only.
 */
export type AcceptanceLifecycleState = "ACTIVE" | "SUSPENDED" | "REINSTATED" | "REVOKED" | "EXPIRED";

/**
 * One lifecycle transition as profile data. The pinned UIA `applyLifecycle`
 * consults this through the gateway's explicit LifecyclePolicy; states not
 * listed as a source are terminal (no further transitions).
 */
export interface LifecycleTransitionRule {
  readonly from: readonly AcceptanceLifecycleState[];
  readonly to: AcceptanceLifecycleState;
}

/**
 * Issue #24: the `demo.strict.local_acceptance` semantics, described as data
 * in the registry instead of code in the UIA adapter.
 *
 * Choices frozen for v0.1:
 * - accepting domain `domain:demo.gateway` — the operator acts for the
 *   gateway's owner as a LOCAL decision; it is not self-attestation of
 *   identity evidence and never satisfies the identity binding rule;
 * - SUSPENDED records are NOT applicable (conservative choice): suspension
 *   pauses the acceptance until an explicit REINSTATED event;
 * - REVOKED and EXPIRED are terminal and never applicable;
 * - temporal basis DECIDED_AT: applicability is judged at the operator's
 *   decision time recorded in the record (`decided_at`);
 * - grounding policy ALL_GROUNDED_IN_EVALUATION: every grounding assessment
 *   id on the record must appear among the validated assessment records of
 *   the current evaluation, and the list must be non-empty.
 */
export interface LocalAcceptanceProfile {
  readonly acceptingDomain: string;
  readonly contextScope: string;
  readonly temporalBasis: "DECIDED_AT";
  /** States in which an ACCEPTED record counts as applicable. */
  readonly applicableLifecycleStates: readonly AcceptanceLifecycleState[];
  /** How grounding assessments qualify a record for the provenance upgrade. */
  readonly groundingPolicy: "ALL_GROUNDED_IN_EVALUATION";
  /** Transition table consumed by the gateway's explicit lifecycle policy. */
  readonly lifecycleTransitions: readonly LifecycleTransitionRule[];
}

/** The operator-review profile's frozen semantics, exported for tests and the CLI. */
export const LOCAL_ACCEPTANCE_PROFILE: LocalAcceptanceProfile = Object.freeze({
  acceptingDomain: "domain:demo.gateway",
  contextScope: "delegation:evaluate_delegation:v0",
  temporalBasis: "DECIDED_AT",
  applicableLifecycleStates: Object.freeze(["ACTIVE", "REINSTATED"] as const),
  groundingPolicy: "ALL_GROUNDED_IN_EVALUATION",
  lifecycleTransitions: Object.freeze([
    Object.freeze({ from: Object.freeze(["ACTIVE"] as const), to: "SUSPENDED" }),
    Object.freeze({ from: Object.freeze(["SUSPENDED"] as const), to: "REINSTATED" }),
    Object.freeze({
      from: Object.freeze(["ACTIVE", "SUSPENDED", "REINSTATED"] as const),
      to: "REVOKED",
    }),
    Object.freeze({
      from: Object.freeze(["ACTIVE", "SUSPENDED", "REINSTATED"] as const),
      to: "EXPIRED",
    }),
  ] as const),
} satisfies LocalAcceptanceProfile);

const TASK_REGISTRY: readonly TaskContractEntry[] = [
  {
    taskRef: "task:demo.analysis",
    contractFixturePath: "fixtures/contracts/demo-analysis",
    description: "Demo analysis-task contract (CB project fixture; Slice 2 materializes it).",
    baselineInvocation: {
      // Kept identical to fixtures/contracts/demo-analysis/invocation.yml by
      // tests/conformance.test.ts, which rebuilds it from the fixture file.
      invocations: [
        { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
      ],
      description: "The contract fixture's own invocation.yml example (valid against the profile).",
    },
  },
];

const TARGET_REGISTRY: readonly TargetEntry[] = [
  {
    targetRef: "target:demo.analysis-agent",
    participantId: "participant:demo.analysis-agent",
    identityVersionId: "idv:demo.analysis-agent@1",
    originVersionId: "idv:demo.analysis-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-analysis-agent.json",
    description: "Demo Analysis Agent target bound to one UIA identity version.",
    wellknownHandle: "@demo/analysis-agent",
  },
  {
    targetRef: "target:demo.analysis-agent-insufficient",
    participantId: "participant:demo.analysis-agent",
    identityVersionId: "idv:demo.analysis-agent@1",
    originVersionId: "idv:demo.analysis-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-analysis-agent-insufficient.json",
    description: "Same target with assessment evidence removed (needs_review case).",
    wellknownHandle: "@demo/analysis-agent",
  },
  {
    targetRef: "target:demo.analysis-agent-partial",
    participantId: "participant:demo.analysis-agent",
    identityVersionId: "idv:demo.analysis-agent@1",
    originVersionId: "idv:demo.analysis-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-analysis-agent-partial.json",
    description: "Same target with partially verified claims (needs_review, human-review-upgradable).",
    wellknownHandle: "@demo/analysis-agent",
  },
  {
    targetRef: "target:demo.mismatched-agent",
    participantId: "participant:demo.other-agent",
    identityVersionId: "idv:demo.other-agent@1",
    originVersionId: "idv:demo.other-agent@origin",
    evidenceFixturePath: "fixtures/targets/demo-mismatched-agent.json",
    description: "Presented identity does not match the local binding (rejected case).",
  },
];

const POLICY_REGISTRY: readonly PolicyProfileEntry[] = [
  { policyProfile: "demo.strict", revision: "v0.1" },
  {
    policyProfile: "demo.strict.local_acceptance",
    revision: "v0.1",
    localAcceptance: LOCAL_ACCEPTANCE_PROFILE,
  },
];

export class RegistryResolutionError extends Error {
  constructor(
    public readonly kind: "task_ref" | "target_ref" | "policy_profile",
    public readonly ref: string,
  ) {
    super(`Unknown ${kind} in local registry: ${ref}`);
    this.name = "RegistryResolutionError";
  }
}

export function resolveTaskRef(taskRef: string): TaskContractEntry {
  const entry = TASK_REGISTRY.find((candidate) => candidate.taskRef === taskRef);
  if (entry === undefined) {
    throw new RegistryResolutionError("task_ref", taskRef);
  }
  return entry;
}

export function resolveTargetRef(targetRef: string): TargetEntry {
  const entry = TARGET_REGISTRY.find((candidate) => candidate.targetRef === targetRef);
  if (entry === undefined) {
    throw new RegistryResolutionError("target_ref", targetRef);
  }
  return entry;
}

export function resolvePolicyProfile(policyProfile: string): PolicyProfileEntry {
  const entry = POLICY_REGISTRY.find((candidate) => candidate.policyProfile === policyProfile);
  if (entry === undefined) {
    throw new RegistryResolutionError("policy_profile", policyProfile);
  }
  return entry;
}

export function listTaskRefs(): readonly string[] {
  return TASK_REGISTRY.map((entry) => entry.taskRef);
}

export function listTargetRefs(): readonly string[] {
  return TARGET_REGISTRY.map((entry) => entry.targetRef);
}

/**
 * The local-acceptance profile data for a registered policy profile, or null
 * for profiles without it (`demo.strict` keeps its frozen v0 behaviour).
 */
export function resolveLocalAcceptanceProfile(policyProfile: string): LocalAcceptanceProfile | null {
  return resolvePolicyProfile(policyProfile).localAcceptance ?? null;
}
