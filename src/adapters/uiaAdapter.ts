// UIA adapter (Issue #5, Slice 3).
//
// Uses the real UIA reference library in-process from the pinned checkout and
// evaluates the frozen demo.strict required proof:
// - identity binding: descriptor boundary validation + exact participant/version match;
// - lineage: real graph construction with unresolvedParents/cycles preserved;
// - proof: evaluateBinding with the frozen assurance requirement under the
//   demo policy (no conflictPredicate in v0 — CONTESTED is unreachable by
//   design). Which assessors may vouch is DATA since Issue #22: the caller
//   passes the ids read from the local assessor registry, and this adapter has
//   no built-in default to fall back on.
//
// Status mapping (frozen, Issue #5):
// - binding mismatch / malformed required record -> failed (rejected upstream)
// - missing evidence -> unavailable
// - no path / no applicable assessment / unverified required claims -> insufficient
// - cycle breaking the required proof -> failed
// - mechanism failure -> error
// - eligible with accepted paths -> ok
// Cycles or unresolved parents outside the required proof are recorded as
// graph facts/limitations and never flip the decision on their own.

import path from "node:path";
import { makeCheck } from "../evidence.js";
import { DISALLOWED_CLAIMS, type LocalAcceptanceProfile, REQUIRED_CLAIMS } from "../registry.js";
import type { EvidenceCheck } from "../types.js";

export const UIA_SOURCE = "uia-refimpl";

/** Minimal runtime surface of the UIA library used by this adapter. */
export interface UiaModule {
  validateIdentityVersionDescriptor(value: unknown): UiaResult;
  validateParticipantRecord(value: unknown): UiaResult;
  descriptorHash(descriptor: unknown): string;
  validateContinuityAssessment(value: unknown): UiaResult;
  buildLineageGraph(registry: UiaRegistry): UiaGraph;
  evaluateBinding(
    state: {
      graph: UiaGraph;
      descriptors: readonly unknown[];
      assessments: readonly unknown[];
    },
    binding: {
      readonly target_participant_id: string;
      readonly origin_version_id: string;
      readonly selector_expression: string;
      readonly traversal_scope: "CONTINUATION_ONLY" | "CONTINUATION_AND_FORK" | "FULL_ANCESTRY";
      readonly assurance_requirement: {
        readonly required_claims: readonly string[];
        readonly disallowed_claims: readonly string[];
        readonly trusted_assessors: readonly string[];
      };
    },
    candidateID: string,
    policy: {
      readonly trustedAssessorDefault?: readonly string[];
      readonly conflictPredicate?: undefined;
    },
    ctx: {
      readonly basis: string;
      readonly declared: Readonly<Record<string, never>>;
      readonly trust: Readonly<Record<string, never>>;
    },
  ): UiaBindingResult;
  isAcceptable(
    record: unknown,
    state: string,
    query: {
      readonly accepting_domain: string;
      readonly context_scope: string;
      readonly subject_version_id: string;
    },
    ctx: {
      readonly basis: string;
      readonly declared: Readonly<Record<string, never>>;
      readonly trust: Readonly<Record<string, never>>;
    },
    policy?: { readonly isApplicable: (input: unknown) => boolean },
  ): UiaResult;
  createLocalAcceptanceRecord(value: unknown): UiaResult;
  createLocalAcceptanceLifecycleEvent(value: unknown): UiaResult;
  applyLifecycle(
    record: unknown,
    event: unknown,
    previousState: string,
    ctx: {
      readonly basis: string;
      readonly declared: Readonly<Record<string, never>>;
      readonly trust: Readonly<Record<string, never>>;
    },
    policy?: { readonly allowsTransition: (input: unknown) => boolean },
  ): UiaResult;
}

interface UiaResult {
  readonly ok: boolean;
  readonly value?: unknown;
  readonly error?: { readonly message: string };
}

interface UiaRegistry {
  readonly participants: () => readonly unknown[];
  readonly versions: () => readonly unknown[];
}

interface UiaGraph {
  readonly nodes: readonly string[];
  readonly edges: readonly { readonly child: string; readonly parent: string; readonly relation: string }[];
  readonly unresolvedParents: readonly (readonly [string, readonly string[]])[];
  readonly cycles: readonly (readonly string[])[];
}

type UiaBindingResult =
  | { readonly eligible: true; readonly acceptedPaths: readonly unknown[] }
  | { readonly eligible: false; readonly kind: "MECHANISM"; readonly error: { readonly message: string } }
  | {
      readonly eligible: false;
      readonly kind: "CONTESTED";
    }
  | {
      readonly eligible: false;
      readonly code:
        | "ERR_AUTHORITY_BINDING_MISMATCH"
        | "ERR_NO_TRAVERSAL_PATH"
        | "ERR_ASSURANCE_PREDICATE_UNSATISFIED"
        | "ERR_MERGE_BRANCH_UNSATISFIED"
        | "CYCLE_DETECTED";
    };

let cachedModule: { root: string; module: UiaModule } | null = null;

export interface UiaAdapterConfig {
  /** UIA repository root (contains src/index.ts); overrides the walk-up default. */
  readonly uiaRoot?: string;
  /**
   * Domain ids allowed to vouch for claims, from the local assessor registry
   * (Issue #22). Required: there is no built-in default, because a default is
   * exactly the hard-coded trust anchor this issue removed. An empty list is
   * honoured too — no assessment can then establish a claim, and the proof
   * fails closed as `insufficient`.
   */
  readonly trustedAssessors: readonly string[];
}

export function defaultUiaRoot(repoRoot: string): string | null {
  let current = path.resolve(repoRoot);
  for (let level = 0; level < 6; level += 1) {
    const candidate = path.join(current, "uia");
    // Bun.file(...).size > 0 throws or returns 0 when the path does not exist.
    if (Bun.file(path.join(candidate, "src", "index.ts")).size > 0) {
      return candidate;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
  return null;
}

/** Loads and caches the UIA library in-process from the pinned checkout. */
export async function loadUia(
  repoRoot: string,
  config: Pick<UiaAdapterConfig, "uiaRoot"> = {},
): Promise<UiaModule> {
  const root = config.uiaRoot ?? defaultUiaRoot(repoRoot);
  if (root === null) {
    throw new Error("UIA checkout not found; set GATEWAY_UIA_ROOT or pass uiaRoot");
  }
  if (cachedModule !== null && cachedModule.root === root) {
    return cachedModule.module;
  }
  const imported = (await import(path.join(root, "src", "index.ts"))) as unknown as UiaModule;
  cachedModule = { root, module: imported };
  return imported;
}

export interface UiaProofRequest {
  /** Expected binding resolved from the local target registry. */
  readonly binding: {
    readonly participantId: string;
    readonly identityVersionId: string;
  };
  /** Trust anchor origin version the required proof must reach. */
  readonly originVersionId: string;
  /** Untrusted presented descriptor records (JSON fixtures). */
  readonly descriptors: readonly unknown[];
  /** Untrusted presented assessment records (JSON fixtures). */
  readonly assessments: readonly unknown[];
  /**
   * Operator-recorded UIA LocalAcceptanceRecords (human review loop, Issue
   * #18). May satisfy an *insufficient* provenance rule when grounding
   * assessments are present; never overrides a demonstrable violation
   * (`failed`) or a tooling `error`.
   */
  readonly acceptanceRecords?: readonly { readonly record: unknown; readonly lifecycleState: string }[];
  /** The local context scope the acceptance records must match. */
  readonly reviewContextScope?: string;
  /**
   * Issue #24: `demo.strict.local_acceptance` profile data. Present only when
   * the request ran under that profile; `null`/absent keeps the frozen
   * demo.strict v0 behaviour exactly as it was.
   */
  readonly localAcceptance?: LocalAcceptanceProfile | null;
}

export interface UiaProofOutcome {
  readonly identity: EvidenceCheck;
  readonly provenance: EvidenceCheck;
}

function descriptorOf(record: Record<string, unknown>): { id: string; participant: string } | null {
  if (typeof record.id !== "string" || typeof record.participant_id !== "string") {
    return null;
  }
  return { id: record.id, participant: record.participant_id };
}

/**
 * Evaluates the frozen demo.strict identity + provenance proof with the real
 * UIA operations. Pure with respect to its inputs; errors never become
 * positive evidence.
 */
export async function evaluateUiaProof(
  request: UiaProofRequest,
  repoRoot: string,
  config: UiaAdapterConfig,
): Promise<UiaProofOutcome> {
  const uia = await loadUia(repoRoot, config);
  // Trust comes in as data. A caller that forgot the registry gets a loud error
  // rather than a silent accept or a silent rejection.
  const trustedAssessors = config.trustedAssessors;
  if (!Array.isArray(trustedAssessors)) {
    throw new Error("UIA adapter requires trustedAssessors from the assessor registry (Issue #22)");
  }
  const identityRefs = ["binding", "descriptor"];
  const baseIdentity = { check: "identity" as const, source: UIA_SOURCE };

  // R2 step 1: validate every presented descriptor record at the UIA boundary.
  const descriptors: unknown[] = [];
  for (const presented of request.descriptors) {
    const validated = uia.validateIdentityVersionDescriptor(presented);
    if (!validated.ok) {
      return {
        identity: makeCheck({
          ...baseIdentity,
          status: "failed",
          diagnostics: [
            `Required identity record demonstrably invalid: ${validated.error?.message ?? "boundary rejection"}`,
          ],
          evidenceRefs: identityRefs,
        }),
        provenance: makeCheck({
          check: "provenance",
          status: "error",
          source: UIA_SOURCE,
          diagnostics: ["Not evaluated: required identity evidence is invalid."],
        }),
      };
    }
    descriptors.push(validated.value);
  }

  // R2 step 2: exact binding match against the local target registry entry.
  const bound = descriptors
    .map((descriptor) => descriptorOf(descriptor as Record<string, unknown>))
    .find(
      (candidate): candidate is { id: string; participant: string } =>
        candidate !== null && candidate.id === request.binding.identityVersionId,
    );
  if (bound === undefined) {
    return {
      identity: makeCheck({
        ...baseIdentity,
        status: "unavailable",
        diagnostics: [`No valid identity-version record for ${request.binding.identityVersionId}`],
        evidenceRefs: identityRefs,
      }),
      provenance: makeCheck({
        check: "provenance",
        status: "error",
        source: UIA_SOURCE,
        diagnostics: ["Not evaluated: identity evidence is unavailable."],
      }),
    };
  }
  if (bound.participant !== request.binding.participantId) {
    return {
      identity: makeCheck({
        ...baseIdentity,
        status: "failed",
        diagnostics: [
          `Presented participant ${bound.participant} does not match the local binding ${request.binding.participantId}`,
        ],
        evidenceRefs: identityRefs,
      }),
      provenance: makeCheck({
        check: "provenance",
        status: "error",
        source: UIA_SOURCE,
        diagnostics: ["Not evaluated: identity binding mismatch."],
      }),
    };
  }

  // R3 step 1: validate every presented assessment at the UIA boundary.
  const assessments: unknown[] = [];
  for (const presented of request.assessments) {
    const validated = uia.validateContinuityAssessment(presented);
    if (!validated.ok) {
      return {
        identity: makeCheck({
          ...baseIdentity,
          status: "ok",
          diagnostics: [],
          evidenceRefs: identityRefs,
        }),
        provenance: makeCheck({
          check: "provenance",
          status: "failed",
          source: UIA_SOURCE,
          diagnostics: [
            `Required assessment record demonstrably invalid: ${validated.error?.message ?? "boundary rejection"}`,
          ],
          evidenceRefs: ["assessment"],
        }),
      };
    }
    assessments.push(validated.value);
  }

  // R3 step 2: real graph construction; facts preserved regardless of proof.
  const graph = uia.buildLineageGraph({
    participants: () => [],
    versions: () => descriptors,
  });
  const graphFacts: string[] = [];
  if (graph.cycles.length > 0) {
    graphFacts.push(
      `Lineage graph contains cycle(s): ${graph.cycles.map((cycle) => cycle.join("->")).join("; ")}`,
    );
  }
  if (graph.unresolvedParents.length > 0) {
    graphFacts.push(
      `Lineage graph has unresolved parent(s): ${graph.unresolvedParents
        .map(([child, parents]) => `${child} <- [${parents.join(", ")}]`)
        .join("; ")}`,
    );
  }

  // R3 step 3: evaluate the required proof under the frozen demo policy.
  const bindingResult = uia.evaluateBinding(
    { graph, descriptors, assessments },
    {
      target_participant_id: request.binding.participantId,
      origin_version_id: request.originVersionId,
      selector_expression: "*",
      traversal_scope: "CONTINUATION_ONLY",
      assurance_requirement: {
        required_claims: [...REQUIRED_CLAIMS],
        disallowed_claims: [...DISALLOWED_CLAIMS],
        trusted_assessors: [...trustedAssessors],
      },
    },
    request.binding.identityVersionId,
    { trustedAssessorDefault: [...trustedAssessors] },
    { basis: "published_at", declared: {}, trust: {} },
  );

  const identityOk = (): EvidenceCheck =>
    makeCheck({
      ...baseIdentity,
      status: "ok",
      diagnostics: [],
      evidenceRefs: identityRefs,
    });

  let provenance: EvidenceCheck;
  if (bindingResult.eligible === true) {
    provenance = makeCheck({
      check: "provenance",
      status: "ok",
      source: UIA_SOURCE,
      diagnostics: graphFacts,
      evidenceRefs: [
        ...assessments.map((_, index) => `assessment:${index}`),
        `origin:${request.originVersionId}`,
      ],
    });
  } else if ("kind" in bindingResult && bindingResult.kind === "MECHANISM") {
    provenance = makeCheck({
      check: "provenance",
      status: "error",
      source: UIA_SOURCE,
      diagnostics: [`UIA mechanism failure: ${bindingResult.error.message}`, ...graphFacts],
      evidenceRefs: ["binding-evaluation"],
    });
  } else if ("kind" in bindingResult && bindingResult.kind === "CONTESTED") {
    // Unreachable in v0 (no conflictPredicate); kept fail-closed for future profiles.
    provenance = makeCheck({
      check: "provenance",
      status: "insufficient",
      source: UIA_SOURCE,
      diagnostics: ["Assessments contested under an explicitly configured conflict rule.", ...graphFacts],
      evidenceRefs: ["binding-evaluation"],
    });
  } else if ("code" in bindingResult && bindingResult.code === "CYCLE_DETECTED") {
    provenance = makeCheck({
      check: "provenance",
      status: "failed",
      source: UIA_SOURCE,
      diagnostics: ["CYCLE_DETECTED breaks the required lineage proof.", ...graphFacts],
      evidenceRefs: ["binding-evaluation"],
    });
  } else if (
    "code" in bindingResult &&
    (bindingResult.code === "ERR_NO_TRAVERSAL_PATH" ||
      bindingResult.code === "ERR_AUTHORITY_BINDING_MISMATCH")
  ) {
    provenance = makeCheck({
      check: "provenance",
      status: "insufficient",
      source: UIA_SOURCE,
      diagnostics: [`Required proof cannot be established: ${bindingResult.code}`, ...graphFacts],
      evidenceRefs: ["binding-evaluation"],
    });
  } else {
    provenance = makeCheck({
      check: "provenance",
      status: "insufficient",
      source: UIA_SOURCE,
      diagnostics: [
        `Required proof not satisfied: ${bindingResult.code} (required claims unverified or no applicable trusted assessment)`,
        ...graphFacts,
      ],
      evidenceRefs: ["binding-evaluation"],
    });
  }

  // Human review loop (Issue #18, Issue #24): operator acceptance records may
  // satisfy an *insufficient* provenance rule — never a demonstrable violation
  // (`failed`) or a tooling `error`. Under `demo.strict` the frozen v0
  // behaviour applies unchanged; under `demo.strict.local_acceptance` the
  // applicability semantics come from the registry profile data.
  if (provenance.status === "insufficient" && (request.acceptanceRecords?.length ?? 0) > 0) {
    provenance = applyAcceptanceUpgrade(provenance, request.acceptanceRecords ?? [], {
      uia,
      identityVersionId: request.binding.identityVersionId,
      assessmentIds: new Set(
        assessments.map((assessment) => String((assessment as Record<string, unknown>).assessment_id)),
      ),
      scope: request.reviewContextScope ?? "delegation:evaluate_delegation:v0",
      profile: request.localAcceptance ?? null,
    });
  }

  return { identity: identityOk(), provenance };
}

/**
 * Issue #24: the acceptance-record upgrade over an *insufficient* provenance
 * check, parameterized by profile data.
 *
 * Invariant (holds for both profiles): an acceptance record may raise the
 * status ONLY from `insufficient` to `ok`; `POLICY_REQUIRED` and
 * `NOT_APPLICABLE` (from UIA or from the gateway's own checks) are recorded as
 * diagnostics and are never positive evidence, on any layer.
 *
 * `profile === null` keeps the frozen demo.strict v0 behaviour: the gateway's
 * hardcoded applicability policy (`ACTIVE` only), the record's own
 * accepting_domain echoed into the UIA query, and the `published_at` temporal
 * basis. Under `demo.strict.local_acceptance` the domain/context/subject query
 * comes from the profile, so a mismatching record is reported by UIA as
 * NOT_APPLICABLE with the matching reason.
 */
export function applyAcceptanceUpgrade(
  provenance: EvidenceCheck,
  records: readonly { readonly record: unknown; readonly lifecycleState: string }[],
  ctx: {
    readonly uia: UiaModule;
    readonly identityVersionId: string;
    readonly assessmentIds: ReadonlySet<string>;
    readonly scope: string;
    readonly profile: LocalAcceptanceProfile | null;
  },
): EvidenceCheck {
  if (provenance.status !== "insufficient") {
    // Fail-closed guard: the upgrade path must never run on a non-insufficient
    // status, whatever calls it in the future.
    return provenance;
  }
  const upgradeNotes: string[] = [];
  let upgraded: EvidenceCheck | null = null;
  const profile = ctx.profile;
  // Issue #24 audit: the grounding policy is explicitly consumed. Only the
  // registered variant is supported; any other value (e.g. a future or
  // hand-written profile document) fails closed — no record may upgrade,
  // because its grounding was never evaluated under a known rule.
  const groundingPolicy = profile?.groundingPolicy ?? "ALL_GROUNDED_IN_EVALUATION";
  const groundingPolicySupported = groundingPolicy === "ALL_GROUNDED_IN_EVALUATION";
  if (!groundingPolicySupported) {
    upgradeNotes.push(
      `Grounding policy ${groundingPolicy} is not supported by this gateway; acceptance records are not evaluated (fail-closed).`,
    );
  }
  for (const entry of records) {
    const record = entry.record as Record<string, unknown> | null;
    if (record === null || typeof record !== "object") continue;
    // Gateway-side grounding check (rule ALL_GROUNDED_IN_EVALUATION, also the
    // demo.strict v0 rule): every grounding assessment id must be a validated
    // assessment record in this evaluation, and the list must be non-empty.
    // An empty grounding never upgrades.
    const grounding = Array.isArray(record.grounding_assessments)
      ? (record.grounding_assessments as unknown[]).map(String)
      : [];
    const grounded =
      groundingPolicySupported && grounding.length > 0 && grounding.every((id) => ctx.assessmentIds.has(id));
    if (!grounded) {
      if (!groundingPolicySupported) {
        continue;
      }
      upgradeNotes.push(
        `Acceptance ${String(record.acceptance_id)} ignored: grounding assessments are not present in this evaluation.`,
      );
      continue;
    }
    // Applicability: profile-driven for the new profile (allowed lifecycle
    // states from registry data), frozen demo.strict policy otherwise.
    const policy = profile
      ? {
          isApplicable: (input: unknown) =>
            (profile.applicableLifecycleStates as readonly string[]).includes(
              (input as { state: string }).state,
            ),
        }
      : { isApplicable: () => entry.lifecycleState === "ACTIVE" };
    const applicability = ctx.uia.isAcceptable(
      record,
      entry.lifecycleState,
      {
        accepting_domain: profile ? profile.acceptingDomain : String(record.accepting_domain),
        context_scope: profile ? profile.contextScope : ctx.scope,
        subject_version_id: ctx.identityVersionId,
      },
      {
        basis: profile ? profile.temporalBasis : "published_at",
        declared: {},
        trust: {},
      },
      policy,
    );
    if (!applicability.ok) {
      upgradeNotes.push(
        `Acceptance ${String(record.acceptance_id)} could not be evaluated: ${applicability.error?.message ?? "unknown"}`,
      );
      continue;
    }
    const result = applicability.value as { status: string; reason?: string };
    if (result.status === "APPLICABLE") {
      upgraded = makeCheck({
        check: "provenance",
        status: "ok",
        source: UIA_SOURCE,
        diagnostics: [
          `Provenance satisfied by applicable operator acceptance record ${String(record.acceptance_id)} (source: operator-review, policy ${String(record.policy_rule_ref)}).`,
          "Operator acceptance supplements missing assessment evidence; it never overrides a demonstrable violation.",
          ...upgradeNotes,
        ],
        evidenceRefs: [`acceptance:${String(record.acceptance_id)}`, "operator-review", "binding-evaluation"],
      });
      break;
    }
    if (result.status === "POLICY_REQUIRED") {
      // UIA found no applicability policy. Missing policy must not make the
      // profile softer: this is never positive evidence and keeps the
      // provenance insufficient (needs_review upstream). The marker lets
      // tests and audits see the exact outcome.
      upgradeNotes.push(
        `Acceptance ${String(record.acceptance_id)} is POLICY_REQUIRED (local-acceptance:POLICY_REQUIRED); no applicability policy decided it, so it is not positive evidence.`,
      );
      continue;
    }
    upgradeNotes.push(
      `Acceptance ${String(record.acceptance_id)} is ${result.status}${result.reason === undefined ? "" : ` (${result.reason})`}; it is not positive evidence.`,
    );
  }
  if (upgraded !== null) {
    return upgraded;
  }
  if (upgradeNotes.length > 0) {
    return makeCheck({
      check: provenance.check,
      status: provenance.status,
      source: provenance.source,
      diagnostics: [...provenance.diagnostics, ...upgradeNotes],
      evidenceRefs: provenance.evidenceRefs,
    });
  }
  return provenance;
}
