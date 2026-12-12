// Orchestrator (Issue #9, Slice 5).
//
// evaluateDelegation resolves the local registries, runs the real CB check
// (Slice 2), the real UIA proof (Slice 3), optionally attaches a fixture-backed
// Wellknown observation (Slice 4), applies the frozen demo.strict policy
// (Slice 1) and returns the explainable decision with source-labelled checks.
//
// Fail-closed: registry resolution errors and adapter- thrown unexpected
// errors yield `needs_review`, never an implicit accept.
//
// Issue #25 adds an optional conformance explanation to a rejected contract:
// when `explainConformance` is requested and the contract check demonstrably
// failed, the orchestrator runs the second (reference) CB evaluation and
// attaches `conformance` — derived context for the caller. It is computed
// after the decision and is not an input to it.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { type CbAdapterConfig, contractCheckFromRun, runCbEvaluation } from "./adapters/cbAdapter.js";
import { defaultUiaRoot, evaluateUiaProof, loadUia, type UiaAdapterConfig } from "./adapters/uiaAdapter.js";
import {
  evaluateWellknownObservation,
  type WellknownEvaluationInput,
  type WellknownFixtureSource,
  type WellknownObservationFixture,
} from "./adapters/wellknownAdapter.js";
import {
  type AssessorRegistry,
  AssessorRegistryError,
  loadAssessorRegistry,
  trustedAssessorIds,
} from "./assessors.js";
import { type AuditLedger, FileAuditLedger } from "./audit.js";
import { type ConformanceExplanation, explainConformance } from "./conformance.js";
import { makeCheck } from "./evidence.js";
import { evaluatePolicy, type PolicyEvaluation } from "./policy.js";
import {
  GATEWAY_DOMAIN,
  type PolicyProfileEntry,
  RegistryResolutionError,
  resolvePolicyProfile,
  resolveTargetRef,
  resolveTaskRef,
  type TargetEntry,
  type TaskContractEntry,
} from "./registry.js";
import { FileReviewStore, REVIEW_CONTEXT_SCOPE, type StoredAcceptanceRecord } from "./reviews.js";
import type { Decision, EvidenceCheck } from "./types.js";

export interface DelegationRequest {
  readonly taskRef: string;
  readonly targetRef: string;
  /** Proposed invocation entities checked by the task-contract CB profile. */
  readonly invocations: readonly {
    readonly id: string;
    readonly payload_kind: string;
    readonly relations: { readonly target_task: string };
  }[];
  readonly policyProfile: string;
  /** Optional discovery/observation context (fixture-backed in this MVP). */
  readonly includeWellknownObservation?: boolean;
}

export interface DelegationDecision {
  readonly decision: Decision;
  readonly decisionId: string;
  readonly evaluatedAt: string;
  readonly taskRef: string;
  readonly targetRef: string;
  readonly policyProfile: string;
  readonly policyRevision: string;
  readonly checks: readonly EvidenceCheck[];
  readonly policy: PolicyEvaluation | null;
  readonly resolutionErrors: readonly string[];
  readonly reasons: readonly string[];
  readonly limitations: readonly string[];
  /**
   * Operational warnings about the gateway's own side effects (e.g. a temp
   * workspace that could not be removed). Never evidence, never a policy
   * input, and not part of the audit record; reported so a leak is visible
   * instead of silent. Absent (not empty) when there is nothing to report.
   */
  readonly warnings?: readonly string[];
  /**
   * Issue #25: what changed between the proposed invocation and the task's
   * reference example, in CB's own terms. Present only when it was requested
   * and the contract check failed; derived, not evidence, and never a policy
   * input. Absent (not null) otherwise.
   */
  readonly conformance?: ConformanceExplanation;
  readonly reproducibility: {
    readonly gatewaySource: string;
    readonly cbSource: string;
    readonly uiaSource: string;
    readonly wellknownSource: string;
    /** Human-readable list of the assessors allowed to vouch (Issue #22). */
    readonly trustedAssessor: string;
    /** The same list as data: what UIA was actually given as `trusted_assessors`. */
    readonly trustedAssessors: readonly string[];
    /** Registry the list was read from, repo-relative. */
    readonly assessorRegistry: string;
    /**
     * sha256 of the registry's content — what the decision id is bound to.
     * Null when the registry could not be read (no trust configuration).
     */
    readonly assessorRegistryDigest: string | null;
    readonly gatewayDomain: string;
    readonly note: string;
  };
}

const REPO_ROOT = path.resolve(import.meta.dir, "..");

export interface OrchestratorConfig {
  readonly cbRepoRoot?: string;
  readonly uiaRoot?: string;
  /** Overrides the fixture bundle path for Wellknown observations. */
  readonly wellknownFixturePath?: string;
  /** Overrides the local assessor registry path (Issue #22). */
  readonly assessorRegistryPath?: string;
  /** Path to an append-only JSONL operator review store (human review loop). */
  readonly reviewStorePath?: string;
  /** Path to an append-only JSONL audit ledger (Issue #17). */
  readonly auditLedgerPath?: string;
  /** Injectable ledger for tests; defaults to a FileAuditLedger when a path is given. */
  readonly auditLedger?: AuditLedger;
  /** Wall-clock now in ms; injectable for deterministic tests. */
  readonly now?: number;
  /**
   * Issue #25: additionally explain a rejected contract by diffing the
   * proposed invocation against the task's reference example (two extra CB
   * runs, both --no-write on temp workspaces). Off by default.
   */
  readonly explainConformance?: boolean;
  /** Contract Builder root for the conformance runs; defaults to the contract check's root. */
  readonly conformanceCbRepoRoot?: string;
  /**
   * Injectable workspace factory for the contract check; defaults to the real
   * temp workspace. Test seam for operational failures (e.g. a cleanup that
   * cannot remove the workspace).
   */
  readonly cbMaterialize?: CbAdapterConfig["materialize"];
}

function loadWellknownSource(config: OrchestratorConfig): WellknownFixtureSource {
  const fixturePath = path.resolve(
    REPO_ROOT,
    config.wellknownFixturePath ?? "fixtures/wellknown/observations.json",
  );
  const document = JSON.parse(readFileSync(fixturePath, "utf8")) as {
    unavailable?: boolean;
    observations: Record<string, WellknownObservationFixture>;
  };
  return {
    fetch: (handle: string) => document.observations[handle] ?? null,
    ...(document.unavailable === true ? { unavailable: true } : {}),
  };
}

/**
 * Canonical JSON (sorted keys) used for the deterministic decision id. The id
 * binds the request, the checks and the decision; it is not a trust token.
 */
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(record[key])}`).join(",")}}`;
}

/**
 * The material a decision id binds. `trustBasis` is the assessor registry's
 * CONTENT digest, not its path (audit F-02): the same path holds different
 * trust configuration after an edit, and a rewrite of an entry's trust basis or
 * key can leave the id list identical. Including the digest means two decisions
 * made under different registries can never share an id.
 */
export interface DecisionIdMaterial {
  readonly checks: readonly EvidenceCheck[];
  readonly decision: Decision;
  readonly evaluatedAt: string;
  readonly request: DelegationRequest;
  readonly trustBasis: string | null;
}

export function decisionIdFromMaterial(material: DecisionIdMaterial): string {
  const digest = createHash("sha256").update(canonicalize(material)).digest("hex");
  return `decision:sha256:${digest.slice(0, 16)}`;
}

function decisionIdFor(
  request: DelegationRequest,
  checks: readonly EvidenceCheck[],
  decision: Decision,
  evaluatedAt: string,
  registry: AssessorRegistry | null,
): string {
  return decisionIdFromMaterial({
    checks,
    decision,
    evaluatedAt,
    request,
    // A decision that could not read the registry still binds "no registry":
    // null is a value, not an omission.
    trustBasis: registry?.digest ?? null,
  });
}

function reproducibilityMetadata(registry: AssessorRegistry | null): DelegationDecision["reproducibility"] {
  return {
    gatewaySource: "trust-aware-agent-gateway (this checkout; pinned at submission)",
    cbSource: "contract-builder (pinned SHA at build-window start; see docs/spike-cb-adapter.md)",
    uiaSource: "uia ffe2e91 rev 0.3.3 (pinned at submission; see docs/spike-uia-adapter.md)",
    wellknownSource: "wellknown-fixture (no network in this MVP)",
    // Issue #22: trust anchors are data. The decision names the registry it was
    // read from and the ids that were allowed to vouch, so a decision is
    // reproducible against a specific registry revision.
    trustedAssessor: registry === null ? "unresolved" : trustedAssessorIds(registry).join(", "),
    trustedAssessors: registry === null ? [] : trustedAssessorIds(registry),
    assessorRegistry: registry?.source ?? "unresolved",
    assessorRegistryDigest: registry?.digest ?? null,
    gatewayDomain: GATEWAY_DOMAIN,
    note:
      registry === null
        ? "The assessor registry could not be read; no assessor was trusted for this decision."
        : "Trust in these assessors is a local demo assumption recorded in the assessor registry, not a protocol or global trust decision.",
  };
}

function needsReviewResolution(
  request: DelegationRequest,
  errors: readonly string[],
  evaluatedAt: string,
): DelegationDecision {
  return {
    decision: "needs_review",
    // Resolution failed before the registry was read; the id says so explicitly.
    decisionId: decisionIdFor(request, [], "needs_review", evaluatedAt, null),
    evaluatedAt,
    taskRef: request.taskRef,
    targetRef: request.targetRef,
    policyProfile: "unresolved",
    policyRevision: "unresolved",
    checks: [],
    policy: null,
    resolutionErrors: errors,
    reasons: ["Local reference resolution failed; the delegation cannot be evaluated safely.", ...errors],
    limitations: ["Registry lookups are local and fail closed on unknown references."],
    reproducibility: reproducibilityMetadata(null),
  };
}

/**
 * Evaluates one delegation request end-to-end. No target agent is invoked and
 * no authority is issued: the result is an explainable local decision.
 */
export async function evaluateDelegation(
  request: DelegationRequest,
  config: OrchestratorConfig = {},
): Promise<DelegationDecision> {
  const evaluatedAt = new Date(config.now ?? Date.now()).toISOString();
  // Resolved below; a registry miss returns before any of them is read.
  let task: TaskContractEntry;
  let target: TargetEntry;
  let policyProfile: PolicyProfileEntry;
  try {
    task = resolveTaskRef(request.taskRef);
    target = resolveTargetRef(request.targetRef);
    policyProfile = resolvePolicyProfile(request.policyProfile);
  } catch (error) {
    // A resolution failure is still a completed decision, so it follows the
    // same audit contract as every other outcome: an operator reading the
    // ledger must see the unknown reference that was refused.
    const resolutionError =
      error instanceof RegistryResolutionError
        ? error.message
        : error instanceof Error
          ? error.message
          : String(error);
    return persistDecision(needsReviewResolution(request, [resolutionError], evaluatedAt), config);
  }

  // Issue #24: `demo.strict.local_acceptance` carries its local-acceptance
  // semantics as registry data; `demo.strict` has none and keeps its frozen
  // v0 behaviour exactly as before.
  const localAcceptance = policyProfile.localAcceptance ?? null;

  const checks: EvidenceCheck[] = [];

  // R1: real Contract Builder evaluation on a controlled temp workspace.
  const cbRepoRoot =
    config.cbRepoRoot ?? (await import("./adapters/cbAdapter.js")).defaultCbRepoRoot(REPO_ROOT) ?? "";
  // The run is kept, not just its evidence check: a workspace that could not
  // be removed is reported below, outside the evidence the policy reads.
  const contractRun = await runCbEvaluation(
    {
      contractFixturePath: task.contractFixturePath,
      repoRoot: REPO_ROOT,
      invocations: [...request.invocations],
    },
    {
      cbRepoRoot,
      ...(config.cbMaterialize === undefined ? {} : { materialize: config.cbMaterialize }),
    },
  );
  const contractCheck = contractCheckFromRun(contractRun, task.contractFixturePath);
  checks.push(contractCheck);

  // R2/R3: real UIA identity + provenance proof from the target evidence fixture.
  const evidence = JSON.parse(readFileSync(path.resolve(REPO_ROOT, target.evidenceFixturePath), "utf8")) as {
    binding: { participantId: string; identityVersionId: string };
    originVersionId: string;
    descriptors: unknown[];
    assessments: unknown[];
  };
  const uiaRoot =
    config.uiaRoot ?? (await import("./adapters/uiaAdapter.js")).defaultUiaRoot(REPO_ROOT) ?? undefined;
  // Human review loop (Issue #18): recorded operator verdicts on this target
  // are passed as UIA LocalAcceptanceRecords. They may satisfy an
  // *insufficient* provenance rule; they never override failed/error checks.
  let acceptanceRecords: StoredAcceptanceRecord[] = [];
  if (config.reviewStorePath !== undefined && target !== undefined) {
    try {
      const store = new FileReviewStore(config.reviewStorePath);
      // Issue #24: lifecycle updates append a new entry with the same
      // acceptance id; the latest entry per id is authoritative, so a REVOKED
      // state is what reaches the proof, not the original ACTIVE entry.
      // Second audit fix: latest-per-id is selected across the WHOLE store
      // first; only then are the selected entries filtered by the requested
      // subject. Filtering first would let a newer same-id entry with a
      // corrupted or foreign subject fall back to an older still-ACTIVE
      // entry — stale-record resurrection. The latest entry stands even when
      // it is malformed or belongs to another subject: then it is simply not
      // applicable, never superseded by history.
      const latest = new Map<string, StoredAcceptanceRecord>();
      for (const entry of store.list()) {
        latest.set(entry.acceptanceId, entry);
      }
      acceptanceRecords = [...latest.values()].filter(
        (entry) =>
          String((entry.record as Record<string, unknown>).subject_version_id) === target.identityVersionId,
      );
    } catch (error) {
      checks.push(
        (await import("./evidence.js")).makeCheck({
          check: "provenance",
          status: "error",
          source: "operator-review",
          diagnostics: [
            `Review store could not be read (fail-closed): ${error instanceof Error ? error.message : String(error)}`,
          ],
        }),
      );
    }
  }
  // R2/R3 trust anchors come from the local assessor registry (Issue #22). A
  // registry that cannot be read is NOT a licence to fall back to a built-in
  // anchor: the provenance rule becomes an `error` check and the decision fails
  // closed as needs_review.
  let assessorRegistry: AssessorRegistry | null = null;
  let assessorRegistryProblem: string | null = null;
  try {
    assessorRegistry = loadAssessorRegistry(
      REPO_ROOT,
      config.assessorRegistryPath ?? "fixtures/assessors.json",
    );
  } catch (error) {
    assessorRegistryProblem =
      error instanceof AssessorRegistryError
        ? `${error.message}: ${(error.problems ?? []).join("; ")}`
        : error instanceof Error
          ? error.message
          : String(error);
    checks.push(
      makeCheck({
        check: "provenance",
        status: "error",
        source: "assessor-registry",
        diagnostics: [`Assessor registry could not be read (fail-closed): ${assessorRegistryProblem}`],
      }),
    );
  }

  const uiaOutcome = await evaluateUiaProof(
    {
      binding: target
        ? { participantId: target.participantId, identityVersionId: target.identityVersionId }
        : evidence.binding,
      originVersionId: evidence.originVersionId,
      descriptors: evidence.descriptors,
      assessments: evidence.assessments,
      ...(acceptanceRecords.length === 0
        ? {}
        : {
            acceptanceRecords: acceptanceRecords.map((entry) => ({
              record: entry.record,
              lifecycleState: entry.lifecycleState,
            })),
            reviewContextScope: localAcceptance?.contextScope ?? REVIEW_CONTEXT_SCOPE,
            localAcceptance,
          }),
    },
    REPO_ROOT,
    {
      ...(uiaRoot === undefined ? {} : { uiaRoot }),
      // With an unreadable registry the list is empty on purpose: no assessor may
      // vouch, so no claim can be established and the proof cannot pass.
      trustedAssessors: assessorRegistry === null ? [] : trustedAssessorIds(assessorRegistry),
    } satisfies UiaAdapterConfig,
  );
  checks.push(uiaOutcome.identity, uiaOutcome.provenance);

  // R4 (optional): fixture-backed Wellknown discovery/observation context.
  if (request.includeWellknownObservation === true) {
    const wellknownInput: WellknownEvaluationInput = {
      requested: true,
      ...(target?.wellknownHandle === undefined ? {} : { handle: target.wellknownHandle }),
      source: loadWellknownSource(config),
      evaluatedAt: config.now ?? Date.now(),
    };
    checks.push(evaluateWellknownObservation(wellknownInput));
  } else {
    checks.push(
      evaluateWellknownObservation({
        requested: false,
        source: loadWellknownSource(config),
        evaluatedAt: config.now ?? Date.now(),
      }),
    );
  }

  const policy = evaluatePolicy(checks, policyProfile);

  // Observability, not evidence: a leaked workspace is the gateway's own
  // side-effect, so it must not enter `checks`, `limitations` or the policy.
  const warnings: string[] = [];
  if (contractRun.cleanupError !== null) {
    warnings.push(`Contract Builder run: ${contractRun.cleanupError}`);
    // The MCP server speaks JSON-RPC on stdout, so a human operator only sees
    // this on stderr; it never affects the response.
    console.warn(`[trust-aware-agent-gateway] ${warnings[warnings.length - 1]}`);
  }

  // Issue #25: explain a demonstrably failed contract. Computed after the
  // policy, never fed into it; an explanation that cannot be produced is
  // reported as such by explainConformance and changes nothing about the
  // decision.
  let conformance: ConformanceExplanation | undefined;
  if (config.explainConformance === true && contractCheck.status === "failed") {
    conformance = await explainConformance(
      { taskRef: request.taskRef, repoRoot: REPO_ROOT, invocations: [...request.invocations] },
      { cbRepoRoot: config.conformanceCbRepoRoot ?? cbRepoRoot },
    );
  }

  const result = {
    decision: policy.decision,
    decisionId: decisionIdFor(request, checks, policy.decision, evaluatedAt, assessorRegistry),
    evaluatedAt,
    taskRef: request.taskRef,
    targetRef: request.targetRef,
    policyProfile: policy.profile,
    policyRevision: policy.policyRevision,
    checks,
    policy,
    resolutionErrors: [],
    reasons: [...policy.reasons],
    limitations: [...policy.limitations],
    ...(warnings.length === 0 ? {} : { warnings }),
    ...(conformance === undefined ? {} : { conformance }),
    reproducibility: reproducibilityMetadata(assessorRegistry),
  };
  return persistDecision(result, config);
}

/**
 * The one place a decision reaches the ledger. Every completed decision goes
 * through it, including a registry-resolution failure, so "the ledger records
 * every decision the gateway returned" holds for all outcomes.
 */
function persistDecision(decision: DelegationDecision, config: OrchestratorConfig): DelegationDecision {
  if (config.auditLedger !== undefined) {
    config.auditLedger.append(decision);
  } else if (config.auditLedgerPath !== undefined) {
    new FileAuditLedger(config.auditLedgerPath).append(decision);
  }
  return decision;
}

export { defaultUiaRoot, loadUia, REPO_ROOT as ORCHESTRATOR_REPO_ROOT };
