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
import {
  defaultUiaRoot,
  evaluateUiaProof,
  loadUia,
  type UiaAdapterConfig,
  type UiaProofOutcome,
} from "./adapters/uiaAdapter.js";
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
import {
  type AssessorRegistration,
  parseVerdict,
  VerdictError,
  type VerdictSubject,
  type VerdictVerification,
  verifyVerdict,
} from "./assessorVerdict.js";
import { type AuditLedger, FileAuditLedger } from "./audit.js";
import { canonicalizeToString } from "./canonical.js";
import { type ConformanceExplanation, explainConformance } from "./conformance.js";
import { makeCheck } from "./evidence.js";
import { decodeUtf8Strict, readBytesInsideRoot } from "./pathGuard.js";
import { evaluatePolicy, type PolicyEvaluation, REQUIRED_CHECKS, type VerdictCeiling } from "./policy.js";
import { checkPolicyContract, type PolicyContractOutcome } from "./policyContract.js";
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
import {
  type BundleVerification,
  parseBundleText,
  type SignedBundle,
  SignedBundleError,
  verifyBundle,
} from "./signedBundle.js";
import {
  BUILT_IN_TARGET_REGISTRY,
  canonicalId,
  loadTargetRegistry,
  type RuntimeTargetEntry,
  readTargetEvidence,
  type TargetEvidence,
  type TargetRegistry,
  TargetRegistryError,
} from "./targetRegistry.js";
import {
  deploymentEnvironment,
  isDemoKey,
  KEY_AUTHORIZATION_POLICY_VERSION,
  type TrustedKey,
} from "./trustRoots.js";
import {
  DEFAULT_TRUST_SNAPSHOT_PATH,
  EMPTY_TRUST_SNAPSHOT_HEAD,
  loadAndVerifyTrustSnapshot,
  resolveTrustSnapshot,
  type TrustSnapshotRuntime,
  type TrustSnapshotVerification,
} from "./trustSnapshot.js";
import { type Decision, EVIDENCE_STATUSES, type EvidenceCheck, isUnestablishableStatus } from "./types.js";

/**
 * The trust-configuration context of one decision (Issue #62).
 *
 * It is metadata about how the decision was made, not evidence: it never
 * satisfies a policy rule. But it IS part of the decision identity, because the
 * same request evaluated under a different key set is a different decision.
 *
 * `digest` and `presentedDigest` are deliberately separate: the first is the
 * signed payload digest of an ACCEPTED snapshot (the chain link), the second is
 * an identity for a REFUSED document so two different failures cannot collapse
 * into one decision id. Only an accepted snapshot may advance the persisted
 * head, which is why an invalid one has no `digest`.
 */
export interface TrustSnapshotSummary {
  readonly source: string;
  readonly status: "active" | "invalid";
  readonly digest: string | null;
  readonly presentedDigest: string | null;
  readonly epoch: number | null;
  readonly errorCode: string | null;
  readonly detail: string | null;
  readonly authorityKeyId: string | null;
  readonly activeKeyIds: readonly string[];
  readonly revokedKeyIds: readonly string[];
}

function trustSnapshotSummaryOf(trust: TrustSnapshotVerification): TrustSnapshotSummary {
  return trust.ok
    ? {
        source: trust.source,
        status: "active",
        digest: trust.digest,
        presentedDigest: null,
        epoch: trust.epoch,
        errorCode: null,
        detail: null,
        authorityKeyId: trust.authorityKeyId,
        activeKeyIds: trust.keys.map((key) => key.keyId),
        revokedKeyIds: [...trust.revokedKeyIds],
      }
    : {
        source: trust.source,
        status: "invalid",
        digest: null,
        presentedDigest: trust.documentDigest,
        epoch: trust.epoch,
        errorCode: trust.code,
        detail: trust.detail,
        authorityKeyId: null,
        activeKeyIds: [],
        revokedKeyIds: [],
      };
}

/**
 * The trust identity a decision id binds (Issue #62).
 *
 * A digest alone would not be enough: two REFUSED snapshots have no payload
 * digest, and "invalid for reason A" must not share an id with "invalid for
 * reason B". Epoch and status are included for the same reason.
 */
function trustSnapshotIdentityOf(trust: TrustSnapshotVerification): string {
  return canonicalize(
    trust.ok
      ? { status: "active", digest: trust.digest, epoch: trust.epoch }
      : {
          status: "invalid",
          code: trust.code,
          documentDigest: trust.documentDigest,
          epoch: trust.epoch,
        },
  );
}

/**
 * Resolves the trust configuration for one evaluation.
 *
 * With no explicit runtime, the checked-in genesis snapshot is read through
 * `src/pathGuard.ts` and verified against an empty head. Long-running entry
 * points (the demo server) pass a runtime that carries the persisted head, so
 * rollback protection survives a restart; this default is for one-shot callers
 * and tests.
 */
function resolveConfiguredTrust(config: OrchestratorConfig, evaluatedAt: string): TrustSnapshotVerification {
  if (config.trustSnapshotRuntime !== undefined) {
    return resolveTrustSnapshot(config.trustSnapshotRuntime, evaluatedAt);
  }
  return loadAndVerifyTrustSnapshot(
    REPO_ROOT,
    config.trustSnapshotPath ?? DEFAULT_TRUST_SNAPSHOT_PATH,
    EMPTY_TRUST_SNAPSHOT_HEAD,
    evaluatedAt,
  );
}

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
  /**
   * Issue #62: the trust-config snapshot this decision was evaluated under, and
   * whether it was usable. Always present on a decision produced here.
   */
  readonly trustSnapshot?: TrustSnapshotSummary;
  /**
   * The target definition that was evaluated (Issue #45): the identity the
   * binding was checked against and the evidence document it came from. This is
   * metadata about the decision, not evidence — it never reaches the policy.
   * On the runtime path it is the runtime entry's, on the demo path the
   * built-in one's; it exists so an auditor can see there was no substitution.
   */
  readonly targetDefinition?: {
    readonly source: "built-in" | "runtime";
    readonly targetRef: string;
    readonly participantId: string;
    readonly identityVersionId: string;
    readonly originVersionId: string;
    readonly evidenceFixturePath: string;
  };
  /**
   * The signed-evidence verification context (Issue #23), when the target's
   * evidence was attested by a detached signature. Present for every attempt —
   * a failed verification is recorded too, so an operator can see WHY the
   * evidence was not accepted, and the signature status and key authorization
   * are reported separately.
   */
  readonly signedEvidence?: SignedEvidenceIdentity;
  /**
   * The declared policy this decision was computed under (Issue #26).
   *
   * The gateway checks its own rulebook before applying it: until this existed,
   * the policy judging every delegation was the one artifact nobody audited. A
   * declaration that does not describe the enforced policy lowers the verdict
   * through the policy's ceiling channel — never to `rejected`, because a broken
   * declaration says nothing about the target.
   */
  readonly policyContract?: {
    readonly status: "verified" | "mismatched" | "unreadable";
    readonly digest: string | null;
    readonly revision: string | null;
    readonly differences?: readonly string[];
  };
  /**
   * Assessor verdicts that were checked (Issue #57).
   *
   * The decision says WHO vouched and WHAT they spoke to, and whether the
   * gateway could verify it. It does not rank vouchers and does not resolve a
   * disagreement between them: that would derive authority from an assertion,
   * which this project does not do.
   */
  /**
   * Disagreement between assessors (Issue #57 audit, §7).
   *
   * THREE states, kept apart because they mean different things:
   *   - `established`  — two or more ESTABLISHED verdicts oppose each other. Both
   *                      signatures verified; the assessors genuinely differ;
   *   - `declared`     — opposing outcomes are present, but at least one verdict
   *                      is not established, so nobody has shown that the
   *                      disagreement is real rather than a broken document;
   *   - absent         — no opposing outcomes at all.
   *
   * A VERIFICATION FAILURE is not a disagreement: it is reported per verdict and
   * in `limitations`. The gateway infers nothing from consensus or disagreement —
   * it does not decide, and there is never a winner.
   */
  readonly assessorDisagreement?: {
    readonly state: "established" | "declared";
    readonly claim: string;
    readonly supporters: readonly string[];
    readonly contradictors: readonly string[];
    /** Always `"none"`: the field exists so the absence is explicit. */
    readonly winner: "none";
  }[];
  readonly assessorVerdicts?: readonly {
    readonly assessorId: string;
    readonly keyId: string;
    readonly claim: string;
    readonly claimOutcome: string;
    readonly signatureStatus: string;
    readonly authorization: string;
    readonly subjectBinding: string;
    readonly established: boolean;
  }[];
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
    /** Runtime target registry the target was resolved against (Issue #45). */
    readonly targetRegistry: string;
    readonly targetRegistryDigest: string | null;
    /** Issue #23: the key-authorization policy and the active snapshot key set. */
    readonly keyAuthorizationPolicy: string;
    readonly trustedKeyIds: string;
    /**
     * Issue #62: the trust-config snapshot the decision was made under. The
     * digest is bound into `decisionId`; on a refusal the status and the
     * structured code say why no operational key was trusted.
     */
    readonly trustSnapshotSource: string;
    readonly trustSnapshotStatus: string;
    readonly trustSnapshotDigest: string | null;
    readonly trustSnapshotEpoch: number | null;
    readonly trustSnapshotError: string | null;
    /** The deployment environment the key was authorized against (F-02). */
    readonly environment: string;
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
  /**
   * Assessor verdict files to check (Issue #57), as repository-relative paths.
   *
   * Explicit rather than discovered: a verdict vouches for a claim, and deciding
   * which claims are in play by scanning a directory would let a stray file
   * change a decision. Empty by default — the demo path passes its two verdicts
   * from the registry, so nothing is silent about what was considered.
   */
  readonly assessorVerdictPaths?: readonly string[];
  /** Overrides the runtime target registry path (Issue #45). */
  readonly targetRegistryPath?: string;
  /**
   * TEST SEAM overrides the demo path's built-in registry (Issue #45, F-06).
   *
   * Exists so the drift guard between the static and built-in demo definitions
   * can be exercised end to end: with the real constant there is no way to make
   * the two disagree without editing source. Test-only; the production demo path
   * always uses `BUILT_IN_TARGET_REGISTRY`, and the runtime path ignores this.
   */
  readonly builtInTargetRegistryOverride?: TargetRegistry;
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
  /**
   * Issue #62: the trust configuration to evaluate under.
   *
   * The demo server supplies it so a hot-reloaded snapshot takes effect without
   * a restart and the persisted head survives restarts. Absent, the genesis
   * snapshot at `trustSnapshotPath` is read through pathGuard and verified
   * against an empty head (one-shot callers and tests).
   */
  readonly trustSnapshotRuntime?: TrustSnapshotRuntime;
  /** Repo-relative path of the trust snapshot. Default: fixtures/trust-snapshot.json. */
  readonly trustSnapshotPath?: string;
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
  /**
   * The runtime target registry's identity (Issue #45): which registry entry
   * pointed at which evidence. Same rule as trustBasis — part of what the id
   * binds, so two decisions made under different registries cannot share an id.
   */
  readonly targetRegistry: string | null;
  /**
   * The signed-evidence verification context (Issue #23).
   *
   * Required by the authorization note: the id must bind at least the bundle
   * digest, the keyId, the attestation mode and the key-authorization policy
   * version. Two decisions made with the same bundle but a different trust root
   * are different decisions, and `null` (no signature involved) is a value.
   */
  readonly signedEvidence: string | null;
  /**
   * Assessor verdicts considered by this evaluation (Issue #57 audit, P1).
   *
   * Every verdict the orchestrator was ASKED about, including the ones that
   * failed to load or verify: a decision that ignores a configured verdict is a
   * different decision from one that never saw it, and a failed verification
   * must not disappear from the identity merely because it failed.
   *
   * Deterministically ordered (see `verdictIdentityOf`), so the same set of
   * verdicts in a different `assessorVerdictPaths` order yields the same id.
   */
  readonly assessorVerdicts: string | null;
  /**
   * Issue #62: the trust-config snapshot identity. Replaces the static trust
   * root reference: a decision is reproducible only against the exact snapshot
   * that was active during evaluation. `null` means no snapshot was considered
   * at all (only possible for callers that construct material directly).
   */
  readonly trustSnapshot: string | null;
  /**
   * The declared policy the decision was computed under (Issue #26).
   *
   * Canonical digest + verification outcome. `null` only for decisions produced
   * before this feature existed; new decisions always carry it.
   */
  readonly policyContract: string | null;
}

export function decisionIdFromMaterial(material: DecisionIdMaterial): string {
  const digest = createHash("sha256").update(canonicalize(material)).digest("hex");
  return `decision:sha256:${digest.slice(0, 16)}`;
}

function targetRegistryIdentityOf(registry: TargetRegistry | null): string | null {
  return registry?.digest ?? null;
}

/**
 * What the decision id binds about a signed bundle (Issue #23, constraint 5):
 * the bundle digest, the keyId, the attestation mode, the authorization policy
 * version and the verification outcome. A canonical string, so it hashes
 * deterministically and reads clearly when dumped.
 */
export interface SignedEvidenceIdentity {
  readonly attestation: string;
  /**
   * Whether the bundle described THIS target and embedded THIS evidence.
   * Separate from `eligible` (signature + key authorization): a bundle can be
   * perfectly signed and still be for someone else's target.
   */
  readonly targetBinding: "matched" | "mismatched" | "not-checked";
  readonly bundleDigest: string;
  readonly payloadDigest: string;
  readonly keyId: string;
  readonly policyVersion: string;
  readonly signatureStatus: string;
  readonly authorization: string;
  readonly eligible: boolean;
}

function signedEvidenceIdentityOf(identity: SignedEvidenceIdentity | null): string | null {
  return identity === null ? null : canonicalize(identity);
}

/** The decision-facing view of the policy check. One construction path, so the
 * status type cannot drift between the field and its callers. */
function policyContractView(
  outcome: PolicyContractOutcome,
): NonNullable<DelegationDecision["policyContract"]> {
  if (outcome.kind === "verified") {
    return { status: "verified", digest: outcome.digest, revision: outcome.revision };
  }
  if (outcome.kind === "mismatched") {
    return {
      status: "mismatched",
      digest: outcome.digest,
      revision: outcome.revision,
      differences: outcome.differences,
    };
  }
  return { status: "unreadable", digest: null, revision: null, differences: [outcome.reason] };
}

/**
 * The declared policy's contribution to a decision id (Issue #26).
 *
 * Includes the OUTCOME, not only the digest: "the declaration was verified
 * against this text" and "the declaration disagreed with this text" are
 * different states of knowledge, and a decision computed in the second state
 * must not share an id with one computed in the first.
 */
function policyContractIdentity(outcome: PolicyContractOutcome): string {
  if (outcome.kind === "unreadable") return `unreadable:${outcome.reason}`;
  return `${outcome.kind}:${outcome.digest}:${outcome.revision}`;
}

function decisionIdFor(
  request: DelegationRequest,
  checks: readonly EvidenceCheck[],
  decision: Decision,
  evaluatedAt: string,
  registry: AssessorRegistry | null,
  targets: TargetRegistry | null,
  signedEvidence: SignedEvidenceIdentity | null = null,
  verdictIdentity: string | null = null,
  trustSnapshotIdentity: string | null = null,
  policyIdentity: string | null = null,
): string {
  return decisionIdFromMaterial({
    checks,
    decision,
    evaluatedAt,
    request,
    targetRegistry: targetRegistryIdentityOf(targets),
    signedEvidence: signedEvidenceIdentityOf(signedEvidence),
    assessorVerdicts: verdictIdentity,
    trustSnapshot: trustSnapshotIdentity,
    // Issue #26: a decision names the POLICY TEXT it was computed under.
    policyContract: policyIdentity,
    // A decision that could not read the registry still binds "no registry":
    // null is a value, not an omission.
    trustBasis: registry?.digest ?? null,
  });
}

function reproducibilityMetadata(
  registry: AssessorRegistry | null,
  targets: TargetRegistry | null,
  trust: TrustSnapshotVerification,
): DelegationDecision["reproducibility"] {
  return {
    gatewaySource: "trust-aware-agent-gateway (this checkout; pinned at submission)",
    cbSource: "contract-builder (pinned SHA at build-window start; see docs/spike-cb-adapter.md)",
    uiaSource: "uia be0b5c4 rev 0.4.0 (pinned in docs/pins.json; see docs/spike-uia-adapter.md)",
    wellknownSource: "wellknown-fixture (no network in this MVP)",
    // Issue #22: trust anchors are data. The decision names the registry it was
    // read from and the ids that were allowed to vouch, so a decision is
    // reproducible against a specific registry revision.
    trustedAssessor: registry === null ? "unresolved" : trustedAssessorIds(registry).join(", "),
    trustedAssessors: registry === null ? [] : trustedAssessorIds(registry),
    assessorRegistry: registry?.source ?? "unresolved",
    assessorRegistryDigest: registry?.digest ?? null,
    targetRegistry: targets?.source ?? "unresolved",
    targetRegistryDigest: targets?.digest ?? null,
    // Issue #23: which trust configuration and which bundle produced this
    // decision. Both are pinned in code, so a verifier can re-run it.
    keyAuthorizationPolicy: KEY_AUTHORIZATION_POLICY_VERSION,
    // Issue #62: the operational key set is the ACTIVE set of the verified
    // snapshot, not a compiled-in list.
    trustedKeyIds: trust.ok ? trust.keys.map((key) => key.keyId).join(", ") : "",
    trustSnapshotSource: trust.source,
    trustSnapshotStatus: trust.ok ? "active" : "invalid",
    trustSnapshotDigest: trust.ok ? trust.digest : null,
    trustSnapshotEpoch: trust.epoch,
    trustSnapshotError: trust.ok ? null : trust.code,
    environment: deploymentEnvironment(),
    gatewayDomain: GATEWAY_DOMAIN,
    note:
      registry === null
        ? "The assessor registry could not be read; no assessor was trusted for this decision."
        : "Trust in these assessors is a local demo assumption recorded in the assessor registry, not a protocol or global trust decision.",
  };
}

/**
 * Compares a registry entry with the evidence document it points at (audit
 * F-01 of the second round).
 *
 * Every field the proof depends on is checked, not just the participant and the
 * identity version: `originVersionId` is what the required lineage proof has to
 * reach, so an entry declaring one origin while its evidence declares another
 * would have the proof silently evaluated against a value the registry never
 * stated. The registry entry is authoritative — a disagreement is refused, not
 * resolved in favour of either side.
 *
 * Returns the first disagreement in a readable form, or null when they agree.
 */
function targetEvidenceDisagreement(entry: RuntimeTargetEntry, evidence: TargetEvidence): string | null {
  const pairs: [string, string, string][] = [
    ["participantId", canonicalId(entry.participantId), canonicalId(evidence.binding.participantId)],
    ["identityVersionId", entry.identityVersionId, evidence.binding.identityVersionId],
    ["originVersionId", entry.originVersionId, evidence.originVersionId],
  ];
  for (const [field, declared, bound] of pairs) {
    if (declared !== bound) {
      return `${field}: registry "${declared}" vs evidence "${bound}"`;
    }
  }
  return null;
}

/**
 * Compares the two demo-path representations of one target (audit F-02).
 *
 * The static registry (`TARGET_REGISTRY`) makes a ref resolvable and carries the
 * identity metadata; the built-in registry (`BUILT_IN_TARGETS`) carries the
 * evidence pointer. They are two copies of the same fact, so they are checked
 * against each other rather than trusted to stay in sync. Returns the first
 * disagreement, or null.
 */
export function targetDefinitionDrift(staticEntry: TargetEntry, builtIn: RuntimeTargetEntry): string | null {
  const pairs: [string, string, string][] = [
    ["participantId", staticEntry.participantId, builtIn.participantId],
    ["identityVersionId", staticEntry.identityVersionId, builtIn.identityVersionId],
    ["originVersionId", staticEntry.originVersionId, builtIn.originVersionId],
    ["evidenceFixturePath", staticEntry.evidenceFixturePath, builtIn.evidenceFixturePath],
    ["wellknownHandle", staticEntry.wellknownHandle ?? "", builtIn.wellknownHandle ?? ""],
  ];
  for (const [field, left, right] of pairs) {
    if (canonicalId(String(left)) !== canonicalId(String(right))) {
      return `${field}: static "${String(left)}" vs built-in "${String(right)}"`;
    }
  }
  return null;
}

/**
 * A verdict as the decision identity sees it (Issue #57 audit, P1).
 *
 * Two flavours, both bound:
 *   - a verdict that was checked: digests, key, and all four outcomes;
 *   - a verdict that could not be used: the configured path and the failure, so
 *     a broken file does not vanish from the identity when verification fails.
 */
export type VerdictIdentityEntry =
  | {
      readonly kind: "checked";
      readonly assessorId: string;
      readonly claim: string;
      readonly keyId: string;
      readonly verdictDigest: string;
      readonly payloadDigest: string;
      readonly signatureStatus: string;
      readonly authorization: string;
      readonly attribution: string;
      readonly subjectBinding: string;
      readonly established: boolean;
      readonly policyVersion: string;
    }
  | {
      readonly kind: "unusable";
      readonly path: string;
      /**
       * SHA-256 of the file's raw bytes, or `null` when the file could not be
       * read. The bytes, not the parsed value: two different malformed documents
       * at one path must not share an identity.
       */
      readonly sourceDigest: string | null;
      readonly failure: string;
    };

/**
 * Canonical identity string for the verdict set.
 *
 * Sorted by a stable key so two runs with the same verdicts in a different
 * configuration order produce the same decision id — order of a list is not a
 * property of the evaluation. `null` when no verdicts were considered, so
 * evaluations without them keep the identity shape they had before this feature.
 */
export function verdictIdentityOf(entries: readonly VerdictIdentityEntry[]): string | null {
  if (entries.length === 0) return null;
  const sorted = [...entries].sort((left, right) => {
    const keyOf = (entry: VerdictIdentityEntry) =>
      entry.kind === "checked"
        ? `${entry.assessorId}\u0000${entry.claim}\u0000${entry.verdictDigest}`
        : `\u0001${entry.path}\u0000${entry.sourceDigest ?? "unreadable"}\u0000${entry.failure}`;
    return keyOf(left).localeCompare(keyOf(right));
  });
  return canonicalize(sorted);
}

/**
 * The runtime verdict ceiling for this evaluation (Issue #45, extended in #23).
 *
 * THREE CASES, and the third is the one that matters:
 *
 *   demo path / no target        — no ceiling; demo.strict is the only authority.
 *   runtime, unsigned evidence   — ceiling at needs_review: declared evidence is
 *                                  not verified evidence.
 *   runtime, signed evidence     — ceiling removed ONLY when the bundle verified
 *                                  AND its key was authorized AND it described
 *                                  this very target and this very evidence.
 *
 * That last condition is written as a conjunction of three independent facts
 * rather than "the mode is detached-signature". A declared mode is a claim; the
 * ceiling is lifted by facts. Any combination short of all three — a bad
 * signature, an unauthorized key, a bundle for another target — keeps the cap.
 *
 * Exported so the rule can be tested directly: at the pipeline level a failed
 * verification also skips the proof, which makes the decision `needs_review`
 * for a different reason and would hide a broken ceiling rule.
 */
export function verdictCeilingFor(
  runtimePath: string | undefined,
  target: RuntimeTargetEntry | null,
  verification: BundleVerification | null,
  binding: "matched" | "mismatched" | "not-checked",
): VerdictCeiling | undefined {
  if (runtimePath === undefined || target === null) return undefined;
  // Re-derived from the FACTS rather than trusting `eligible`, which is a summary
  // of two of them. If a future change made `eligible` optimistic — or if a
  // caller constructed a verification by hand — the ceiling must still hold.
  const signedAndVerified =
    target.attestation === "detached-signature" &&
    verification?.signature.status === "valid" &&
    verification.authorization.kind === "authorized" &&
    binding === "matched";
  if (signedAndVerified) return undefined;
  // Unsigned evidence, or a signature claim that did not hold up: the cap stays.
  return {
    maxDecision: "needs_review",
    reason:
      target.attestation === "detached-signature"
        ? `target ${target.targetRef} claims a detached signature, but the claim did not hold up (signature: ${
            verification?.signature.status ?? "not-checked"
          }, key: ${verification?.authorization.kind ?? "not-checked"}, binding: ${binding}); evidence that is not verified cannot make a target accepted`
        : `target ${target.targetRef} came from a runtime registry with attestation "none": its evidence is declared, not verified, so no combination of passing checks can make it accepted until a verifier exists (#23)`,
  };
}

/**
 * Checks the entry's attestation claim, before any proof runs (Issue #23).
 *
 * Three things must all hold for a `detached-signature` entry:
 *   1. the bundle parses and its signature verifies against a pinned key;
 *   2. that key is AUTHORIZED for the `target-evidence` scope;
 *   3. the bundle describes THIS target — same ref, participant, versions — and
 *      embeds the same evidence bytes the evaluator read.
 *
 * (3) is the replay guard: without it a valid bundle for target A could be
 * attached to entry B, and every cryptographic check would still pass. The
 * target context is bound inside the signed payload, so a substitution breaks
 * the signature too — but the comparison is done explicitly as well, because a
 * failure here must read as "wrong bundle", not as "forged signature".
 *
 * Any failure is fail-closed: `established: false`, an `error` check (never
 * `failed` — an unverifiable claim is not a demonstrated violation), and the
 * evaluation stops before the proof. Nothing downgrades to "none".
 */
async function evaluateAttestation(
  entry: RuntimeTargetEntry,
  snapshot: TargetEvidence,
  checks: EvidenceCheck[],
  operationalKeys: readonly TrustedKey[],
): Promise<{
  established: boolean;
  verification: BundleVerification | null;
  binding: "matched" | "mismatched" | "not-checked";
  /** Raw-bytes digest, present whenever a bundle file was read (F-03). */
  digests: { raw: string | null };
}> {
  if (entry.attestation !== "detached-signature") {
    return { established: true, verification: null, binding: "not-checked", digests: { raw: null } };
  }
  const refuse = (
    diagnostic: string,
    verification: BundleVerification | null = null,
    binding: "matched" | "mismatched" | "not-checked" = "not-checked",
    raw: string | null = null,
  ) => {
    checks.push(
      makeCheck({ check: "identity", status: "error", source: "signed-evidence", diagnostics: [diagnostic] }),
    );
    return { established: false, verification, binding, digests: { raw } };
  };

  const bundlePath = entry.signedBundlePath;
  if (bundlePath === undefined) {
    // The loader refuses this, so reaching it means a programming error.
    return refuse(`Entry ${entry.targetRef} claims a detached signature but names no bundle.`);
  }

  let bundle: SignedBundle;
  // F-03: digest the RAW BYTES before parsing. If the bundle is malformed we
  // still know exactly which malformed document was presented, so two different
  // broken inputs cannot collapse into the same decision identity.
  let rawDigest: string | null = null;
  try {
    // Bytes first (audit round 4): the digest must name the FILE. Reading a
    // decoded string and hashing it would hash a re-encoding, and every invalid
    // UTF-8 sequence collapses to U+FFFD — different documents, one digest.
    const bytes = readBytesInsideRoot(REPO_ROOT, bundlePath);
    rawDigest = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
    // Decoding is a separate, STRICT step: invalid UTF-8 is refused rather than
    // silently repaired into text the signature was never made over.
    // parseBundleText, not JSON.parse + parseBundle: a duplicated key is erased
    // by JSON.parse before any validator can see it, and a document that means
    // two different things is not something to verify a signature against.
    bundle = parseBundleText(decodeUtf8Strict(bytes, bundlePath), bundlePath);
  } catch (error) {
    const detail =
      error instanceof SignedBundleError
        ? `${error.message}: ${error.problems.join("; ")}`
        : error instanceof Error
          ? error.message
          : String(error);
    return refuse(
      `Signed bundle for ${entry.targetRef} could not be used (fail-closed): ${detail}`,
      null,
      "not-checked",
      rawDigest,
    );
  }

  // The raw digest is the authoritative bundle identity: it names the bytes that
  // were read, which is what a verifier must be able to reproduce.
  const verification = verifyBundle(bundle, undefined, rawDigest ?? undefined, operationalKeys);

  // 1. Cryptographic check, reported on its own.
  if (verification.signature.status === "crypto-unavailable") {
    return refuse(
      `Signature for ${entry.targetRef} could not be checked: Ed25519 is unavailable (${verification.signature.reason}). This is an evaluation error, not a finding about the target.`,
      verification,
    );
  }
  if (verification.signature.status !== "valid") {
    return refuse(
      `Signature for ${entry.targetRef} is not valid: ${verification.signature.reason}.`,
      verification,
      "not-checked",
      rawDigest,
    );
  }
  // 2. Authorization, reported separately from the signature.
  if (verification.authorization.kind !== "authorized") {
    return refuse(
      `Signature for ${entry.targetRef} verifies, but its key may not attest for this evidence: ${verification.authorization.reason}.`,
      verification,
    );
  }

  // 3. Replay guard: the bundle must describe the target being evaluated.
  const payload = bundle.payload;
  const contextProblems: string[] = [];
  const compare = (field: string, signed: string, actual: string) => {
    if (canonicalId(signed) !== canonicalId(actual)) {
      contextProblems.push(`${field}: bundle "${signed}" vs target "${actual}"`);
    }
  };
  compare("targetRef", payload.targetRef, entry.targetRef);
  compare("participantId", payload.participantId, entry.participantId);
  compare("identityVersionId", payload.identityVersionId, entry.identityVersionId);
  compare("originVersionId", payload.originVersionId, entry.originVersionId);
  if (contextProblems.length > 0) {
    return refuse(
      `Signed bundle for ${entry.targetRef} describes a different target (${contextProblems.join("; ")}); a bundle is bound to the target it was signed for.`,
      verification,
      "mismatched",
    );
  }

  // 4. The embedded evidence must BE the evidence that gets evaluated.
  const embedded = canonicalizeToString(payload.evidence);
  const read = canonicalizeToString(snapshot as unknown);
  if (embedded !== read) {
    return refuse(
      `Signed bundle for ${entry.targetRef} embeds evidence that differs from ${entry.evidenceFixturePath}; the signed document and the evaluated document must be the same bytes.`,
      verification,
      "mismatched",
    );
  }

  return { established: true, verification, binding: "matched", digests: { raw: rawDigest } };
}

function needsReviewResolution(
  request: DelegationRequest,
  errors: readonly string[],
  evaluatedAt: string,
  trust: TrustSnapshotVerification,
): DelegationDecision {
  return {
    decision: "needs_review",
    // Resolution failed before the registry was read; the id says so explicitly
    // and still binds the trust configuration that was active.
    decisionId: decisionIdFor(
      request,
      [],
      "needs_review",
      evaluatedAt,
      null,
      null,
      null,
      null,
      trustSnapshotIdentityOf(trust),
    ),
    evaluatedAt,
    taskRef: request.taskRef,
    targetRef: request.targetRef,
    policyProfile: "unresolved",
    policyRevision: "unresolved",
    checks: [],
    policy: null,
    resolutionErrors: errors,
    reasons: ["Local reference resolution failed; the delegation cannot be evaluated safely.", ...errors],
    limitations: [
      "Registry lookups are local and fail closed on unknown references.",
      ...trustSnapshotLimitations(trust),
    ],
    trustSnapshot: trustSnapshotSummaryOf(trust),
    reproducibility: reproducibilityMetadata(null, null, trust),
  };
}

/**
 * What an unusable trust configuration means for a decision, in the decision's
 * own words. Empty when the snapshot was accepted: a working configuration is
 * not a limitation.
 */
function trustSnapshotLimitations(trust: TrustSnapshotVerification): string[] {
  if (trust.ok) return [];
  return [
    `Trust configuration is not usable (${trust.code}): ${trust.detail}. No operational key is trusted for this evaluation, and there is no fallback to an older or built-in key set: signed evidence cannot be established and the verdict is held at needs_review unless a required rule is demonstrably violated.`,
  ];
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
  // Trust configuration first: it decides which operational keys exist, what
  // the decision id binds, and whether the verdict has to be held at
  // needs_review. A failure here is a value, never a thrown error and never a
  // fallback to an older key set.
  const trust = resolveConfiguredTrust(config, evaluatedAt);
  const operationalKeys = trust.ok ? trust.keys : [];
  const trustCeiling: VerdictCeiling | undefined = trust.ok
    ? undefined
    : { maxDecision: "needs_review", reason: `${trust.code}: ${trust.detail}` };
  // Resolved below; a registry miss returns before any of them is read.
  let task: TaskContractEntry;
  let policyProfile: PolicyProfileEntry;
  // The built-in target entry, resolved ONLY on the demo path (Issue #45,
  // audit F-01/F-02): the static registry is not a gate for runtime targets and
  // is never a second source of identity metadata.
  let demoTarget: TargetEntry | null = null;
  try {
    task = resolveTaskRef(request.taskRef);
    policyProfile = resolvePolicyProfile(request.policyProfile);
    // Task and policy-profile resolution are unchanged. The target is resolved
    // here only when no runtime registry is in play; on the runtime path the
    // validated runtime entry is the single source of target metadata.
    if (config.targetRegistryPath === undefined) {
      demoTarget = resolveTargetRef(request.targetRef);
    }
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
    return persistDecision(needsReviewResolution(request, [resolutionError], evaluatedAt, trust), config);
  }

  // Issue #24: `demo.strict.local_acceptance` carries its local-acceptance
  // semantics as registry data; `demo.strict` has none and keeps its frozen
  // v0 behaviour exactly as before.
  const localAcceptance = policyProfile.localAcceptance ?? null;

  const checks: EvidenceCheck[] = [];

  // Issue #45, option 3: the ORIGIN of the target data is established by which
  // loading path runs, never by anything the data declares.
  //
  //   demo path (default)      — the built-in registry compiled from the reviewed
  //                              demo fixtures; no verdict ceiling; demo.strict
  //                              behaves exactly as it always has.
  //   runtime path (an explicit
  //   config field)            — an externally supplied registry; every entry is
  //                              attested "none" until #23, so the verdict is
  //                              capped at needs_review by policy.
  //
  // There is deliberately no `origin`/`trusted` field on an entry and no
  // caller-controlled promotion: a flag that turns runtime data into reviewed
  // data is exactly the bypass this design forbids. The two paths never merge —
  // a failing runtime load fails closed and never falls back to the built-in
  // registry.
  //
  // Audit F-01/F-02: the resolved target is ONE object from ONE source. The
  // runtime entry's participantId / identityVersionId / originVersionId /
  // evidenceFixturePath are taken together as the target definition, and are not
  // mixed with the static registry (which is consulted on the demo path only).
  let targetRegistry: TargetRegistry | null = null;
  let resolvedTarget: RuntimeTargetEntry | null = null;
  // Issue #23: the outcome of checking the entry's attestation claim against the
  // signed bundle. `null` means the entry made no signature claim.
  let bundleVerification: BundleVerification | null = null;
  // The context half of the answer: whether the bundle describes THIS target.
  let bundleBinding: "matched" | "mismatched" | "not-checked" = "not-checked";
  // The raw-bytes digest of a bundle that could not be parsed (F-03), so the
  // decision identity still names the document that was presented.
  let failureDigest: string | null = null;
  // Set when the demo path's two representations of one target disagree; the
  // proof is withheld for the same reason as any other unestablished definition.
  let demoDefinitionDrifted = false;
  const runtimePath = config.targetRegistryPath;

  if (runtimePath !== undefined) {
    // Runtime path: the validated entry IS the target.
    try {
      targetRegistry = loadTargetRegistry(REPO_ROOT, runtimePath);
      const wanted = canonicalId(request.targetRef);
      resolvedTarget = targetRegistry.targets.find((entry) => entry.targetRef === wanted) ?? null;
      if (resolvedTarget === null) {
        // Unknown inside the operator's own registry: fail closed, and do NOT
        // try the built-in list — that would silently evaluate a target the
        // operator did not register.
        checks.push(
          makeCheck({
            check: "identity",
            status: "error",
            source: "target-registry",
            diagnostics: [
              `Target "${request.targetRef}" is not in the runtime registry (${targetRegistry.source}); the delegation cannot be evaluated.`,
            ],
          }),
        );
      }
    } catch (error) {
      checks.push(
        makeCheck({
          check: "identity",
          status: "error",
          source: "target-registry",
          diagnostics: [
            `Runtime target registry could not be read (fail-closed, no fallback): ${
              error instanceof TargetRegistryError
                ? `${error.message} ${(error.problems ?? []).join("; ")}`
                : error instanceof Error
                  ? error.message
                  : String(error)
            }`,
          ],
        }),
      );
    }
  } else {
    // Demo path: the built-in registry is the only source, and it must agree
    // with the static registry entry that made the request resolvable. Two
    // representations of one target is how F-02 drift starts; this is the single
    // place that proves they are the same target.
    targetRegistry = config.builtInTargetRegistryOverride ?? BUILT_IN_TARGET_REGISTRY;
    resolvedTarget =
      targetRegistry.targets.find((entry) => entry.targetRef === canonicalId(request.targetRef)) ?? null;
    if (resolvedTarget === null) {
      // In the static registry but not in the built-in one: a real drift, and
      // not something to paper over by evaluating with half the metadata.
      demoDefinitionDrifted = true;
      checks.push(
        makeCheck({
          check: "identity",
          status: "error",
          source: "target-registry",
          diagnostics: [
            `Target "${request.targetRef}" resolves in the static registry but has no built-in registry entry; the two target definitions have drifted.`,
          ],
        }),
      );
    } else if (demoTarget !== null) {
      const drift = targetDefinitionDrift(demoTarget, resolvedTarget);
      if (drift !== null) {
        // F-06: drift is the same epistemic failure as a registry/evidence
        // mismatch — two definitions of one target — so it also withholds the
        // proof. Setting only an error check would leave UIA running against
        // whichever copy happened to be resolved.
        demoDefinitionDrifted = true;
        checks.push(
          makeCheck({
            check: "identity",
            status: "error",
            source: "target-registry",
            diagnostics: [
              `Built-in registry entry for "${request.targetRef}" disagrees with the static registry entry (${drift}); refusing to evaluate a target assembled from two definitions.`,
            ],
          }),
        );
      }
    }
  }

  // Issue #45, audit F-01/F-02: ONE snapshot, fully validated, then evaluated.
  //
  // The evidence is read exactly once. The complete target definition — every
  // field the proof depends on — is checked against that same parsed object, and
  // the object is what the proof receives. Nothing is re-read between the
  // validation and the evaluation, so the document that was validated is
  // literally the document that is evaluated; a file rewritten between two
  // reads cannot produce a validated-then-substituted pair.
  //
  // The registry entry is authoritative for the target definition: the proof is
  // evaluated against the entry's participant/identity/origin, and evidence that
  // disagrees with any of them is refused rather than silently preferred.
  let evidence: TargetEvidence = {
    binding: { participantId: "", identityVersionId: "" },
    originVersionId: "",
    descriptors: [],
    assessments: [],
  };
  // Issue #45 F-05 (round 4): the invariant is broader than one mismatch branch —
  // the proof may run ONLY when one unambiguous target definition has been
  // established. So this is a positive precondition, not a flag set on one
  // failure path: it starts false and is set true exactly when an entry exists,
  // its evidence was read, and the two agree. Every other way of failing to get
  // there (no entry, unreadable evidence, contradictory evidence, demo drift)
  // leaves it false, and the proof is skipped with an explicit reason.
  let targetDefinitionEstablished = false;
  if (demoDefinitionDrifted) {
    checks.push(
      makeCheck({
        check: "identity",
        status: "error",
        source: "target-registry",
        diagnostics: [
          "Not evaluated: the demo target's static and built-in definitions disagree, so no single target definition was established.",
        ],
      }),
    );
  } else if (resolvedTarget === null) {
    // Already reported by the resolution block above (unknown ref / unreadable
    // registry); record the consequence here so the reason is on the decision.
    checks.push(
      makeCheck({
        check: "identity",
        status: "error",
        source: "target-registry",
        diagnostics: [
          "Not evaluated: no target entry could be resolved, so there is no target definition to evaluate.",
        ],
      }),
    );
  } else {
    try {
      const snapshot = readTargetEvidence(REPO_ROOT, resolvedTarget);
      const disagreement = targetEvidenceDisagreement(resolvedTarget, snapshot);
      if (disagreement !== null) {
        // F-05: an inconsistency between the registry entry and its evidence is
        // NOT a demonstrated violation by the target — it is the gateway's
        // inability to establish WHICH target it is evaluating. So: an `error`
        // status (never `failed`, which the policy reads as a violation and
        // turns into `rejected`), and the proof is not invoked at all. Nothing
        // here says the target is untrustworthy; it says this evaluation cannot
        // establish a trustworthy one.
        checks.push(
          makeCheck({
            check: "identity",
            status: "error",
            source: "target-registry",
            diagnostics: [
              `Cannot evaluate ${resolvedTarget.targetRef}: the registry entry and its evidence describe different targets (${disagreement}). The delegation was not evaluated — this is a configuration error, not a finding about the target.`,
            ],
          }),
        );
      } else {
        // Issue #23: the attestation mode must be substantiated BEFORE the proof
        // runs. A failed verification is fail-closed — it never falls back to
        // "treat it as unsigned and carry on", because that turns a broken
        // claim of cryptographic attestation into a quiet downgrade.
        const attestation = await evaluateAttestation(resolvedTarget, snapshot, checks, operationalKeys);
        bundleVerification = attestation.verification;
        bundleBinding = attestation.binding;
        failureDigest = attestation.digests.raw;
        if (attestation.established) {
          // The validated snapshot is what the proof gets — same object, no re-read.
          evidence = snapshot;
          targetDefinitionEstablished = true;
        }
      }
    } catch (error) {
      checks.push(
        makeCheck({
          check: "identity",
          status: "error",
          source: "target-registry",
          diagnostics: [
            `Not evaluated: the target evidence could not be read (fail-closed): ${error instanceof Error ? error.message : String(error)}`,
          ],
        }),
      );
    }
  }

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

  // R2/R3: real UIA identity + provenance proof, from the evidence document the
  // runtime registry points at. The pointer was confined to the repository root
  // at load; the read is confined again here, through a handle whose real path
  // is verified (Issue #45, invariant IV).
  // `evidence` is the snapshot validated above — deliberately NOT re-read here
  // (audit F-02): the document the consistency check approved is the document
  // the proof evaluates.
  const uiaRoot =
    config.uiaRoot ?? (await import("./adapters/uiaAdapter.js")).defaultUiaRoot(REPO_ROOT) ?? undefined;
  // Human review loop (Issue #18): recorded operator verdicts on this target
  // are passed as UIA LocalAcceptanceRecords. They may satisfy an
  // *insufficient* provenance rule; they never override failed/error checks.
  let acceptanceRecords: StoredAcceptanceRecord[] = [];
  if (config.reviewStorePath !== undefined && resolvedTarget !== null) {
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
          String((entry.record as Record<string, unknown>).subject_version_id) ===
          resolvedTarget.identityVersionId,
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

  // Issue #57: assessor VERDICTS. A signed assessor vouches for a claim about
  // THIS target; the verdict is checked (signature, key scope, subject) and the
  // result is reported as its own outcome. It is supplementary like every other
  // assessment: it never satisfies a required rule by itself and never flips the
  // decision, so a failure is a limitation rather than an error on the decision.
  //
  // Everything here is checked against `resolvedTarget`/`snapshot` — the same
  // one-definition objects the proof uses — so a verdict cannot vouch for a
  // target the evaluation does not have.
  const verdictSubject: VerdictSubject | null =
    resolvedTarget === null
      ? null
      : {
          targetRef: resolvedTarget.targetRef,
          participantId: resolvedTarget.participantId,
          identityVersionId: resolvedTarget.identityVersionId,
          originVersionId: resolvedTarget.originVersionId,
        };
  const verdicts: VerdictVerification[] = [];
  // Every configured verdict, including the ones that could not be used: a
  // configured-but-broken verdict is part of what this decision was computed
  // from, and must appear in its identity.
  const verdictIdentityEntries: VerdictIdentityEntry[] = [];
  // `null` means the registry could not be read, which is a refusal — never a
  // reason to accept an unattributed verdict.
  const registrations: AssessorRegistration[] | null =
    assessorRegistry === null
      ? null
      : assessorRegistry.assessors.map((entry) => ({
          id: entry.id,
          keyId: entry.keyId,
          attestation: entry.attestation,
        }));
  for (const relative of config.assessorVerdictPaths ?? []) {
    // ONE snapshot of the bytes, hashed AND decoded (audit P2-2 on #57, round 3).
    //
    // The order matters. `readFileInsideRoot` returns a DECODED string, so a file
    // with invalid UTF-8 or a BOM throws inside the reader — before any digest
    // exists — and the identity would fall back to `null`, as though the bytes
    // could not be read. Two different malformed files would then share an id.
    // Reading bytes first makes the digest describe what is actually there, and
    // the same bytes are what the parser sees: no second read, no chance of the
    // digest and the parsed value coming from different snapshots.
    let sourceDigest: string | null = null;
    try {
      const bytes = readBytesInsideRoot(REPO_ROOT, relative);
      sourceDigest = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
      const verdict = parseVerdict(JSON.parse(decodeUtf8Strict(bytes, relative)) as unknown);
      // The registry answers "may this key speak for this assessor?" — the
      // question a valid signature alone cannot answer.
      const verification = verifyVerdict(verdict, verdictSubject, undefined, registrations, operationalKeys);
      verdicts.push(verification);
      verdictIdentityEntries.push({
        kind: "checked",
        assessorId: verification.assessorId,
        claim: verification.claim,
        keyId:
          verification.authorization.kind === "unknown-key"
            ? "unknown"
            : verification.authorization.key.keyId,
        verdictDigest: verification.verdictDigest,
        payloadDigest: verification.payloadDigest,
        signatureStatus: verification.signature.status,
        authorization: verification.authorization.kind,
        attribution: verification.attribution.status,
        subjectBinding: verification.subjectBinding,
        established: verification.established,
        policyVersion: verification.policyVersion,
      });
    } catch (error) {
      // A verdict that cannot even be read is reported, not silently skipped:
      // otherwise a mistyped path would look like "no assessor vouched".
      verdictIdentityEntries.push({
        kind: "unusable",
        path: relative,
        // The bytes that were actually there. `null` means the file could not be
        // READ at all (missing, outside the root, unreadable) — also deterministic,
        // and distinct from "read fine, did not parse".
        sourceDigest,
        failure: error instanceof Error ? error.name : "unknown",
      });
      checks.push(
        makeCheck({
          check: "provenance",
          status: "error",
          source: "assessor-verdict",
          diagnostics: [
            `Assessor verdict ${relative} could not be used (fail-closed): ${
              error instanceof VerdictError
                ? `${error.message}: ${error.problems.join("; ")}`
                : error instanceof Error
                  ? error.message
                  : String(error)
            }`,
          ],
        }),
      );
    }
  }

  // F-05: no proof is run when the target definition could not be established.
  // Running it would evaluate one of two contradictory documents and report a
  // result about a target nobody agreed on. The identity/provenance placeholders
  // below keep the policy's required checks unestablishable (never `ok`), so the
  // outcome is a fail-closed needs_review with an explicit diagnostic.
  const uiaOutcome: UiaProofOutcome =
    targetDefinitionEstablished === false
      ? {
          identity: makeCheck({
            check: "identity",
            status: "error",
            source: "target-registry",
            diagnostics: [
              "Not evaluated: no unambiguous target definition was established, so no proof was run.",
            ],
          }),
          provenance: makeCheck({
            check: "provenance",
            status: "error",
            source: "target-registry",
            diagnostics: [
              "Not evaluated: no unambiguous target definition was established, so no proof was run.",
            ],
          }),
        }
      : await evaluateUiaProof(
          {
            // Audit F-01: the binding under evaluation is the RESOLVED entry's —
            // on the runtime path, the runtime entry's, never the static registry's.
            binding: resolvedTarget
              ? {
                  participantId: resolvedTarget.participantId,
                  identityVersionId: resolvedTarget.identityVersionId,
                }
              : evidence.binding,
            // The snapshot was checked against the registry entry's originVersionId
            // above; equal by construction here. The registry entry is authoritative,
            // so the value handed to the proof is the one the registry declares.
            originVersionId: resolvedTarget?.originVersionId ?? evidence.originVersionId,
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
      // The handle is metadata on the RESOLVED entry (audit F-01): a runtime
      // target's own handle, never the static registry's.
      ...(resolvedTarget?.wellknownHandle === undefined ? {} : { handle: resolvedTarget.wellknownHandle }),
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

  // Issue #45, invariant I: unsigned evidence on a runtime-registry entry caps
  // the verdict at needs_review. The ceiling is data from the registry, applied
  // by the policy — not a post-hoc edit of the result here, so nothing
  // downstream can claim to have "lifted" it.
  // The ceiling belongs to the RUNTIME PATH, not to the entries: it exists
  // because runtime data has no verification path, and the demo's built-in
  // fixtures are the material demo.strict's rules were written against.
  // Issue #23: attestation "detached-signature" lifts the ceiling ONLY when the
  // bundle was verified end to end. Reaching this line with that mode and
  // without an eligible verification is impossible (the evidence step fails
  // closed first), but the condition is written out rather than implied: the
  // ceiling is removed by verified evidence, never by a declared mode.
  const verdictCeiling =
    trustCeiling ?? verdictCeilingFor(runtimePath, resolvedTarget, bundleVerification, bundleBinding);

  // Issue #26: check the gateway's OWN policy before applying it.
  //
  // This is the one artifact in the pipeline that used to be unverified: the
  // rulebook judged every delegation and nothing judged the rulebook. The check
  // compares the declared policy document against what `src/policy.ts` actually
  // enforces.
  //
  // A disagreement does NOT push another `provenance` check: the decision
  // function ignores a duplicate required check by design (two answers to one
  // question), so a pushed check would be dropped silently — which is exactly
  // how this was caught, by a test that kept returning `accepted`. It uses the
  // policy's own ceiling channel instead, the existing mechanism for "something
  // outside the evidence lowers the verdict".
  const policyContractOutcome = checkPolicyContract(REPO_ROOT, {
    profile: policyProfile.policyProfile,
    revision: policyProfile.revision,
    requiredRules: REQUIRED_CHECKS,
    statusVocabulary: [...EVIDENCE_STATUSES],
    dominance: {
      violated: "failed",
      // Derived from the decision function's own rule, not a copy of it.
      // `not_requested` is included because policy.ts handles it in a separate
      // branch that also sets `unestablishable`: a required check that was never
      // requested must not read as satisfied. `isUnestablishableStatus` covers
      // only the four statuses UIA can return.
      unestablishable: EVIDENCE_STATUSES.filter(
        (status) => status !== "ok" && status !== "failed" && isUnestablishableStatus(status),
      ).concat("not_requested"),
      satisfied: "ok",
    },
    optionalEvidence: ["discovery_observation"],
    // What the enforcement permits. The ceiling exists and the pipeline uses it
    // (`VerdictCeiling`), and the type narrows it to `needs_review`: it can lower
    // a verdict, never raise one, never reject.
    ceiling: { allowed: true, mayRaise: false, mayReject: false },
  });
  const policyContractCeiling: VerdictCeiling | undefined =
    policyContractOutcome.kind === "verified"
      ? undefined
      : {
          maxDecision: "needs_review",
          reason:
            policyContractOutcome.kind === "unreadable"
              ? `the gateway's declared policy could not be checked (fail-closed): ${policyContractOutcome.reason}`
              : `the gateway's declared policy does not describe its enforced policy: ${policyContractOutcome.differences.join("; ")}`,
        };

  // A broken trust root is more fundamental than a policy-contract mismatch:
  // when both ceilings apply, report the trust one (both can only lower the
  // verdict to needs_review, never reject or raise).
  const policy = evaluatePolicy(
    checks,
    policyProfile,
    trustCeiling ?? policyContractCeiling ?? verdictCeiling,
  );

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

  // Issue #23, constraint 6: say plainly what a verified signature does and does
  // not establish. A demo key must not read as a production trust anchor, and a
  // signature must not read as evidence being true.
  const signedEvidenceLimitations: string[] = [];
  if (bundleVerification?.eligible === true) {
    signedEvidenceLimitations.push(
      "The evidence signature was verified against the active trust-config snapshot. A valid signature establishes that these bytes were signed by that key; it does not establish that the evidence is true, that the signer is authoritative, or that the target is trustworthy.",
    );
    if (bundleVerification.key !== null && isDemoKey(bundleVerification.key)) {
      signedEvidenceLimitations.push(
        `The signing key "${bundleVerification.key.keyId}" is a DEMO key shipped with this repository, not a production trust root. Its signature shows the sample bundle was signed with the sample key, nothing more.`,
      );
    }
    signedEvidenceLimitations.push(
      `The trusted key set comes from a signed trust-config snapshot (${KEY_AUTHORIZATION_POLICY_VERSION}): operational keys can be rotated, revoked and expired without a rebuild, but the snapshot authority that signs those changes is itself static for this build.`,
    );
  }

  // Issue #57 audit §7: disagreement has three states, and "a verdict failed to
  // verify" is none of them.
  const disagreements: NonNullable<DelegationDecision["assessorDisagreement"]>[number][] = [];
  {
    const byClaim = new Map<string, VerdictVerification[]>();
    for (const verdict of verdicts) {
      const list = byClaim.get(verdict.claim) ?? [];
      list.push(verdict);
      byClaim.set(verdict.claim, list);
    }
    for (const [claim, onClaim] of byClaim) {
      const supports = onClaim.filter((verdict) => verdict.claimOutcome === "supports");
      const contradicts = onClaim.filter((verdict) => verdict.claimOutcome === "contradicts");
      if (supports.length === 0 || contradicts.length === 0) continue;
      const establishedSupporters = supports.filter((verdict) => verdict.established);
      const establishedContradictors = contradicts.filter((verdict) => verdict.established);
      // Established only when BOTH sides are established: if one side is a broken
      // document, there is no demonstrated disagreement.
      const state =
        establishedSupporters.length > 0 && establishedContradictors.length > 0 ? "established" : "declared";
      disagreements.push({
        state,
        claim,
        supporters: (state === "established" ? establishedSupporters : supports).map((v) => v.assessorId),
        contradictors: (state === "established" ? establishedContradictors : contradicts).map(
          (v) => v.assessorId,
        ),
        winner: "none",
      });
    }
  }

  // Issue #57: say what the verdicts did and did not establish. A verified
  // verdict removes "nobody is accountable for this assessment"; it does not
  // make the claim true, and disagreement between assessors is reported, never
  // resolved.
  const verdictLimitations: string[] = [];
  if (verdicts.length > 0) {
    const established = verdicts.filter((verdict) => verdict.established);
    for (const verdict of verdicts) {
      if (!verdict.established) {
        verdictLimitations.push(
          `Assessor verdict from "${verdict.assessorId}" on "${verdict.claim}" was not established (signature: ${verdict.signature.status}, key: ${verdict.authorization.kind}, subject: ${verdict.subjectBinding}); it does not support the decision. This is a limitation of the gateway's knowledge, not a finding about the target.`,
        );
      }
    }
    if (established.length > 0) {
      verdictLimitations.push(
        `Assessor verdicts were verified for: ${established.map((v) => `${v.assessorId} (${v.claim} — ${v.claimOutcome})`).join(", ")}. A verified verdict establishes that the named assessor signed that statement about this target; it does not make the claim true and does not by itself satisfy a required rule.`,
      );
      for (const disagreement of disagreements) {
        verdictLimitations.push(
          disagreement.state === "established"
            ? `Assessors disagree on "${disagreement.claim}" (${disagreement.supporters.join(", ")}: supports; ${disagreement.contradictors.join(", ")}: contradicts), and both verdicts were verified. The gateway reports the disagreement; it does not decide which assessor is authoritative and does not infer which side is true.`
            : `Assessors declare opposing outcomes on "${disagreement.claim}", but not all of those verdicts were established, so this is not a demonstrated disagreement.`,
        );
      }
    }
  }

  // Issue #23: the verification context the decision id binds.
  const signedEvidenceIdentity: SignedEvidenceIdentity | null =
    resolvedTarget === null
      ? null
      : bundleVerification === null
        ? failureDigest === null
          ? null
          : {
              // A bundle was named but could not be used, and we know which one.
              attestation: resolvedTarget.attestation,
              targetBinding: "not-checked",
              bundleDigest: failureDigest,
              payloadDigest: "unavailable",
              keyId: "unparsed",
              policyVersion: KEY_AUTHORIZATION_POLICY_VERSION,
              signatureStatus: "unavailable",
              authorization: "unavailable",
              eligible: false,
            }
        : {
            attestation: resolvedTarget.attestation,
            targetBinding: bundleBinding,
            bundleDigest: bundleVerification.bundleDigest,
            payloadDigest: bundleVerification.payloadDigest,
            keyId:
              resolvedTarget.signedBundlePath === undefined
                ? "none"
                : (bundleVerification.key?.keyId ?? "unknown"),
            policyVersion: bundleVerification.policyVersion,
            signatureStatus: bundleVerification.signature.status,
            authorization: bundleVerification.authorization.kind,
            eligible: bundleVerification.eligible,
          };

  const result = {
    decision: policy.decision,
    decisionId: decisionIdFor(
      request,
      checks,
      policy.decision,
      evaluatedAt,
      assessorRegistry,
      targetRegistry,
      signedEvidenceIdentity,
      verdictIdentityOf(verdictIdentityEntries),
      trustSnapshotIdentityOf(trust),
      policyContractIdentity(policyContractOutcome),
    ),
    evaluatedAt,
    taskRef: request.taskRef,
    targetRef: request.targetRef,
    policyProfile: policy.profile,
    policyRevision: policy.policyRevision,
    checks,
    policy,
    resolutionErrors: [],
    reasons: [...policy.reasons],
    limitations: [
      ...policy.limitations,
      ...trustSnapshotLimitations(trust),
      ...signedEvidenceLimitations,
      ...verdictLimitations,
    ],
    ...(warnings.length === 0 ? {} : { warnings }),
    ...(conformance === undefined ? {} : { conformance }),
    ...(signedEvidenceIdentity === null ? {} : { signedEvidence: signedEvidenceIdentity }),
    policyContract: policyContractView(policyContractOutcome),
    ...(disagreements.length === 0 ? {} : { assessorDisagreement: disagreements }),
    ...(verdicts.length === 0
      ? {}
      : {
          assessorVerdicts: verdicts.map((verdict) => ({
            assessorId: verdict.assessorId,
            keyId: `key:${verdict.authorization.kind === "unknown-key" ? "unknown" : (verdict.authorization.key.keyId ?? "unknown")}`,
            claim: verdict.claim,
            claimOutcome: verdict.claimOutcome,
            signatureStatus: verdict.signature.status,
            authorization: verdict.authorization.kind,
            subjectBinding: verdict.subjectBinding,
            established: verdict.established,
          })),
        }),
    ...(resolvedTarget === null
      ? {}
      : {
          targetDefinition: {
            source: (runtimePath === undefined ? "built-in" : "runtime") as "built-in" | "runtime",
            targetRef: resolvedTarget.targetRef,
            participantId: resolvedTarget.participantId,
            identityVersionId: resolvedTarget.identityVersionId,
            originVersionId: resolvedTarget.originVersionId,
            evidenceFixturePath: resolvedTarget.evidenceFixturePath,
          },
        }),
    trustSnapshot: trustSnapshotSummaryOf(trust),
    reproducibility: reproducibilityMetadata(assessorRegistry, targetRegistry, trust),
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
