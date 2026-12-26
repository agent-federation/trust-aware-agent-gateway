// Participant admission registry — Issue #87 (Slice 1, verifier-only).
//
// This module is a separate path from `evaluate_delegation`: it never issues
// authority, never holds a signing key, and never mints a token or credential.
// Its output is a UIA-CORE-001 §9.1 LocalAcceptanceRecord (local recognition,
// not a grant) plus §9.3 lifecycle events for supersession and revocation.
// The record itself is immutable; the local store is append-only JSONL.
//
// Registration verifies:
// - structural validity of the presented UIA ParticipantRecord (§3.1) and
//   IdentityVersionDescriptor (§3.2, including profile_ref §3.2.1) using the
//   pinned UIA validators;
// - the participant/identity ids agree with the request and with each other;
// - the descriptor's UIA §7.1/§7.3 hash (computed by the library, never a second
//   scheme) is part of the signed statement;
// - a proof-of-possession signature by an ed25519 key from the descriptor's
//   `public_credentials` with an AUTHENTICATION/SIGNING usage and valid time;
// - the Participant Profile v0 at the participant home_domain's fixed path,
//   fetched with the SSRF-safe fetcher, strictly parsed/schema-validated and
//   hashed over its RFC 8785 JCS canonical form against the descriptor's
//   `profile_ref.hash.value` when present, or the legacy profile URN alias;
// - the operator bearer-token gate (`registration_disabled` when no token is
//   configured); Slice 1 acceptances are self-asserted, not identity-resolved.
//
// Failure is machine-readable: a closed set of reason codes, no exception
// text. Nonces are single-use, 120s TTL, atomically consumed, and consumed
// only when a registration decision completes (an operational failure releases
// the reservation so a retry can proceed). An idempotencyKey returns the same
// completed outcome on retry.

import {
  createHash,
  createPublicKey,
  verify as cryptoVerify,
  type KeyObject,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { UiaModule } from "./adapters/uiaAdapter.js";
import {
  ADMISSION_BUDGET_MAX_KEYS,
  type AdmissionBudgetInput,
  resolveAdmissionBudgetConfig,
} from "./admissionBudget.js";
import { canonicalizeToBytes, canonicalizeToString } from "./canonical.js";
import {
  fetchIdentityPublication,
  fetchParticipantProfile,
  type IdentityFetchResult,
  type ProfileFetchResult,
} from "./federationFetch.js";
import {
  checkIdentityBinding,
  deriveIdentityHomeDomain,
  extractIdentityProfileRef,
  homeDomainFromPublicationUrl,
  parseIdentityPublication,
} from "./identityPublication.js";
import { createFixedWindowRateLimiter, type JoinRateLimiter } from "./joinRateLimit.js";
import { canonicalProfileFromBytes, isProfileHashRef } from "./participantProfile.js";
import { GATEWAY_DOMAIN } from "./registry.js";

export const NONCE_TTL_MS = 120_000;
export const NONCE_BYTES = 32;
export const MAX_OUTSTANDING_CHALLENGES = 4096;
export const MAX_IDEMPOTENCY_ENTRIES = 4096;
export const MAX_ACCEPTANCE_RECORDS = 10_000;
export const DISCOVERY_ACCEPTANCE_LIMIT = 50;
export const ADMISSION_IDENTITY_BASIS = "self_asserted" as const;
export const ADMISSION_SELF_ASSERTED_BASIS = "self_asserted" as const;
export const ADMISSION_RESOLVED_BASIS = "resolved" as const;
export const IDENTITY_POSITIVE_CACHE_TTL_MS = 300_000;
export const IDENTITY_NEGATIVE_CACHE_TTL_MS = 60_000;
export const MAX_IDENTITY_POSITIVE_CACHE_ENTRIES = 1024;
export const MAX_IDENTITY_NEGATIVE_CACHE_ENTRIES = 1024;
export const ADMISSION_OPERATOR_TOKEN_ENV = "GATEWAY_ADMISSION_OPERATOR_TOKEN";
export const ADMISSION_CONTEXT_SCOPE = "probation";
export const ADMISSION_POLICY_RULE_REF = "federation:admission:probation:v0.1";
export const ADMISSION_DECIDED_BY_PRINCIPAL = "gateway:admission-verifier";
export const ADMISSION_RECORDS_FILENAME = "acceptances.jsonl";
export const ADMISSION_EVENTS_FILENAME = "lifecycle-events.jsonl";
export const ADMISSION_TRANSACTIONS_FILENAME = "transactions.jsonl";
export const ADMISSION_PROJECTIONS_FILENAME = "identity-projections.jsonl";
export const ADMISSION_VISIBILITY_FILENAME = "visibility.jsonl";
export const ADMISSION_VISIBILITY_VALUES = ["public", "unlisted"] as const;
export type AdmissionVisibility = (typeof ADMISSION_VISIBILITY_VALUES)[number];
export const ADMISSION_DEFAULT_VISIBILITY: AdmissionVisibility = "unlisted";
export const DEFAULT_ADMISSION_STORE_DIR = path.resolve(import.meta.dir, "..", "data", "admission");
export const REGISTRATION_SIGNATURE_TYPE = "agent-federation:registration:v1";
export const REGISTRATION_V2_SIGNATURE_TYPE = "agent-federation:registration:v2";

export const ADMISSION_REFUSAL_REASONS = [
  "invalid_request",
  "nonce_unknown",
  "nonce_expired",
  "nonce_replayed",
  "challenge_capacity_exhausted",
  "registration_disabled",
  "registration_unauthorized",
  "idempotency_conflict",
  "admission_quota_exceeded",
  "participant_record_invalid",
  "identity_descriptor_invalid",
  "participant_id_mismatch",
  "identity_version_id_mismatch",
  "profile_ref_invalid",
  "profile_ref_not_declared",
  "identity_url_invalid",
  "identity_fetch_failed",
  "identity_publication_invalid",
  "identity_domain_mismatch",
  "identity_version_mismatch",
  "identity_profile_ref_missing",
  "identity_profile_ref_ambiguous",
  "no_verification_key",
  "profile_content_type_invalid",
  "profile_invalid_encoding",
  "profile_invalid_json",
  "profile_too_deep",
  "profile_schema_invalid",
  "signature_invalid",
  "profile_url_not_home_domain",
  "profile_scheme_not_https",
  "profile_redirect",
  "profile_private_address",
  "profile_metadata_address",
  "profile_body_too_large",
  "profile_timeout",
  "profile_fetch_failed",
  "profile_hash_mismatch",
  "admission_store_full",
  "acceptance_not_found",
  "acceptance_already_terminated",
  "lifecycle_transition_rejected",
  "internal_error",
] as const;

export type AdmissionRefusalReason = (typeof ADMISSION_REFUSAL_REASONS)[number];

const REFUSAL_MESSAGES: Record<AdmissionRefusalReason, string> = {
  invalid_request: "The request does not match the admission API shape.",
  nonce_unknown: "The challenge nonce is not known to this gateway.",
  nonce_expired: "The challenge nonce has expired; request a fresh challenge.",
  nonce_replayed: "The challenge nonce was already used.",
  challenge_capacity_exhausted:
    "The gateway has reached its outstanding challenge capacity; retry after a challenge completes or expires.",
  registration_disabled: "Registration is disabled because no operator token is configured on this gateway.",
  registration_unauthorized: "A valid operator bearer token is required for registration.",
  idempotency_conflict: "The idempotencyKey was already used with a different request.",
  admission_quota_exceeded:
    "The participant has reached its admission quota; retry after the quota window resets.",
  participant_record_invalid: "The participant_record does not match UIA ParticipantRecord §3.1.",
  identity_descriptor_invalid:
    "The identity_version_descriptor does not match UIA IdentityVersionDescriptor §3.2.",
  participant_id_mismatch: "The participant_id does not match the presented UIA records.",
  identity_version_id_mismatch:
    "The identity_version_id does not match the presented UIA identity descriptor.",
  profile_ref_invalid:
    "The profile reference is not a content-addressed profile reference (profile_ref or profileHashRef).",
  profile_ref_not_declared: "The profileHashRef is not declared in declared_protocols.",
  identity_url_invalid: "The participant_id does not identify a valid home_domain publication URL.",
  identity_fetch_failed: "The identity publication could not be fetched; the participant is not resolved.",
  identity_publication_invalid: "The identity publication is not a valid v0 publication document.",
  identity_domain_mismatch: "The identity publication does not bind to the claimed participant home_domain.",
  identity_version_mismatch:
    "The published identity descriptor id does not match the requested identity_version_id.",
  identity_profile_ref_missing:
    "The identity descriptor does not declare a profile reference (profile_ref or a legacy URN in declared_protocols).",
  identity_profile_ref_ambiguous: "The identity descriptor declares more than one profile reference source.",
  no_verification_key:
    "No usable ed25519 key in the descriptor's public_credentials can verify the registration.",
  signature_invalid: "The registration proof-of-possession signature is invalid.",
  profile_content_type_invalid: "The profile response is not application/json.",
  profile_invalid_encoding: "The profile document is not valid UTF-8 or starts with a BOM.",
  profile_invalid_json: "The profile document is not strict, duplicate-free JSON.",
  profile_too_deep: "The profile document exceeds the maximum nesting depth.",
  profile_schema_invalid: "The profile document is not a valid Participant Profile v0 declaration.",
  profile_url_not_home_domain: "The profile URL is not the fixed URL on the participant's home_domain.",
  profile_scheme_not_https: "The profile URL is not HTTPS.",
  profile_redirect: "The profile endpoint attempted a redirect; redirects are refused.",
  profile_private_address: "The profile host resolved to a private, loopback or link-local address.",
  profile_metadata_address: "The profile host resolved to a cloud metadata address.",
  profile_body_too_large: "The profile response exceeds the bounded body size.",
  profile_timeout: "The profile fetch exceeded the bounded time budget.",
  profile_fetch_failed: "The profile could not be fetched.",
  profile_hash_mismatch:
    "The fetched profile canonical form does not hash to the descriptor's profile reference.",
  admission_store_full: "The local acceptance store has reached its configured record bound.",
  acceptance_not_found: "The acceptance_id is not present in the local acceptance store.",
  acceptance_already_terminated: "The acceptance is already in a terminal lifecycle state.",
  lifecycle_transition_rejected: "The lifecycle transition was rejected by UIA policy.",
  internal_error: "The admission operation could not be completed.",
};

export function admissionRefusalMessage(reason: AdmissionRefusalReason): string {
  return REFUSAL_MESSAGES[reason];
}

export function admissionRefusalHttpStatus(reason: AdmissionRefusalReason): number {
  if (reason === "internal_error") return 500;
  if (reason === "challenge_capacity_exhausted" || reason === "admission_store_full") return 503;
  if (reason === "acceptance_not_found") return 404;
  if (reason === "registration_unauthorized") return 401;
  if (reason === "admission_quota_exceeded") return 429;
  if (reason === "registration_disabled") return 503;
  if (
    reason === "nonce_unknown" ||
    reason === "nonce_expired" ||
    reason === "nonce_replayed" ||
    reason === "idempotency_conflict" ||
    reason === "acceptance_already_terminated" ||
    reason === "lifecycle_transition_rejected"
  ) {
    return 409;
  }
  if (
    reason === "invalid_request" ||
    reason === "participant_record_invalid" ||
    reason === "identity_descriptor_invalid" ||
    reason === "participant_id_mismatch" ||
    reason === "identity_version_id_mismatch" ||
    reason === "profile_ref_invalid" ||
    reason === "profile_ref_not_declared" ||
    reason === "identity_url_invalid" ||
    reason === "identity_domain_mismatch" ||
    reason === "identity_version_mismatch" ||
    reason === "identity_profile_ref_missing" ||
    reason === "identity_profile_ref_ambiguous"
  ) {
    return 400;
  }
  return 422;
}

export type AdmissionLifecycleState = "ACTIVE" | "SUSPENDED" | "REINSTATED" | "REVOKED" | "EXPIRED";

/** UIA-CORE-001 §9.1 — exactly these nine fields, no extras. */
export interface AdmissionAcceptanceRecord {
  readonly acceptance_id: string;
  readonly subject_version_id: string;
  readonly accepting_domain: string;
  readonly context_scope: string;
  readonly grounding_assessments: readonly string[];
  readonly decision: "ACCEPTED" | "REJECTED";
  readonly policy_rule_ref: string;
  readonly decided_by_principal: string;
  readonly decided_at: number;
}

/** UIA-CORE-001 §9.3 — exactly these six fields, no extras. */
export interface AdmissionLifecycleEvent {
  readonly event_id: string;
  readonly acceptance_id: string;
  readonly new_state: AdmissionLifecycleState;
  readonly transition_reason: string;
  readonly evidence_refs: readonly string[];
  readonly effective_at: number;
}

export type AdmissionIdentityBasis = typeof ADMISSION_SELF_ASSERTED_BASIS | typeof ADMISSION_RESOLVED_BASIS;

/**
 * Gateway-local discovery projection metadata, stored beside the exact §9.1
 * record (never inside it). A record without a projection is a v1 inline
 * self-asserted acceptance.
 */
export interface AcceptanceProjection {
  readonly acceptance_id: string;
  readonly identity_basis: AdmissionIdentityBasis;
  readonly identity_publication_url?: string;
  readonly identity_publication_digest?: string;
  readonly identity_resolved_at?: number;
}

/**
 * Gateway-local consent metadata from a registration request, persisted in
 * `visibility.jsonl` beside the acceptance store. It is never a field on the
 * frozen §9.1 record and is never part of the signed v2 statement: a third
 * party cannot verify a visibility claim. Lines are append-only and keyed by
 * `acceptance_id` (latest wins); `participant_id` indexes them for the
 * participant-level opt-out path (S4b).
 */
export interface AcceptanceVisibility {
  readonly visibility_id: string;
  readonly acceptance_id: string;
  readonly participant_id: string;
  readonly visibility: AdmissionVisibility;
}

export interface AcceptanceView extends AdmissionAcceptanceRecord {
  readonly lifecycle_state: AdmissionLifecycleState;
  readonly identity_basis: AdmissionIdentityBasis;
  /** Present only for identity_basis "resolved" acceptances. */
  readonly identity_publication_url?: string;
  readonly identity_publication_digest?: string;
  readonly identity_resolved_at?: number;
}

export interface AcceptancePage {
  readonly total: number;
  readonly limit: number;
  readonly acceptances: readonly AcceptanceView[];
}

export interface AdmissionChallenge {
  readonly nonce: string;
  readonly expiresAt: number;
}

export type ChallengeOutcome = ({ readonly ok: true } & AdmissionChallenge) | AdmissionRefusal;

export interface AdmissionChange {
  readonly record?: AdmissionAcceptanceRecord;
  readonly events?: readonly AdmissionLifecycleEvent[];
  readonly projection?: AcceptanceProjection;
  readonly visibility?: AcceptanceVisibility;
  /**
   * Additional visibility metadata entries committed atomically with the
   * change (for example a participant-level hide covering several previously
   * acknowledged acceptances). The single `visibility` field remains the
   * common one-entry form.
   */
  readonly visibilities?: readonly AcceptanceVisibility[];
}

export interface AdmissionStore {
  /**
   * Durably commits one logical change: an acceptance record and/or lifecycle
   * events. Implementations must make the change all-or-nothing from the
   * caller's perspective, or recover it atomically before later reads.
   */
  readonly commit: (change: AdmissionChange) => void;
  readonly listRecords: () => readonly AdmissionAcceptanceRecord[];
  readonly listEvents: () => readonly AdmissionLifecycleEvent[];
  readonly listProjections?: () => readonly AcceptanceProjection[];
  readonly listVisibility?: () => readonly AcceptanceVisibility[];
}

export type FileAdmissionAppendBoundary = "transaction" | "event" | "record" | "projection" | "visibility";

export interface FileAdmissionStoreOptions {
  /**
   * TEST SEAM: invoked immediately before each durable append with the
   * boundary being written, so a test can inject a fault at an exact boundary
   * and verify recovery. Production omits it.
   */
  readonly onBeforeAppend?: (boundary: FileAdmissionAppendBoundary) => void;
}

function copyRecord(record: AdmissionAcceptanceRecord): AdmissionAcceptanceRecord {
  return Object.freeze({
    acceptance_id: record.acceptance_id,
    subject_version_id: record.subject_version_id,
    accepting_domain: record.accepting_domain,
    context_scope: record.context_scope,
    grounding_assessments: Object.freeze([...record.grounding_assessments]),
    decision: record.decision,
    policy_rule_ref: record.policy_rule_ref,
    decided_by_principal: record.decided_by_principal,
    decided_at: record.decided_at,
  });
}

function copyEvent(event: AdmissionLifecycleEvent): AdmissionLifecycleEvent {
  return Object.freeze({
    event_id: event.event_id,
    acceptance_id: event.acceptance_id,
    new_state: event.new_state,
    transition_reason: event.transition_reason,
    evidence_refs: Object.freeze([...event.evidence_refs]),
    effective_at: event.effective_at,
  });
}

function copyProjection(projection: AcceptanceProjection): AcceptanceProjection {
  return Object.freeze({
    acceptance_id: projection.acceptance_id,
    identity_basis: projection.identity_basis,
    ...(projection.identity_publication_url === undefined
      ? {}
      : { identity_publication_url: projection.identity_publication_url }),
    ...(projection.identity_publication_digest === undefined
      ? {}
      : { identity_publication_digest: projection.identity_publication_digest }),
    ...(projection.identity_resolved_at === undefined
      ? {}
      : { identity_resolved_at: projection.identity_resolved_at }),
  });
}

function copyVisibility(entry: AcceptanceVisibility): AcceptanceVisibility {
  return Object.freeze({
    visibility_id: entry.visibility_id,
    acceptance_id: entry.acceptance_id,
    participant_id: entry.participant_id,
    visibility: entry.visibility,
  });
}

function visibilityFromRaw(raw: unknown): AcceptanceVisibility {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("admission store contains a malformed visibility record");
  }
  const value = raw as Record<string, unknown>;
  if (
    typeof value.visibility_id !== "string" ||
    typeof value.acceptance_id !== "string" ||
    typeof value.participant_id !== "string" ||
    (value.visibility !== ADMISSION_VISIBILITY_VALUES[0] &&
      value.visibility !== ADMISSION_VISIBILITY_VALUES[1])
  ) {
    throw new Error("admission store contains a malformed visibility record");
  }
  return copyVisibility(value as unknown as AcceptanceVisibility);
}

/**
 * Latest visibility metadata per `acceptance_id` (append order, latest wins).
 * Pre-field acceptances have no entry and keep the S1 basis-derived rule.
 */
export function latestVisibilityByAcceptance(
  entries: readonly AcceptanceVisibility[],
): ReadonlyMap<string, AcceptanceVisibility> {
  const latest = new Map<string, AcceptanceVisibility>();
  for (const entry of entries) latest.set(entry.acceptance_id, entry);
  return latest;
}

/**
 * Visibility index by `participant_id` (latest entry per acceptance), kept for
 * the S4b participant-level opt-out path; S4a only writes one entry per newly
 * admitted acceptance.
 */
export function visibilityByParticipant(
  entries: readonly AcceptanceVisibility[],
): ReadonlyMap<string, readonly AcceptanceVisibility[]> {
  const byAcceptance = latestVisibilityByAcceptance(entries);
  const grouped = new Map<string, AcceptanceVisibility[]>();
  for (const entry of byAcceptance.values()) {
    const list = grouped.get(entry.participant_id);
    if (list === undefined) grouped.set(entry.participant_id, [entry]);
    else list.push(entry);
  }
  return grouped;
}

/**
 * Resolves the participant id of an acknowledged acceptance for the S4b
 * participant-level hide. Visibility metadata carries it directly; records
 * admitted before visibility existed derive it from the bound identity
 * publication host (the same derivation the directory uses). Returns undefined
 * for records with no participant identity to match (for example v1
 * self-asserted records, which the directory never lists).
 */
export function participantIdOfAcceptance(
  record: AdmissionAcceptanceRecord,
  projection: AcceptanceProjection | undefined,
  latestVisibility: ReadonlyMap<string, AcceptanceVisibility>,
): string | undefined {
  const recorded = latestVisibility.get(record.acceptance_id);
  if (recorded !== undefined) return recorded.participant_id;
  if (projection === undefined || projection.identity_basis !== ADMISSION_RESOLVED_BASIS) return undefined;
  if (projection.identity_publication_url === undefined) return undefined;
  const derived = homeDomainFromPublicationUrl(projection.identity_publication_url);
  return derived.ok ? `participant:${derived.homeDomain}` : undefined;
}

function projectionFromRaw(raw: unknown): AcceptanceProjection {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("admission store contains a malformed identity projection");
  }
  const value = raw as Record<string, unknown>;
  if (
    typeof value.acceptance_id !== "string" ||
    (value.identity_basis !== ADMISSION_SELF_ASSERTED_BASIS &&
      value.identity_basis !== ADMISSION_RESOLVED_BASIS)
  ) {
    throw new Error("admission store contains a malformed identity projection");
  }
  if (value.identity_publication_url !== undefined && typeof value.identity_publication_url !== "string") {
    throw new Error("admission store contains a malformed identity projection");
  }
  if (
    value.identity_publication_digest !== undefined &&
    typeof value.identity_publication_digest !== "string"
  ) {
    throw new Error("admission store contains a malformed identity projection");
  }
  if (
    value.identity_resolved_at !== undefined &&
    (typeof value.identity_resolved_at !== "number" || !Number.isFinite(value.identity_resolved_at))
  ) {
    throw new Error("admission store contains a malformed identity projection");
  }
  return copyProjection(value as unknown as AcceptanceProjection);
}

function parseJsonLinesForRecovery(filePath: string): {
  readonly values: readonly Record<string, unknown>[];
  readonly needsRewrite: boolean;
} {
  if (!existsSync(filePath)) return { values: [], needsRewrite: false };
  const rawLines = readFileSync(filePath, "utf8").split("\n");
  const values: Record<string, unknown>[] = [];
  let needsRewrite = false;
  for (let index = 0; index < rawLines.length; index += 1) {
    const line = rawLines[index] ?? "";
    if (line.trim().length === 0) continue;
    try {
      const parsed: unknown = JSON.parse(line);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        throw new Error("non-object");
      }
      values.push(parsed as Record<string, unknown>);
    } catch {
      const hasFollowingContent = rawLines.slice(index + 1).some((candidate) => candidate.trim().length > 0);
      if (hasFollowingContent) throw new Error("admission store contains a malformed record");
      needsRewrite = true;
      break;
    }
  }
  return { values, needsRewrite };
}

function recordFromRaw(raw: unknown): AdmissionAcceptanceRecord {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("admission store contains a malformed record");
  }
  const value = raw as Record<string, unknown>;
  if (
    typeof value.acceptance_id !== "string" ||
    typeof value.subject_version_id !== "string" ||
    !Array.isArray(value.grounding_assessments)
  ) {
    throw new Error("admission store contains a malformed record");
  }
  return copyRecord(value as unknown as AdmissionAcceptanceRecord);
}

function eventFromRaw(raw: unknown): AdmissionLifecycleEvent {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("admission store contains a malformed event");
  }
  const value = raw as Record<string, unknown>;
  if (typeof value.event_id !== "string" || typeof value.acceptance_id !== "string") {
    throw new Error("admission store contains a malformed event");
  }
  return copyEvent(value as unknown as AdmissionLifecycleEvent);
}

/**
 * Append-only JSONL acceptance store: exact §9.1 records in `acceptances.jsonl`,
 * exact §9.3 events in `lifecycle-events.jsonl`, and a durable commit-intent
 * log in `transactions.jsonl`.
 *
 * Every logical change first appends one transaction intent line, then applies
 * its event/record lines. On load (or after any failed commit) any incomplete
 * intent is replayed idempotently: crash between the event append and the
 * replacement record append completes the replacement instead of leaving the
 * prior acceptance revoked without a successor.
 */
export class FileAdmissionStore implements AdmissionStore {
  readonly directory: string;
  readonly recordsPath: string;
  readonly eventsPath: string;
  readonly transactionsPath: string;
  readonly projectionsPath: string;
  readonly visibilityPath: string;
  private readonly onBeforeAppend: ((boundary: FileAdmissionAppendBoundary) => void) | undefined;
  private recovered = false;
  private recordsCache: AdmissionAcceptanceRecord[] | null = null;
  private eventsCache: AdmissionLifecycleEvent[] | null = null;
  private projectionsCache: AcceptanceProjection[] | null = null;
  private visibilityCache: AcceptanceVisibility[] | null = null;

  constructor(directory: string, options: FileAdmissionStoreOptions = {}) {
    this.directory = directory;
    this.recordsPath = path.join(directory, ADMISSION_RECORDS_FILENAME);
    this.eventsPath = path.join(directory, ADMISSION_EVENTS_FILENAME);
    this.transactionsPath = path.join(directory, ADMISSION_TRANSACTIONS_FILENAME);
    this.projectionsPath = path.join(directory, ADMISSION_PROJECTIONS_FILENAME);
    this.visibilityPath = path.join(directory, ADMISSION_VISIBILITY_FILENAME);
    this.onBeforeAppend = options.onBeforeAppend;
  }

  private appendRaw(filePath: string, value: unknown): void {
    mkdirSync(this.directory, { recursive: true });
    appendFileSync(filePath, `${JSON.stringify(value)}\n`);
  }

  private appendGuarded(filePath: string, value: unknown, boundary: FileAdmissionAppendBoundary): void {
    this.onBeforeAppend?.(boundary);
    this.appendRaw(filePath, value);
  }

  private rewriteLines(filePath: string, values: readonly Record<string, unknown>[]): void {
    mkdirSync(this.directory, { recursive: true });
    const temporary = `${filePath}.${randomUUID()}.tmp`;
    writeFileSync(temporary, values.map((value) => `${JSON.stringify(value)}\n`).join(""));
    renameSync(temporary, filePath);
  }

  /**
   * Replays the commit log into the record/event files. Idempotent by
   * record/event id; a conflicting duplicate fails closed. Torn trailing lines
   * are truncated/rewritten before replay so a partial append cannot wedge the
   * store.
   */
  private recover(): void {
    const transactions = parseJsonLinesForRecovery(this.transactionsPath);
    const records = parseJsonLinesForRecovery(this.recordsPath);
    const events = parseJsonLinesForRecovery(this.eventsPath);
    const projections = parseJsonLinesForRecovery(this.projectionsPath);
    const visibility = parseJsonLinesForRecovery(this.visibilityPath);
    if (transactions.needsRewrite) {
      this.rewriteLines(this.transactionsPath, transactions.values);
    }
    if (records.needsRewrite) this.rewriteLines(this.recordsPath, records.values);
    if (events.needsRewrite) this.rewriteLines(this.eventsPath, events.values);
    if (projections.needsRewrite) this.rewriteLines(this.projectionsPath, projections.values);
    if (visibility.needsRewrite) this.rewriteLines(this.visibilityPath, visibility.values);

    const recordIds = new Map<string, string>();
    const recordList: AdmissionAcceptanceRecord[] = [];
    for (const raw of records.values) {
      const record = recordFromRaw(raw);
      recordIds.set(record.acceptance_id, JSON.stringify(record));
      recordList.push(record);
    }
    const eventIds = new Map<string, string>();
    const eventList: AdmissionLifecycleEvent[] = [];
    for (const raw of events.values) {
      const event = eventFromRaw(raw);
      eventIds.set(event.event_id, JSON.stringify(event));
      eventList.push(event);
    }
    const projectionIds = new Map<string, string>();
    const projectionList: AcceptanceProjection[] = [];
    for (const raw of projections.values) {
      const projection = projectionFromRaw(raw);
      projectionIds.set(projection.acceptance_id, JSON.stringify(projection));
      projectionList.push(projection);
    }
    const visibilityIds = new Map<string, string>();
    const visibilityList: AcceptanceVisibility[] = [];
    for (const raw of visibility.values) {
      const entry = visibilityFromRaw(raw);
      visibilityIds.set(entry.visibility_id, JSON.stringify(entry));
      visibilityList.push(entry);
    }

    for (const line of transactions.values) {
      const rawEvents = line.events;
      if (rawEvents !== undefined && !Array.isArray(rawEvents)) {
        throw new Error("admission store commit log contains malformed events");
      }
      for (const rawEvent of rawEvents ?? []) {
        const event = eventFromRaw(rawEvent);
        const serialized = JSON.stringify(event);
        const existing = eventIds.get(event.event_id);
        if (existing === undefined) {
          this.appendRaw(this.eventsPath, event);
          eventIds.set(event.event_id, serialized);
          eventList.push(event);
        } else if (existing !== serialized) {
          throw new Error("admission store contains a conflicting lifecycle event");
        }
      }
      if (line.record !== undefined && line.record !== null) {
        const record = recordFromRaw(line.record);
        const serialized = JSON.stringify(record);
        const existing = recordIds.get(record.acceptance_id);
        if (existing === undefined) {
          this.appendRaw(this.recordsPath, record);
          recordIds.set(record.acceptance_id, serialized);
          recordList.push(record);
        } else if (existing !== serialized) {
          throw new Error("admission store contains a conflicting acceptance record");
        }
      }
      if (line.projection !== undefined && line.projection !== null) {
        const projection = projectionFromRaw(line.projection);
        const serialized = JSON.stringify(projection);
        const existing = projectionIds.get(projection.acceptance_id);
        if (existing === undefined) {
          this.appendRaw(this.projectionsPath, projection);
          projectionIds.set(projection.acceptance_id, serialized);
          projectionList.push(projection);
        } else if (existing !== serialized) {
          throw new Error("admission store contains a conflicting identity projection");
        }
      }
      const transactionVisibility: unknown[] = [];
      if (line.visibility !== undefined && line.visibility !== null) {
        transactionVisibility.push(line.visibility);
      }
      if (line.visibilities !== undefined && line.visibilities !== null) {
        if (!Array.isArray(line.visibilities)) {
          throw new Error("admission store contains a malformed visibility record");
        }
        transactionVisibility.push(...line.visibilities);
      }
      for (const rawVisibility of transactionVisibility) {
        const entry = visibilityFromRaw(rawVisibility);
        const serialized = JSON.stringify(entry);
        const existing = visibilityIds.get(entry.visibility_id);
        if (existing === undefined) {
          this.appendRaw(this.visibilityPath, entry);
          visibilityIds.set(entry.visibility_id, serialized);
          visibilityList.push(entry);
        } else if (existing !== serialized) {
          throw new Error("admission store contains a conflicting visibility record");
        }
      }
    }
    this.recordsCache = recordList;
    this.eventsCache = eventList;
    this.projectionsCache = projectionList;
    this.visibilityCache = visibilityList;
  }

  private ensureRecovered(): void {
    if (this.recovered) return;
    this.recover();
    this.recovered = true;
  }

  commit(change: AdmissionChange): void {
    this.ensureRecovered();
    const events = (change.events ?? []).map(copyEvent);
    const record = change.record === undefined ? undefined : copyRecord(change.record);
    const projection = change.projection === undefined ? undefined : copyProjection(change.projection);
    const visibilityEntries = [
      ...(change.visibility === undefined ? [] : [copyVisibility(change.visibility)]),
      ...(change.visibilities ?? []).map(copyVisibility),
    ];
    if (
      events.length === 0 &&
      record === undefined &&
      projection === undefined &&
      visibilityEntries.length === 0
    ) {
      return;
    }
    const transaction: Record<string, unknown> = {
      transaction_id: `transaction:${randomUUID()}`,
      events: [...events],
    };
    if (record !== undefined) transaction.record = record;
    if (projection !== undefined) transaction.projection = projection;
    if (visibilityEntries.length === 1) transaction.visibility = visibilityEntries[0];
    if (visibilityEntries.length > 1) transaction.visibilities = visibilityEntries;
    try {
      this.appendGuarded(this.transactionsPath, transaction, "transaction");
      for (const event of events) {
        this.appendGuarded(this.eventsPath, event, "event");
      }
      if (record !== undefined) {
        this.appendGuarded(this.recordsPath, record, "record");
      }
      if (projection !== undefined) {
        this.appendGuarded(this.projectionsPath, projection, "projection");
      }
      for (const visibility of visibilityEntries) {
        this.appendGuarded(this.visibilityPath, visibility, "visibility");
      }
      for (const event of events) this.eventsCache?.push(event);
      if (record !== undefined) this.recordsCache?.push(record);
      if (projection !== undefined) this.projectionsCache?.push(projection);
      for (const visibility of visibilityEntries) this.visibilityCache?.push(visibility);
    } catch (error) {
      // The intent log may already be durable. The next operation replays it.
      this.recovered = false;
      this.recordsCache = null;
      this.eventsCache = null;
      this.projectionsCache = null;
      this.visibilityCache = null;
      throw error;
    }
  }

  listRecords(): readonly AdmissionAcceptanceRecord[] {
    this.ensureRecovered();
    return [...(this.recordsCache ?? [])];
  }

  listEvents(): readonly AdmissionLifecycleEvent[] {
    this.ensureRecovered();
    return [...(this.eventsCache ?? [])];
  }

  listProjections(): readonly AcceptanceProjection[] {
    this.ensureRecovered();
    return (this.projectionsCache ?? []).map(copyProjection);
  }

  listVisibility(): readonly AcceptanceVisibility[] {
    this.ensureRecovered();
    return (this.visibilityCache ?? []).map(copyVisibility);
  }
}

/** In-memory store for tests and embedding. */
export class MemoryAdmissionStore implements AdmissionStore {
  private readonly records: AdmissionAcceptanceRecord[] = [];
  private readonly events: AdmissionLifecycleEvent[] = [];
  private readonly projections: AcceptanceProjection[] = [];
  private readonly visibility: AcceptanceVisibility[] = [];

  commit(change: AdmissionChange): void {
    const events = (change.events ?? []).map(copyEvent);
    const record = change.record === undefined ? undefined : copyRecord(change.record);
    const projection = change.projection === undefined ? undefined : copyProjection(change.projection);
    const visibilityEntries = [
      ...(change.visibility === undefined ? [] : [copyVisibility(change.visibility)]),
      ...(change.visibilities ?? []).map(copyVisibility),
    ];
    for (const event of events) this.events.push(event);
    if (record !== undefined) this.records.push(record);
    if (projection !== undefined) this.projections.push(projection);
    for (const visibility of visibilityEntries) this.visibility.push(visibility);
  }

  listRecords(): readonly AdmissionAcceptanceRecord[] {
    return this.records.map(copyRecord);
  }

  listEvents(): readonly AdmissionLifecycleEvent[] {
    return this.events.map(copyEvent);
  }

  listProjections(): readonly AcceptanceProjection[] {
    return this.projections.map(copyProjection);
  }

  listVisibility(): readonly AcceptanceVisibility[] {
    return this.visibility.map(copyVisibility);
  }
}

export function lifecycleStateOf(
  acceptanceId: string,
  events: readonly AdmissionLifecycleEvent[],
): AdmissionLifecycleState {
  let state: AdmissionLifecycleState = "ACTIVE";
  for (const event of events) {
    if (event.acceptance_id === acceptanceId) state = event.new_state;
  }
  return state;
}

export function isTerminalLifecycleState(state: AdmissionLifecycleState): boolean {
  return state === "REVOKED" || state === "EXPIRED";
}

function acceptanceView(
  record: AdmissionAcceptanceRecord,
  events: readonly AdmissionLifecycleEvent[],
  projection: AcceptanceProjection | undefined,
): AcceptanceView {
  const base = {
    ...copyRecord(record),
    lifecycle_state: lifecycleStateOf(record.acceptance_id, events),
  };
  if (projection === undefined || projection.identity_basis === ADMISSION_SELF_ASSERTED_BASIS) {
    return { ...base, identity_basis: ADMISSION_SELF_ASSERTED_BASIS };
  }
  return {
    ...base,
    identity_basis: ADMISSION_RESOLVED_BASIS,
    ...(projection.identity_publication_url === undefined
      ? {}
      : { identity_publication_url: projection.identity_publication_url }),
    ...(projection.identity_publication_digest === undefined
      ? {}
      : { identity_publication_digest: projection.identity_publication_digest }),
    ...(projection.identity_resolved_at === undefined
      ? {}
      : { identity_resolved_at: projection.identity_resolved_at }),
  };
}

function projectionMapOf(store: AdmissionStore): ReadonlyMap<string, AcceptanceProjection> {
  const map = new Map<string, AcceptanceProjection>();
  for (const projection of store.listProjections?.() ?? []) map.set(projection.acceptance_id, projection);
  return map;
}

/** Read-only operator/discovery view: the exact record plus derived state and identity basis. */
export function acceptanceViews(store: AdmissionStore): readonly AcceptanceView[] {
  const events = store.listEvents();
  const projections = projectionMapOf(store);
  return store
    .listRecords()
    .map((record) => acceptanceView(record, events, projections.get(record.acceptance_id)));
}

/**
 * Bounded discovery projection: newest `limit` records (newest first) plus the
 * total stored count. Callers use the total to report truncation honestly.
 */
export function acceptancePage(
  store: AdmissionStore,
  limit: number = DISCOVERY_ACCEPTANCE_LIMIT,
): AcceptancePage {
  const boundedLimit = Number.isFinite(limit)
    ? Math.max(0, Math.min(Math.floor(limit), DISCOVERY_ACCEPTANCE_LIMIT))
    : DISCOVERY_ACCEPTANCE_LIMIT;
  const events = store.listEvents();
  const projections = projectionMapOf(store);
  const records = store.listRecords();
  const selected = boundedLimit === 0 ? [] : records.slice(Math.max(0, records.length - boundedLimit));
  return {
    total: records.length,
    limit: boundedLimit,
    acceptances: [...selected]
      .reverse()
      .map((record) => acceptanceView(record, events, projections.get(record.acceptance_id))),
  };
}

export interface RegistrationRequest {
  readonly participant_id: string;
  readonly identity_version_id: string;
  readonly profileHashRef: string;
  readonly nonce: string;
  readonly idempotencyKey: string;
  readonly signature: string;
  readonly participant_record: Record<string, unknown>;
  readonly identity_version_descriptor: Record<string, unknown>;
}

/** Registration v2 (resolved path): no inline records and no operator token. */
export interface ResolvedRegistrationRequest {
  readonly participant_id: string;
  readonly identity_version_id: string;
  readonly nonce: string;
  readonly idempotencyKey: string;
  readonly signature: string;
  /**
   * Optional request metadata, default `unlisted`. Gateway-local: never a
   * field of the §9.1 record and never in the signed v2 statement, so a third
   * party cannot verify it.
   */
  readonly visibility?: AdmissionVisibility;
}

export interface RevokeRequest {
  readonly acceptance_id: string;
  readonly reason: string;
  readonly evidence_refs: readonly string[];
}

export interface AdmissionRefusal {
  readonly ok: false;
  readonly reasons: readonly AdmissionRefusalReason[];
  readonly problems?: readonly string[];
  /** Seconds until a retry can succeed (set for quota refusals). */
  readonly retryAfterSeconds?: number;
}

export interface RegistrationAccepted {
  readonly ok: true;
  readonly record: AdmissionAcceptanceRecord;
}

export type RegistrationOutcome = RegistrationAccepted | AdmissionRefusal;

export interface RevokeAccepted {
  readonly ok: true;
  readonly acceptance_id: string;
  readonly previous_state: AdmissionLifecycleState;
  readonly lifecycle_state: "REVOKED";
  readonly event: AdmissionLifecycleEvent;
}

export type RevokeOutcome = RevokeAccepted | AdmissionRefusal;

function refusal(
  reasons: readonly AdmissionRefusalReason[],
  problems?: readonly string[],
  retryAfterSeconds?: number,
): AdmissionRefusal {
  return {
    ok: false,
    reasons: [...reasons],
    ...(problems === undefined ? {} : { problems: [...problems] }),
    ...(retryAfterSeconds === undefined ? {} : { retryAfterSeconds }),
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
  );
}

function readRequiredString(
  record: Record<string, unknown>,
  key: string,
  maxLength: number,
  problems: string[],
): string | null {
  const value = record[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    problems.push(`"${key}" must be a non-empty string.`);
    return null;
  }
  if (value.length > maxLength) {
    problems.push(`"${key}" must be at most ${String(maxLength)} characters.`);
    return null;
  }
  return value;
}

function rejectUnknownFields(
  record: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  problems: string[],
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      problems.push(`Unknown field "${key.slice(0, 64)}".`);
    }
  }
}

const REGISTRATION_FIELDS = new Set([
  "participant_id",
  "identity_version_id",
  "profileHashRef",
  "nonce",
  "idempotencyKey",
  "signature",
  "participant_record",
  "identity_version_descriptor",
]);

export function parseRegistrationRequest(
  raw: unknown,
):
  | { readonly ok: true; readonly request: RegistrationRequest }
  | { readonly ok: false; readonly problems: readonly string[] } {
  if (!isPlainObject(raw)) {
    return { ok: false, problems: ["Request body must be a JSON object."] };
  }
  const problems: string[] = [];
  rejectUnknownFields(raw, REGISTRATION_FIELDS, problems);
  const participantId = readRequiredString(raw, "participant_id", 512, problems);
  const identityVersionId = readRequiredString(raw, "identity_version_id", 512, problems);
  const profileHashRef = readRequiredString(raw, "profileHashRef", 128, problems);
  const nonce = readRequiredString(raw, "nonce", 128, problems);
  const idempotencyKey = readRequiredString(raw, "idempotencyKey", 128, problems);
  const signature = readRequiredString(raw, "signature", 256, problems);
  const participantRecord = raw.participant_record;
  if (!isPlainObject(participantRecord)) {
    problems.push('"participant_record" must be a UIA ParticipantRecord object.');
  }
  const identityDescriptor = raw.identity_version_descriptor;
  if (!isPlainObject(identityDescriptor)) {
    problems.push('"identity_version_descriptor" must be a UIA IdentityVersionDescriptor object.');
  }
  if (
    problems.length > 0 ||
    participantId === null ||
    identityVersionId === null ||
    profileHashRef === null ||
    nonce === null ||
    idempotencyKey === null ||
    signature === null ||
    !isPlainObject(participantRecord) ||
    !isPlainObject(identityDescriptor)
  ) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    request: {
      participant_id: participantId,
      identity_version_id: identityVersionId,
      profileHashRef,
      nonce,
      idempotencyKey,
      signature,
      participant_record: participantRecord,
      identity_version_descriptor: identityDescriptor,
    },
  };
}

const RESOLVED_REGISTRATION_FIELDS = new Set([
  "participant_id",
  "identity_version_id",
  "nonce",
  "idempotencyKey",
  "signature",
  "visibility",
]);

export function parseResolvedRegistrationRequest(
  raw: unknown,
):
  | { readonly ok: true; readonly request: ResolvedRegistrationRequest }
  | { readonly ok: false; readonly problems: readonly string[] } {
  if (!isPlainObject(raw)) {
    return { ok: false, problems: ["Request body must be a JSON object."] };
  }
  const problems: string[] = [];
  rejectUnknownFields(raw, RESOLVED_REGISTRATION_FIELDS, problems);
  const participantId = readRequiredString(raw, "participant_id", 512, problems);
  const identityVersionId = readRequiredString(raw, "identity_version_id", 512, problems);
  const nonce = readRequiredString(raw, "nonce", 128, problems);
  const idempotencyKey = readRequiredString(raw, "idempotencyKey", 128, problems);
  const signature = readRequiredString(raw, "signature", 256, problems);
  let visibility: AdmissionVisibility = ADMISSION_DEFAULT_VISIBILITY;
  if (raw.visibility !== undefined) {
    if (
      raw.visibility === ADMISSION_VISIBILITY_VALUES[0] ||
      raw.visibility === ADMISSION_VISIBILITY_VALUES[1]
    ) {
      visibility = raw.visibility;
    } else {
      problems.push('"visibility" must be "public" or "unlisted".');
    }
  }
  if (
    problems.length > 0 ||
    participantId === null ||
    identityVersionId === null ||
    nonce === null ||
    idempotencyKey === null ||
    signature === null
  ) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    request: {
      participant_id: participantId,
      identity_version_id: identityVersionId,
      nonce,
      idempotencyKey,
      signature,
      visibility,
    },
  };
}

/**
 * Canonical bytes the participant signs for registration v2 (RFC 8785 JCS):
 * `{type:"agent-federation:registration:v2", participant_id,
 * identity_version_id, nonce, idempotencyKey, descriptor_hash}`.
 */
export function resolvedRegistrationSigningPayload(
  request: ResolvedRegistrationRequest,
  descriptorHash: string,
): Uint8Array {
  return canonicalizeToBytes({
    type: REGISTRATION_V2_SIGNATURE_TYPE,
    participant_id: request.participant_id,
    identity_version_id: request.identity_version_id,
    nonce: request.nonce,
    idempotencyKey: request.idempotencyKey,
    descriptor_hash: descriptorHash,
  });
}

/**
 * Canonical bytes the participant signs (RFC 8785 JCS via src/canonical.ts).
 * The statement binds the request fields, both presented UIA records and the
 * UIA §7.1 descriptor hash (computed by the pinned UIA library).
 */
export function registrationSigningPayload(request: RegistrationRequest, descriptorHash: string): Uint8Array {
  return canonicalizeToBytes({
    type: REGISTRATION_SIGNATURE_TYPE,
    participant_id: request.participant_id,
    identity_version_id: request.identity_version_id,
    profileHashRef: request.profileHashRef,
    nonce: request.nonce,
    idempotencyKey: request.idempotencyKey,
    participant_record: request.participant_record,
    identity_version_descriptor: request.identity_version_descriptor,
    descriptor_hash: descriptorHash,
  });
}

const REVOKE_FIELDS = new Set(["acceptance_id", "reason", "evidence_refs"]);

export function parseRevokeRequest(
  raw: unknown,
):
  | { readonly ok: true; readonly request: RevokeRequest }
  | { readonly ok: false; readonly problems: readonly string[] } {
  if (!isPlainObject(raw)) {
    return { ok: false, problems: ["Revoke body must be a JSON object."] };
  }
  const problems: string[] = [];
  rejectUnknownFields(raw, REVOKE_FIELDS, problems);
  const acceptanceId = readRequiredString(raw, "acceptance_id", 512, problems);
  const reason = readRequiredString(raw, "reason", 1024, problems);
  const evidenceRaw = raw.evidence_refs;
  const evidenceRefs: string[] = [];
  if (evidenceRaw !== undefined) {
    if (!Array.isArray(evidenceRaw)) {
      problems.push('"evidence_refs" must be an array of strings.');
    } else if (evidenceRaw.length > 32) {
      problems.push('"evidence_refs" must contain at most 32 references.');
    } else {
      for (let index = 0; index < evidenceRaw.length; index += 1) {
        const item = evidenceRaw[index];
        if (typeof item !== "string" || item.trim().length === 0 || item.length > 512) {
          problems.push(
            `"evidence_refs[${String(index)}]" must be a non-empty string of at most 512 characters.`,
          );
          break;
        }
        evidenceRefs.push(item);
      }
    }
  }
  if (problems.length > 0 || acceptanceId === null || reason === null) {
    return { ok: false, problems };
  }
  return { ok: true, request: { acceptance_id: acceptanceId, reason, evidence_refs: evidenceRefs } };
}

function registrationFingerprint(request: RegistrationRequest): string {
  const canonical = canonicalizeToString({
    type: REGISTRATION_SIGNATURE_TYPE,
    participant_id: request.participant_id,
    identity_version_id: request.identity_version_id,
    profileHashRef: request.profileHashRef,
    nonce: request.nonce,
    idempotencyKey: request.idempotencyKey,
    signature: request.signature,
    participant_record: request.participant_record,
    identity_version_descriptor: request.identity_version_descriptor,
  });
  return `sha256:${createHash("sha256").update(canonical).digest("hex")}`;
}

function resolvedRegistrationFingerprint(request: ResolvedRegistrationRequest): string {
  const canonical = canonicalizeToString({
    type: REGISTRATION_V2_SIGNATURE_TYPE,
    participant_id: request.participant_id,
    identity_version_id: request.identity_version_id,
    nonce: request.nonce,
    idempotencyKey: request.idempotencyKey,
    signature: request.signature,
    // Local idempotency binds the request's effective visibility too; this is
    // a request fingerprint, NOT the signed v2 statement.
    visibility: request.visibility ?? ADMISSION_DEFAULT_VISIBILITY,
  });
  return `sha256:${createHash("sha256").update(canonical).digest("hex")}`;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function base64UrlDecode(value: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(value)) return null;
  const normalized = value.replace(/=+$/u, "");
  const padded = normalized.replace(/-/g, "+").replace(/_/g, "/");
  const withPadding = padded + "=".repeat((4 - (padded.length % 4)) % 4);
  try {
    return new Uint8Array(Buffer.from(withPadding, "base64"));
  } catch {
    return null;
  }
}

function parseEd25519PublicKey(value: string): KeyObject | null {
  try {
    if (value.startsWith("-----BEGIN PUBLIC KEY-----")) {
      const key = createPublicKey(value);
      return key.asymmetricKeyType === "ed25519" ? key : null;
    }
    let raw: Uint8Array | null = null;
    if (/^[0-9a-fA-F]{64}$/.test(value)) {
      raw = new Uint8Array(Buffer.from(value, "hex"));
    } else if (/^[A-Za-z0-9_-]{43}$/.test(value)) {
      raw = base64UrlDecode(value);
    } else if (/^[A-Za-z0-9+/]{43}=?$/.test(value)) {
      raw = new Uint8Array(Buffer.from(value, "base64"));
    }
    if (raw === null || raw.length !== 32) return null;
    const key = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(raw)]),
      format: "der",
      type: "spki",
    });
    return key.asymmetricKeyType === "ed25519" ? key : null;
  } catch {
    return null;
  }
}

function decodeSignature(value: string): Uint8Array | null {
  const bytes = base64UrlDecode(value);
  return bytes !== null && bytes.length === 64 ? bytes : null;
}

function descriptorVerificationKeys(descriptor: Record<string, unknown>, now: number): KeyObject[] {
  const credentials = Array.isArray(descriptor.public_credentials) ? descriptor.public_credentials : [];
  const keys: KeyObject[] = [];
  for (const raw of credentials) {
    if (!isPlainObject(raw)) continue;
    if (typeof raw.algorithm_family !== "string" || raw.algorithm_family.toLowerCase() !== "ed25519") {
      continue;
    }
    const usage = Array.isArray(raw.usage) ? raw.usage : [];
    if (!usage.includes("AUTHENTICATION") && !usage.includes("SIGNING")) continue;
    const notBefore = raw.not_before;
    const notAfter = raw.not_after;
    if (typeof notBefore !== "number" || notBefore > now) continue;
    if (notAfter !== undefined && (typeof notAfter !== "number" || now > notAfter)) continue;
    if (typeof raw.public_key_canonical !== "string") continue;
    const key = parseEd25519PublicKey(raw.public_key_canonical);
    if (key !== null) keys.push(key);
  }
  return keys;
}

/**
 * Verifies a v2 registration signature over the supplied signing payload using
 * the descriptor's active ed25519 AUTHENTICATION/SIGNING credentials. Exported
 * for the read-only join validator (Issue #147), so both paths share the exact
 * same key selection, signature decoding and verification boundary.
 */
export function verifyRegistrationSignature(
  descriptor: Record<string, unknown>,
  payload: Uint8Array,
  signatureText: string,
  now: number,
): "ok" | "no_verification_key" | "signature_invalid" {
  const keys = descriptorVerificationKeys(descriptor, now);
  if (keys.length === 0) return "no_verification_key";
  const signature = decodeSignature(signatureText);
  if (signature === null) return "signature_invalid";
  for (const key of keys) {
    try {
      if (cryptoVerify(null, Buffer.from(payload), key, Buffer.from(signature))) return "ok";
    } catch {
      // Try the next declared key; a malformed key does not prove anything.
    }
  }
  return "signature_invalid";
}

/**
 * True when the supplied public-key text matches an active ed25519
 * AUTHENTICATION/SIGNING credential in the descriptor at `now`. Only public
 * encodings are parsed (SPKI PEM, raw base64url/base64/64-hex); private key
 * material never matches and is never echoed.
 */
export function descriptorHasActiveEd25519PublicKey(
  descriptor: Record<string, unknown>,
  publicKeyText: string,
  now: number,
): boolean {
  const keys = descriptorVerificationKeys(descriptor, now);
  if (keys.length === 0) return false;
  const candidate = parseEd25519PublicKey(publicKeyText);
  if (candidate === null) return false;
  let candidateDer: Buffer;
  try {
    candidateDer = candidate.export({ format: "der", type: "spki" }) as Buffer;
  } catch {
    return false;
  }
  for (const key of keys) {
    try {
      const keyDer = key.export({ format: "der", type: "spki" }) as Buffer;
      if (keyDer.equals(candidateDer)) return true;
    } catch {
      // A malformed descriptor key does not match anything.
    }
  }
  return false;
}

const ADMISSION_LIFECYCLE_POLICY = {
  allowsTransition: (input: unknown): boolean => {
    const { previousState, event } = input as {
      readonly previousState?: unknown;
      readonly event?: { readonly new_state?: unknown };
    };
    const next = event?.new_state;
    if (next !== "REVOKED" && next !== "EXPIRED") return false;
    return previousState === "ACTIVE" || previousState === "SUSPENDED" || previousState === "REINSTATED";
  },
};

export type AdmissionProfileFetcher = (homeDomain: string) => Promise<ProfileFetchResult>;
export type AdmissionIdentityPublicationFetcher = (homeDomain: string) => Promise<IdentityFetchResult>;

interface ResolvedIdentity {
  readonly participant_id: string;
  readonly publication_url: string;
  readonly publication_digest: string;
  readonly descriptor_hash: string;
  readonly participant: Record<string, unknown>;
  readonly descriptor: Record<string, unknown>;
}

interface PositiveIdentityCacheEntry extends ResolvedIdentity {
  readonly participant_key: string;
  readonly expires_at: number;
}

interface NegativeIdentityCacheEntry {
  readonly reason: AdmissionRefusalReason;
  readonly expires_at: number;
}

export type IdentityResolutionStage = "fetch" | "publication" | "binding";

export interface IdentityResolutionFailure {
  readonly stage: IdentityResolutionStage;
  /** Precise internal reason for operator logs (never returned for collapsed fetch failures). */
  readonly reason: string;
  /** Closed client-facing refusal reason. */
  readonly reported: AdmissionRefusalReason;
}

export interface AdmissionRegistryOptions {
  readonly store: AdmissionStore;
  readonly uia?: UiaModule;
  readonly uiaProvider?: () => Promise<UiaModule>;
  readonly now?: () => number;
  readonly fetchProfile?: AdmissionProfileFetcher;
  /** Publication fetch injection for tests (never needed in production). */
  readonly fetchIdentityPublication?: AdmissionIdentityPublicationFetcher;
  readonly acceptingDomain?: string;
  readonly onInternalError?: (error: unknown) => void;
  /** Operator-only observer for precise identity resolution failure reasons. */
  readonly onIdentityResolutionFailure?: (failure: IdentityResolutionFailure) => void;
  /** Maximum retained positive identity cache entries (default 1024). */
  readonly maxIdentityPositiveCacheEntries?: number;
  /** Maximum retained negative identity cache entries (default 1024). */
  readonly maxIdentityNegativeCacheEntries?: number;
  /** Maximum challenge entries retained in memory (default MAX_OUTSTANDING_CHALLENGES). */
  readonly maxOutstandingChallenges?: number;
  /**
   * Operator bearer token for the Slice 1 registration valve. When omitted or
   * empty, POST /federation/register is disabled (`registration_disabled`).
   */
  readonly operatorToken?: string;
  /** Maximum stored acceptance records before new registrations are refused. */
  readonly maxAcceptanceRecords?: number;
  /**
   * Admission request-budget configuration (Issue #161). The registry uses
   * `perParticipant` for the v2 verified-registration quota; defaults are the
   * decided initial policy. Invalid configuration throws (fail closed).
   */
  readonly admissionBudget?: AdmissionBudgetInput;
}

interface NonceState {
  readonly expiresAt: number;
  status: "issued" | "in-flight" | "consumed";
}

interface PendingIdempotency {
  readonly fingerprint: string;
  readonly promise: Promise<RegistrationOutcome>;
}

interface DoneIdempotency {
  readonly fingerprint: string;
  readonly outcome: RegistrationOutcome;
}

type IdempotencyEntry = PendingIdempotency | DoneIdempotency;

/** In-process admission state machine (nonces, idempotency, verification, lifecycle). */
export class AdmissionRegistry {
  private readonly store: AdmissionStore;
  private readonly uia: UiaModule | undefined;
  private readonly uiaProvider: (() => Promise<UiaModule>) | undefined;
  private readonly now: () => number;
  private readonly fetchProfile: AdmissionProfileFetcher;
  private readonly fetchIdentityPublication: AdmissionIdentityPublicationFetcher;
  private readonly acceptingDomain: string;
  private readonly onInternalError: ((error: unknown) => void) | undefined;
  private readonly onIdentityResolutionFailure: ((failure: IdentityResolutionFailure) => void) | undefined;
  private readonly maxOutstandingChallenges: number;
  private readonly maxAcceptanceRecords: number;
  private readonly maxIdentityPositiveCacheEntries: number;
  private readonly maxIdentityNegativeCacheEntries: number;
  private readonly operatorToken: string | undefined;
  private readonly participantQuota: JoinRateLimiter;
  private readonly nonces = new Map<string, NonceState>();
  private readonly idempotency = new Map<string, IdempotencyEntry>();
  private readonly identityPositiveByKey = new Map<string, PositiveIdentityCacheEntry>();
  private readonly identityLatestKeyByParticipant = new Map<string, string>();
  private readonly identityNegativeByDomain = new Map<string, NegativeIdentityCacheEntry>();
  private commitTail: Promise<void> = Promise.resolve();

  constructor(options: AdmissionRegistryOptions) {
    this.store = options.store;
    this.uia = options.uia;
    this.uiaProvider = options.uiaProvider;
    this.now = options.now ?? Date.now;
    this.fetchProfile = options.fetchProfile ?? ((homeDomain: string) => fetchParticipantProfile(homeDomain));
    this.fetchIdentityPublication =
      options.fetchIdentityPublication ?? ((homeDomain: string) => fetchIdentityPublication(homeDomain));
    this.acceptingDomain = options.acceptingDomain ?? GATEWAY_DOMAIN;
    this.onInternalError = options.onInternalError;
    this.onIdentityResolutionFailure = options.onIdentityResolutionFailure;
    const requestedMax = options.maxOutstandingChallenges ?? MAX_OUTSTANDING_CHALLENGES;
    this.maxOutstandingChallenges = Number.isFinite(requestedMax)
      ? Math.max(1, Math.floor(requestedMax))
      : MAX_OUTSTANDING_CHALLENGES;
    const requestedRecordMax = options.maxAcceptanceRecords ?? MAX_ACCEPTANCE_RECORDS;
    this.maxAcceptanceRecords = Number.isFinite(requestedRecordMax)
      ? Math.max(1, Math.floor(requestedRecordMax))
      : MAX_ACCEPTANCE_RECORDS;
    const requestedPositiveCacheMax =
      options.maxIdentityPositiveCacheEntries ?? MAX_IDENTITY_POSITIVE_CACHE_ENTRIES;
    this.maxIdentityPositiveCacheEntries = Number.isFinite(requestedPositiveCacheMax)
      ? Math.max(1, Math.floor(requestedPositiveCacheMax))
      : MAX_IDENTITY_POSITIVE_CACHE_ENTRIES;
    const requestedNegativeCacheMax =
      options.maxIdentityNegativeCacheEntries ?? MAX_IDENTITY_NEGATIVE_CACHE_ENTRIES;
    this.maxIdentityNegativeCacheEntries = Number.isFinite(requestedNegativeCacheMax)
      ? Math.max(1, Math.floor(requestedNegativeCacheMax))
      : MAX_IDENTITY_NEGATIVE_CACHE_ENTRIES;
    this.operatorToken =
      options.operatorToken !== undefined && options.operatorToken.trim().length > 0
        ? options.operatorToken
        : undefined;
    const admissionBudget = resolveAdmissionBudgetConfig(options.admissionBudget);
    this.participantQuota = createFixedWindowRateLimiter({
      capacity: admissionBudget.perParticipant.limit,
      windowMs: admissionBudget.perParticipant.windowSeconds * 1000,
      maxSources: ADMISSION_BUDGET_MAX_KEYS,
      keyMaxLength: 512,
      now: this.now,
    });
  }

  /** Gate for the public registration surface; returns null when authorized. */
  registrationGate(authorizationHeader: string | null | undefined): AdmissionRefusal | null {
    if (this.operatorToken === undefined) return refusal(["registration_disabled"]);
    if (typeof authorizationHeader !== "string") return refusal(["registration_unauthorized"]);
    const match = /^Bearer ([^\s]+)$/i.exec(authorizationHeader.trim());
    if (match === null) return refusal(["registration_unauthorized"]);
    const provided = match[1] ?? "";
    const expectedDigest = createHash("sha256").update(this.operatorToken, "utf8").digest();
    const providedDigest = createHash("sha256").update(provided, "utf8").digest();
    if (!timingSafeEqual(expectedDigest, providedDigest)) {
      return refusal(["registration_unauthorized"]);
    }
    return null;
  }

  private asCommitLock<T>(operation: () => T | Promise<T>): Promise<T> {
    const previous = this.commitTail;
    let release!: () => void;
    this.commitTail = new Promise<void>((resolve) => {
      release = resolve;
    });
    return (async () => {
      await previous;
      try {
        return await operation();
      } finally {
        release();
      }
    })();
  }

  private async uiaModule(): Promise<UiaModule> {
    if (this.uia !== undefined) return this.uia;
    if (this.uiaProvider !== undefined) return this.uiaProvider();
    throw new Error("admission registry has no UIA provider");
  }

  private pruneNonces(now: number): void {
    for (const [nonce, state] of this.nonces) {
      if (state.expiresAt <= now) this.nonces.delete(nonce);
    }
  }

  private pruneIdempotency(): void {
    if (this.idempotency.size < MAX_IDEMPOTENCY_ENTRIES) return;
    for (const [key, entry] of this.idempotency) {
      if (this.idempotency.size < MAX_IDEMPOTENCY_ENTRIES) break;
      if ("outcome" in entry) this.idempotency.delete(key);
    }
  }

  issueChallenge(): ChallengeOutcome {
    const now = this.now();
    // Expired entries of every state are reclaimed first.
    this.pruneNonces(now);
    // Reclaim completed (consumed) entries when the map is full; a replay of a
    // dropped consumed nonce is still refused (as unknown), so this is safe.
    if (this.nonces.size >= this.maxOutstandingChallenges) {
      for (const [nonce, state] of this.nonces) {
        if (this.nonces.size < this.maxOutstandingChallenges) break;
        if (state.status === "consumed") this.nonces.delete(nonce);
      }
    }
    // Unused issued challenges may be invalidated to stay within the bound.
    if (this.nonces.size >= this.maxOutstandingChallenges) {
      for (const [nonce, state] of this.nonces) {
        if (this.nonces.size < this.maxOutstandingChallenges) break;
        if (state.status === "issued") this.nonces.delete(nonce);
      }
    }
    // All remaining capacity is genuinely in-flight: fail closed rather than
    // exceeding the configured bound.
    if (this.nonces.size >= this.maxOutstandingChallenges) {
      return refusal(["challenge_capacity_exhausted"]);
    }
    let nonce = randomBytes(NONCE_BYTES).toString("base64url");
    while (this.nonces.has(nonce)) {
      nonce = randomBytes(NONCE_BYTES).toString("base64url");
    }
    const expiresAt = now + NONCE_TTL_MS;
    this.nonces.set(nonce, { expiresAt, status: "issued" });
    return { ok: true, nonce, expiresAt };
  }

  /** Current retained challenge entries (expired entries pruned first). */
  outstandingChallengeCount(): number {
    this.pruneNonces(this.now());
    return this.nonces.size;
  }

  /** Current retained identity cache entries (expired entries swept first). */
  identityCacheCounts(): { readonly positive: number; readonly negative: number } {
    this.pruneIdentityCaches(this.now());
    return {
      positive: this.identityPositiveByKey.size,
      negative: this.identityNegativeByDomain.size,
    };
  }

  listAcceptances(): readonly AcceptanceView[] {
    return acceptanceViews(this.store);
  }

  private applyLifecycleTransition(
    uia: UiaModule,
    record: AdmissionAcceptanceRecord,
    previousState: AdmissionLifecycleState,
    event: AdmissionLifecycleEvent,
  ):
    | { readonly ok: true; readonly event: AdmissionLifecycleEvent }
    | { readonly ok: false; readonly reason: AdmissionRefusalReason } {
    let validated: ReturnType<UiaModule["createLocalAcceptanceLifecycleEvent"]>;
    try {
      validated = uia.createLocalAcceptanceLifecycleEvent(event);
    } catch {
      return { ok: false, reason: "lifecycle_transition_rejected" };
    }
    if (!validated.ok || !isPlainObject(validated.value)) {
      return { ok: false, reason: "lifecycle_transition_rejected" };
    }
    const validatedEvent = copyEvent(validated.value as unknown as AdmissionLifecycleEvent);
    let result: ReturnType<UiaModule["applyLifecycle"]>;
    try {
      result = uia.applyLifecycle(
        record,
        validatedEvent,
        previousState,
        { basis: "DECIDED_AT", declared: {}, trust: {} },
        ADMISSION_LIFECYCLE_POLICY,
      );
    } catch {
      return { ok: false, reason: "lifecycle_transition_rejected" };
    }
    if (!result.ok) return { ok: false, reason: "lifecycle_transition_rejected" };
    const transition = isPlainObject(result.value) ? result.value : null;
    if (transition === null || transition.status !== "TRANSITIONED") {
      return { ok: false, reason: "lifecycle_transition_rejected" };
    }
    return { ok: true, event: validatedEvent };
  }

  private reportIdentityResolutionFailure(
    stage: IdentityResolutionStage,
    reason: string,
    reported: AdmissionRefusalReason,
  ): void {
    try {
      this.onIdentityResolutionFailure?.({ stage, reason, reported });
    } catch {
      // A logging sink failure must never change the refusal.
    }
  }

  private removePositiveIdentityEntry(key: string): void {
    const entry = this.identityPositiveByKey.get(key);
    if (entry === undefined) return;
    this.identityPositiveByKey.delete(key);
    if (this.identityLatestKeyByParticipant.get(entry.participant_id) === key) {
      this.identityLatestKeyByParticipant.delete(entry.participant_id);
    }
  }

  /**
   * Reclaim every expired identity cache entry, including entries whose keys
   * are never revisited again, so TTLs are enforced independently of access.
   */
  private pruneIdentityCaches(now: number): void {
    for (const [key, entry] of this.identityPositiveByKey) {
      if (entry.expires_at <= now) this.removePositiveIdentityEntry(key);
    }
    for (const [domain, entry] of this.identityNegativeByDomain) {
      if (entry.expires_at <= now) this.identityNegativeByDomain.delete(domain);
    }
  }

  private setPositiveIdentityCache(participantId: string, resolved: ResolvedIdentity, now: number): void {
    this.pruneIdentityCaches(now);
    const cacheKey = `${participantId}\u0000${resolved.publication_digest}`;
    const previousKey = this.identityLatestKeyByParticipant.get(participantId);
    if (previousKey !== undefined) this.removePositiveIdentityEntry(previousKey);
    if (this.identityPositiveByKey.has(cacheKey)) this.removePositiveIdentityEntry(cacheKey);
    while (this.identityPositiveByKey.size >= this.maxIdentityPositiveCacheEntries) {
      const oldest = this.identityPositiveByKey.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.removePositiveIdentityEntry(oldest);
    }
    this.identityPositiveByKey.set(cacheKey, {
      ...resolved,
      participant_key: cacheKey,
      expires_at: now + IDENTITY_POSITIVE_CACHE_TTL_MS,
    });
    this.identityLatestKeyByParticipant.set(participantId, cacheKey);
  }

  private cacheNegativeIdentity(domain: string, reason: AdmissionRefusalReason, now: number): void {
    this.pruneIdentityCaches(now);
    this.identityNegativeByDomain.delete(domain);
    while (this.identityNegativeByDomain.size >= this.maxIdentityNegativeCacheEntries) {
      const oldest = this.identityNegativeByDomain.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.identityNegativeByDomain.delete(oldest);
    }
    this.identityNegativeByDomain.set(domain, {
      reason,
      expires_at: now + IDENTITY_NEGATIVE_CACHE_TTL_MS,
    });
  }

  private resolveIdentity(
    participantId: string,
    identityVersionId: string,
    uia: UiaModule,
  ): Promise<
    | { readonly ok: true; readonly resolved: ResolvedIdentity }
    | { readonly ok: false; readonly reason: AdmissionRefusalReason }
  > {
    return this.resolveIdentityUncachedEntries(participantId, identityVersionId, uia);
  }

  private async resolveIdentityUncachedEntries(
    participantId: string,
    identityVersionId: string,
    uia: UiaModule,
  ): Promise<
    | { readonly ok: true; readonly resolved: ResolvedIdentity }
    | { readonly ok: false; readonly reason: AdmissionRefusalReason }
  > {
    const startedAt = this.now();
    const derived = deriveIdentityHomeDomain(participantId);
    if (!derived.ok) return { ok: false, reason: derived.reason };
    const homeDomain = derived.homeDomain;
    this.pruneIdentityCaches(startedAt);

    // Positive cache: keyed by participant_id + publication digest. The latest
    // entry per participant is looked up by its pair key; a stale entry is
    // dropped and never reused beyond 300 s.
    const latestKey = this.identityLatestKeyByParticipant.get(participantId);
    const cachedEntry = latestKey === undefined ? undefined : this.identityPositiveByKey.get(latestKey);
    if (cachedEntry !== undefined) {
      if (cachedEntry.expires_at > startedAt) {
        const binding = checkIdentityBinding({
          homeDomain,
          participantId,
          identityVersionId,
          participant: cachedEntry.participant,
          descriptor: cachedEntry.descriptor,
        });
        if (!binding.ok) {
          this.reportIdentityResolutionFailure("binding", binding.reason, binding.reason);
          return { ok: false, reason: binding.reason };
        }
        return { ok: true, resolved: cachedEntry };
      }
      this.removePositiveIdentityEntry(latestKey as string);
    }

    // Negative cache: 60 s, keyed by domain. It stores the collapsed
    // client-facing reason; an unreachable domain and an unknown participant
    // both surface as identity_fetch_failed (no oracle).
    const negative = this.identityNegativeByDomain.get(homeDomain);
    if (negative !== undefined) {
      if (negative.expires_at > startedAt) return { ok: false, reason: negative.reason };
      this.identityNegativeByDomain.delete(homeDomain);
    }

    const fetched: IdentityFetchResult = await this.fetchIdentityPublication(homeDomain);
    // The TTL clock starts once the fetch has completed, not when it began.
    const completedAt = this.now();
    this.pruneIdentityCaches(completedAt);
    if (!fetched.ok) {
      // Collapse every identity-resolution transport/classification failure to
      // one client-facing reason and negative-cache entry; keep the precise
      // reason for operator logs only.
      this.reportIdentityResolutionFailure("fetch", fetched.reason, "identity_fetch_failed");
      this.cacheNegativeIdentity(homeDomain, "identity_fetch_failed", completedAt);
      return { ok: false, reason: "identity_fetch_failed" };
    }

    const publicationUrl = homeDomainFromPublicationUrl(fetched.url);
    if (!publicationUrl.ok) {
      this.reportIdentityResolutionFailure("fetch", publicationUrl.reason, "identity_fetch_failed");
      this.cacheNegativeIdentity(homeDomain, "identity_fetch_failed", completedAt);
      return { ok: false, reason: "identity_fetch_failed" };
    }

    const parsed = parseIdentityPublication(fetched.bytes, uia);
    if (!parsed.ok) {
      this.reportIdentityResolutionFailure("publication", parsed.reason, parsed.reason);
      this.cacheNegativeIdentity(homeDomain, parsed.reason, completedAt);
      return { ok: false, reason: parsed.reason };
    }

    // The URL host is the participant's home_domain (binding rule): compare
    // the publication record and the requested participant_id against the
    // host the bytes were actually retrieved from.
    const binding = checkIdentityBinding({
      homeDomain: publicationUrl.homeDomain,
      participantId,
      identityVersionId,
      participant: parsed.participant,
      descriptor: parsed.descriptor,
    });
    if (!binding.ok) {
      this.reportIdentityResolutionFailure("binding", binding.reason, binding.reason);
      // Domain-level mismatches are negative-cached; a version mismatch is a
      // request-specific refusal and must not poison the domain cache.
      if (binding.reason === "identity_domain_mismatch") {
        this.cacheNegativeIdentity(homeDomain, binding.reason, completedAt);
      }
      return { ok: false, reason: binding.reason };
    }

    const resolved: ResolvedIdentity = {
      participant_id: participantId,
      publication_url: publicationUrl.publicationUrl,
      publication_digest: parsed.publicationDigest,
      descriptor_hash: parsed.descriptorHash,
      participant: parsed.participant,
      descriptor: parsed.descriptor,
    };
    this.setPositiveIdentityCache(participantId, resolved, completedAt);
    this.identityNegativeByDomain.delete(homeDomain);
    return { ok: true, resolved };
  }

  private async performResolvedRegistration(
    request: ResolvedRegistrationRequest,
  ): Promise<RegistrationOutcome> {
    const now = this.now();
    const nonceState = this.nonces.get(request.nonce);
    if (nonceState === undefined) return refusal(["nonce_unknown"]);
    if (nonceState.status !== "issued") return refusal(["nonce_replayed"]);
    if (nonceState.expiresAt <= now) {
      this.nonces.delete(request.nonce);
      return refusal(["nonce_expired"]);
    }
    nonceState.status = "in-flight";
    let completed = false;
    const finishRefusal = (
      reason: AdmissionRefusalReason,
      problems?: readonly string[],
      retryAfterSeconds?: number,
    ): AdmissionRefusal => {
      completed = true;
      nonceState.status = "consumed";
      return refusal([reason], problems, retryAfterSeconds);
    };
    try {
      const uia = await this.uiaModule();
      const derived = deriveIdentityHomeDomain(request.participant_id);
      if (!derived.ok) return finishRefusal(derived.reason);
      const resolution = await this.resolveIdentity(request.participant_id, request.identity_version_id, uia);
      if (!resolution.ok) return finishRefusal(resolution.reason);
      const resolved = resolution.resolved;
      const resolvedAt = this.now();

      let payload: Uint8Array;
      try {
        payload = resolvedRegistrationSigningPayload(request, resolved.descriptor_hash);
      } catch {
        return finishRefusal("invalid_request");
      }
      const signatureOutcome = verifyRegistrationSignature(
        resolved.descriptor,
        payload,
        request.signature,
        this.now(),
      );
      if (signatureOutcome === "no_verification_key") {
        return finishRefusal("no_verification_key");
      }
      if (signatureOutcome === "signature_invalid") {
        return finishRefusal("signature_invalid");
      }

      // Issue #161 / #159: charge verified registration attempts after proof
      // of possession and before profile resolution/fetch/commit. Invalid
      // bindings, signatures and forged names never reach this point; post-proof
      // refusals such as profile/hash errors are charged because they consumed
      // fetch/hash work. The quota key is the verified participant_id only.
      const quota = this.participantQuota.take(request.participant_id);
      if (!quota.allowed) {
        return finishRefusal("admission_quota_exceeded", undefined, quota.retryAfterSeconds);
      }

      const profileRefResult = extractIdentityProfileRef(resolved.descriptor);
      if (!profileRefResult.ok) return finishRefusal(profileRefResult.reason);

      const fetchedProfile = await this.fetchProfile(derived.homeDomain);
      if (!fetchedProfile.ok) return finishRefusal(fetchedProfile.reason);
      const canonicalProfile = canonicalProfileFromBytes(fetchedProfile.bytes);
      if (!canonicalProfile.ok) return finishRefusal(canonicalProfile.reason);
      if (canonicalProfile.urn !== profileRefResult.profileHashRef) {
        return finishRefusal("profile_hash_mismatch");
      }

      const decidedAt = this.now();
      const acceptanceId = `acceptance:admission:${randomUUID()}`;
      const proposed: AdmissionAcceptanceRecord = {
        acceptance_id: acceptanceId,
        subject_version_id: request.identity_version_id,
        accepting_domain: this.acceptingDomain,
        context_scope: ADMISSION_CONTEXT_SCOPE,
        grounding_assessments: [],
        decision: "ACCEPTED",
        policy_rule_ref: ADMISSION_POLICY_RULE_REF,
        decided_by_principal: ADMISSION_DECIDED_BY_PRINCIPAL,
        decided_at: decidedAt,
      };
      const validatedRecord = uia.createLocalAcceptanceRecord(proposed);
      if (!validatedRecord.ok || !isPlainObject(validatedRecord.value)) {
        throw new Error("constructed acceptance record failed UIA boundary validation");
      }
      const record = copyRecord(validatedRecord.value as unknown as AdmissionAcceptanceRecord);
      const projection: AcceptanceProjection = {
        acceptance_id: acceptanceId,
        identity_basis: ADMISSION_RESOLVED_BASIS,
        identity_publication_url: resolved.publication_url,
        identity_publication_digest: resolved.publication_digest,
        identity_resolved_at: resolvedAt,
      };
      const visibility: AcceptanceVisibility = {
        visibility_id: `visibility:admission:${randomUUID()}`,
        acceptance_id: acceptanceId,
        participant_id: request.participant_id,
        visibility: request.visibility ?? ADMISSION_DEFAULT_VISIBILITY,
      };

      const committed = await this.asCommitLock(() =>
        this.commitResolvedRegistration(uia, request, record, decidedAt, projection, visibility),
      );
      if (!committed.ok) return finishRefusal(committed.reason);

      completed = true;
      nonceState.status = "consumed";
      return { ok: true, record: committed.record };
    } catch (error) {
      if (!completed) {
        if (nonceState.expiresAt > this.now()) nonceState.status = "issued";
        else this.nonces.delete(request.nonce);
      }
      throw error;
    }
  }

  private async performRegistration(request: RegistrationRequest): Promise<RegistrationOutcome> {
    const now = this.now();
    const nonceState = this.nonces.get(request.nonce);
    if (nonceState === undefined) return refusal(["nonce_unknown"]);
    if (nonceState.status !== "issued") return refusal(["nonce_replayed"]);
    if (nonceState.expiresAt <= now) {
      this.nonces.delete(request.nonce);
      return refusal(["nonce_expired"]);
    }
    nonceState.status = "in-flight";
    let completed = false;
    const finishRefusal = (
      reason: AdmissionRefusalReason,
      problems?: readonly string[],
    ): AdmissionRefusal => {
      completed = true;
      nonceState.status = "consumed";
      return refusal([reason], problems);
    };
    try {
      // Reserve/consume the nonce before the first await so concurrent requests
      // cannot both pass the single-use check.
      const uia = await this.uiaModule();
      const participantResult = uia.validateParticipantRecord(request.participant_record);
      if (!participantResult.ok || !isPlainObject(participantResult.value)) {
        return finishRefusal("participant_record_invalid");
      }
      const descriptorResult = uia.validateIdentityVersionDescriptor(request.identity_version_descriptor);
      if (!descriptorResult.ok || !isPlainObject(descriptorResult.value)) {
        return finishRefusal("identity_descriptor_invalid");
      }
      const participant = participantResult.value;
      const descriptor = descriptorResult.value;
      if (participant.id !== request.participant_id || descriptor.participant_id !== request.participant_id) {
        return finishRefusal("participant_id_mismatch");
      }
      if (descriptor.id !== request.identity_version_id) {
        return finishRefusal("identity_version_id_mismatch");
      }
      const declared = Array.isArray(descriptor.declared_protocols) ? descriptor.declared_protocols : [];
      // The inline request-level profileHashRef remains required by the v1
      // wire shape and is signed/fingerprinted, so its shape is always checked
      // even when descriptor.profile_ref supersedes its value.
      if (!isProfileHashRef(request.profileHashRef)) {
        return finishRefusal("profile_ref_invalid");
      }
      let profileHashRef: string;
      if (descriptor.profile_ref !== undefined) {
        // profile_ref (CORE-001 Rev 0.4.0 §3.2.1) is authoritative when
        // present. The inline request-level profileHashRef stays in the v1
        // signed statement only for wire compatibility (deprecated residue);
        // it is shape-validated above but its value is not consulted.
        const profileRefResult = extractIdentityProfileRef(descriptor);
        if (!profileRefResult.ok) return finishRefusal(profileRefResult.reason);
        profileHashRef = profileRefResult.profileHashRef;
      } else {
        if (!declared.includes(request.profileHashRef)) {
          return finishRefusal("profile_ref_not_declared");
        }
        profileHashRef = request.profileHashRef;
      }
      let descriptorHash: string;
      try {
        descriptorHash = uia.descriptorHash(descriptor);
      } catch {
        return finishRefusal("identity_descriptor_invalid");
      }
      if (typeof descriptorHash !== "string" || descriptorHash.length === 0) {
        return finishRefusal("identity_descriptor_invalid");
      }
      let payload: Uint8Array;
      try {
        payload = registrationSigningPayload(request, descriptorHash);
      } catch {
        return finishRefusal("invalid_request");
      }
      const signatureOutcome = verifyRegistrationSignature(
        descriptor,
        payload,
        request.signature,
        this.now(),
      );
      if (signatureOutcome === "no_verification_key") {
        return finishRefusal("no_verification_key");
      }
      if (signatureOutcome === "signature_invalid") {
        return finishRefusal("signature_invalid");
      }
      if (typeof participant.home_domain !== "string") {
        return finishRefusal("participant_record_invalid");
      }
      const fetched = await this.fetchProfile(participant.home_domain);
      if (!fetched.ok) return finishRefusal(fetched.reason);
      const canonicalProfile = canonicalProfileFromBytes(fetched.bytes);
      if (!canonicalProfile.ok) return finishRefusal(canonicalProfile.reason);
      if (canonicalProfile.urn !== profileHashRef) {
        return finishRefusal("profile_hash_mismatch");
      }

      const decidedAt = this.now();
      const acceptanceId = `acceptance:admission:${randomUUID()}`;
      const proposed: AdmissionAcceptanceRecord = {
        acceptance_id: acceptanceId,
        subject_version_id: request.identity_version_id,
        accepting_domain: this.acceptingDomain,
        context_scope: ADMISSION_CONTEXT_SCOPE,
        grounding_assessments: [],
        decision: "ACCEPTED",
        policy_rule_ref: ADMISSION_POLICY_RULE_REF,
        decided_by_principal: ADMISSION_DECIDED_BY_PRINCIPAL,
        decided_at: decidedAt,
      };
      const validatedRecord = uia.createLocalAcceptanceRecord(proposed);
      if (!validatedRecord.ok || !isPlainObject(validatedRecord.value)) {
        throw new Error("constructed acceptance record failed UIA boundary validation");
      }
      const record = copyRecord(validatedRecord.value as unknown as AdmissionAcceptanceRecord);

      const committed = await this.asCommitLock(() =>
        this.commitRegistration(uia, request.identity_version_id, record, decidedAt),
      );
      if (!committed.ok) return finishRefusal(committed.reason);

      completed = true;
      nonceState.status = "consumed";
      return { ok: true, record };
    } catch (error) {
      if (!completed) {
        if (nonceState.expiresAt > this.now()) nonceState.status = "issued";
        else this.nonces.delete(request.nonce);
      }
      throw error;
    }
  }

  /**
   * S4b opt-out for the v2 resolved path. Re-registering with
   * `visibility: "unlisted"` while an ACTIVE acceptance for the same
   * `subject_version_id` exists appends `visibility: unlisted` metadata for it
   * (and for every other acknowledged record whose participant_id matches)
   * instead of creating a replacement record or emitting a §9.3 lifecycle
   * event. The same hide covers records admitted under older identity
   * versions, which `commitRegistration` would not supersede. Repeating the
   * opt-out once every matching record is effectively unlisted appends
   * nothing.
   */
  private commitResolvedRegistration(
    uia: UiaModule,
    request: ResolvedRegistrationRequest,
    record: AdmissionAcceptanceRecord,
    decidedAt: number,
    projection: AcceptanceProjection,
    visibility: AcceptanceVisibility,
  ):
    | { readonly ok: true; readonly record: AdmissionAcceptanceRecord }
    | { readonly ok: false; readonly reason: AdmissionRefusalReason } {
    const requestedVisibility = request.visibility ?? ADMISSION_DEFAULT_VISIBILITY;
    const existingRecords = this.store.listRecords();
    const existingEvents = this.store.listEvents();
    const projections = projectionMapOf(this.store);
    const visibilityEntries = this.store.listVisibility?.() ?? [];
    const latest = latestVisibilityByAcceptance(visibilityEntries);
    const participantRecords = existingRecords.filter(
      (candidate) =>
        participantIdOfAcceptance(candidate, projections.get(candidate.acceptance_id), latest) ===
        request.participant_id,
    );
    const activeSameVersion = participantRecords.filter(
      (candidate) =>
        candidate.subject_version_id === request.identity_version_id &&
        !isTerminalLifecycleState(lifecycleStateOf(candidate.acceptance_id, existingEvents)),
    );

    const hideEntriesForParticipant = (): AcceptanceVisibility[] => {
      const entries: AcceptanceVisibility[] = [];
      for (const candidate of participantRecords) {
        const current = latest.get(candidate.acceptance_id);
        if (current?.visibility === "unlisted") continue;
        entries.push({
          visibility_id: `visibility:admission:${randomUUID()}`,
          acceptance_id: candidate.acceptance_id,
          participant_id: request.participant_id,
          visibility: "unlisted",
        });
      }
      return entries;
    };

    if (requestedVisibility === "unlisted" && activeSameVersion.length > 0) {
      const hideEntries = hideEntriesForParticipant();
      if (hideEntries.length > 0) {
        this.store.commit({ visibilities: hideEntries });
      }
      return {
        ok: true,
        record: activeSameVersion[activeSameVersion.length - 1] as AdmissionAcceptanceRecord,
      };
    }

    if (existingRecords.length >= this.maxAcceptanceRecords) {
      return { ok: false, reason: "admission_store_full" };
    }
    const extraVisibilities = requestedVisibility === "unlisted" ? hideEntriesForParticipant() : [];
    const committed = this.commitRegistration(
      uia,
      request.identity_version_id,
      record,
      decidedAt,
      projection,
      visibility,
      extraVisibilities,
    );
    if (!committed.ok) return committed;
    return { ok: true, record };
  }

  private commitRegistration(
    uia: UiaModule,
    identityVersionId: string,
    record: AdmissionAcceptanceRecord,
    decidedAt: number,
    projection?: AcceptanceProjection,
    visibility?: AcceptanceVisibility,
    extraVisibilities: readonly AcceptanceVisibility[] = [],
  ): { readonly ok: true } | { readonly ok: false; readonly reason: AdmissionRefusalReason } {
    const acceptanceId = record.acceptance_id;
    const existingRecords = this.store.listRecords();
    if (existingRecords.length >= this.maxAcceptanceRecords) {
      return { ok: false, reason: "admission_store_full" };
    }
    const existingEvents = this.store.listEvents();
    const supersedeEvents: AdmissionLifecycleEvent[] = [];
    for (const previous of existingRecords) {
      if (previous.subject_version_id !== identityVersionId) continue;
      const previousState = lifecycleStateOf(previous.acceptance_id, existingEvents);
      if (isTerminalLifecycleState(previousState)) continue;
      const event: AdmissionLifecycleEvent = {
        event_id: `event:acceptance:admission:${previous.acceptance_id}:superseded-by:${acceptanceId}`,
        acceptance_id: previous.acceptance_id,
        new_state: "REVOKED",
        transition_reason: `superseded_by:${acceptanceId}`,
        evidence_refs: [`acceptance:${acceptanceId}`],
        effective_at: decidedAt,
      };
      const transition = this.applyLifecycleTransition(uia, previous, previousState, event);
      if (!transition.ok) return { ok: false, reason: transition.reason };
      supersedeEvents.push(transition.event);
    }
    this.store.commit({
      events: supersedeEvents,
      record,
      ...(projection === undefined ? {} : { projection }),
      ...(visibility === undefined ? {} : { visibility }),
      ...(extraVisibilities.length === 0 ? {} : { visibilities: extraVisibilities }),
    });
    return { ok: true };
  }

  async register(raw: unknown, authorizationHeader?: string | null): Promise<RegistrationOutcome> {
    // Two request shapes share the endpoint:
    // - v1 inline records: participant_record / identity_version_descriptor /
    //   profileHashRef present, operator token required, basis self_asserted;
    // - v2 resolved: exactly the five request fields, no operator token,
    //   identity publication resolved from the participant's home_domain.
    if (!isPlainObject(raw)) {
      const gate = this.registrationGate(authorizationHeader);
      if (gate !== null) return gate;
      return refusal(["invalid_request"], ["Request body must be a JSON object."]);
    }
    const isInlineV1 =
      "participant_record" in raw || "identity_version_descriptor" in raw || "profileHashRef" in raw;
    let idempotencyKey: string;
    let fingerprint: string;
    let perform: () => Promise<RegistrationOutcome>;
    if (isInlineV1) {
      const gate = this.registrationGate(authorizationHeader);
      if (gate !== null) return gate;
      const parsed = parseRegistrationRequest(raw);
      if (!parsed.ok) return refusal(["invalid_request"], parsed.problems);
      const request = parsed.request;
      try {
        fingerprint = registrationFingerprint(request);
      } catch {
        return refusal(["invalid_request"]);
      }
      idempotencyKey = request.idempotencyKey;
      perform = () => this.performRegistration(request);
    } else {
      const parsed = parseResolvedRegistrationRequest(raw);
      if (!parsed.ok) return refusal(["invalid_request"], parsed.problems);
      const request = parsed.request;
      try {
        fingerprint = resolvedRegistrationFingerprint(request);
      } catch {
        return refusal(["invalid_request"]);
      }
      idempotencyKey = request.idempotencyKey;
      perform = () => this.performResolvedRegistration(request);
    }
    const existing = this.idempotency.get(idempotencyKey);
    if (existing !== undefined) {
      if (existing.fingerprint !== fingerprint) {
        return refusal(["idempotency_conflict"]);
      }
      return "outcome" in existing ? existing.outcome : existing.promise;
    }

    let resolvePending!: (outcome: RegistrationOutcome) => void;
    const pendingPromise = new Promise<RegistrationOutcome>((resolve) => {
      resolvePending = resolve;
    });
    const pendingEntry: PendingIdempotency = { fingerprint, promise: pendingPromise };
    this.idempotency.set(idempotencyKey, pendingEntry);
    this.pruneIdempotency();

    let outcome: RegistrationOutcome;
    try {
      outcome = await perform();
    } catch (error) {
      try {
        this.onInternalError?.(error);
      } catch {
        // A logging sink failure must never leave the pending call unresolved.
      }
      outcome = refusal(["internal_error"]);
    }

    if (!outcome.ok && outcome.reasons.includes("internal_error")) {
      if (this.idempotency.get(idempotencyKey) === pendingEntry) {
        this.idempotency.delete(idempotencyKey);
      }
    } else {
      const doneEntry: DoneIdempotency = { fingerprint, outcome };
      this.idempotency.set(idempotencyKey, doneEntry);
    }
    resolvePending(outcome);
    return outcome;
  }

  private commitRevocation(uia: UiaModule, request: RevokeRequest): RevokeOutcome {
    const records = this.store.listRecords();
    const record = records.find((candidate) => candidate.acceptance_id === request.acceptance_id);
    if (record === undefined) return refusal(["acceptance_not_found"]);
    const events = this.store.listEvents();
    const previousState = lifecycleStateOf(record.acceptance_id, events);
    if (isTerminalLifecycleState(previousState)) {
      return refusal(["acceptance_already_terminated"]);
    }
    const effectiveAt = this.now();
    const event: AdmissionLifecycleEvent = {
      event_id: `event:acceptance:admission:${record.acceptance_id}:revoked:${String(effectiveAt)}`,
      acceptance_id: record.acceptance_id,
      new_state: "REVOKED",
      transition_reason: request.reason,
      evidence_refs: [...request.evidence_refs],
      effective_at: effectiveAt,
    };
    const transition = this.applyLifecycleTransition(uia, record, previousState, event);
    if (!transition.ok) return refusal([transition.reason]);
    this.store.commit({ events: [transition.event] });
    return {
      ok: true,
      acceptance_id: record.acceptance_id,
      previous_state: previousState,
      lifecycle_state: "REVOKED",
      event: transition.event,
    };
  }

  async revoke(raw: unknown): Promise<RevokeOutcome> {
    const parsed = parseRevokeRequest(raw);
    if (!parsed.ok) return refusal(["invalid_request"], parsed.problems);
    const request = parsed.request;
    try {
      const uia = await this.uiaModule();
      return await this.asCommitLock(() => this.commitRevocation(uia, request));
    } catch (error) {
      try {
        this.onInternalError?.(error);
      } catch {
        // A logging sink failure must never change the refusal.
      }
      return refusal(["internal_error"]);
    }
  }
}
