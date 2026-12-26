// Participant admission registry tests (Issue #87 Slice 1, #90 Slice 2, #92 Slice 3).
//
// Exercises the real pinned UIA library for structural validation, §7.1
// descriptor hashing, §9.1 acceptance records and §9.3 lifecycle transitions.
// No test reaches the network: profile fetch is injected; the fetch-safety
// matrix itself lives in tests/federationFetch.test.ts.

import { describe, expect, test } from "bun:test";
import { createHash, sign as cryptoSign, generateKeyPairSync, type KeyObject } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { defaultUiaRoot, loadUia, type UiaModule } from "../src/adapters/uiaAdapter.js";
import {
  type AcceptanceView,
  type AcceptanceVisibility,
  ADMISSION_CONTEXT_SCOPE,
  ADMISSION_POLICY_RULE_REF,
  ADMISSION_RESOLVED_BASIS,
  ADMISSION_SELF_ASSERTED_BASIS,
  type AdmissionAcceptanceRecord,
  type AdmissionIdentityPublicationFetcher,
  type AdmissionLifecycleEvent,
  AdmissionRegistry,
  type AdmissionStore,
  acceptanceViews,
  admissionRefusalHttpStatus,
  admissionRefusalMessage,
  type FileAdmissionAppendBoundary,
  FileAdmissionStore,
  IDENTITY_NEGATIVE_CACHE_TTL_MS,
  IDENTITY_POSITIVE_CACHE_TTL_MS,
  type IdentityResolutionFailure,
  isTerminalLifecycleState,
  latestVisibilityByAcceptance,
  lifecycleStateOf,
  MemoryAdmissionStore,
  NONCE_TTL_MS,
  parseRegistrationRequest,
  parseResolvedRegistrationRequest,
  parseRevokeRequest,
  type RegistrationOutcome,
  type RegistrationRequest,
  type ResolvedRegistrationRequest,
  registrationSigningPayload,
  resolvedRegistrationSigningPayload,
  visibilityByParticipant,
} from "../src/admission.js";
import { ADMISSION_QUOTA_VERSION, type AdmissionQuotaConfig } from "../src/admissionQuota.js";
import { canonicalizeToBytes } from "../src/canonical.js";
import { createHandler } from "../src/demoServer.js";
import type { IdentityFetchResult, ProfileFetchResult } from "../src/federationFetch.js";
import { IDENTITY_PUBLICATION_PATH } from "../src/federationFetch.js";
import { IDENTITY_PUBLICATION_FORMAT } from "../src/identityPublication.js";
import { createGatewayServer } from "../src/mcpServer.js";
import { buildParticipantDirectoryPage } from "../src/participantDirectory.js";
import { canonicalProfileFromBytes, profileBytesOf } from "../src/participantProfile.js";
import { GATEWAY_DOMAIN } from "../src/registry.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const UIA_ROOT_STRING = typeof UIA_ROOT === "string" ? UIA_ROOT : null;
const UIA_AVAILABLE =
  UIA_ROOT_STRING !== null && (await Bun.file(path.join(UIA_ROOT_STRING, "src", "index.ts")).exists());
const uia: UiaModule | null = UIA_AVAILABLE ? await loadUia(REPO_ROOT, { uiaRoot: UIA_ROOT_STRING }) : null;
const uiaTest = test.skipIf(!UIA_AVAILABLE);

const BASE_TIME = 1_800_000_000_000;
const PARTICIPANT_ID = "participant:demo.admission";
const VERSION_ID = "idv:demo.admission@1";
const HOME_DOMAIN = "participant.example";
const PROFILE_TEXT =
  '{"profile_version":"0.1.0","role":"worker","capabilities":[],"interfaces":[],"constraints":{}}';
const PROFILE_BYTES = profileBytesOf(PROFILE_TEXT);
const PROFILE_DIGEST = canonicalProfileFromBytes(PROFILE_BYTES);
if (!PROFILE_DIGEST.ok) throw new Error("test fixture profile invalid");
const PROFILE_HASH_REF = PROFILE_DIGEST.urn;
const PROFILE_REFERENCE = {
  media_type: "application/json",
  canonicalization: "RFC8785-JCS",
  hash: { algorithm: "sha256", value: PROFILE_DIGEST.sha256 },
} as const;
const OPERATOR_TOKEN = "test-operator-token";
const OPERATOR_AUTH = `Bearer ${OPERATOR_TOKEN}`;
const RESOLVED_DOMAIN = "resolved.example";
const RESOLVED_PARTICIPANT_ID = `participant:${RESOLVED_DOMAIN}`;
const RESOLVED_VERSION_ID = `idv:${RESOLVED_DOMAIN}@1`;
const RESOLVED_PUBLICATION_URL = `https://${RESOLVED_DOMAIN}${IDENTITY_PUBLICATION_PATH}`;

interface TestKeypair {
  readonly privateKey: KeyObject;
  readonly publicKeyCanonical: string;
}

function makeKeypair(): TestKeypair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const der = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const raw = der.subarray(der.length - 32);
  return { privateKey, publicKeyCanonical: Buffer.from(raw).toString("base64url") };
}

const KEY = makeKeypair();
const OTHER_KEY = makeKeypair();

function requireUia(): UiaModule {
  if (uia === null) throw new Error("UIA checkout unavailable");
  return uia;
}

async function submit(registry: AdmissionRegistry, request: unknown): Promise<RegistrationOutcome> {
  return registry.register(request, OPERATOR_AUTH);
}

function issueChallenge(registry: AdmissionRegistry): { readonly nonce: string; readonly expiresAt: number } {
  const issued = registry.issueChallenge();
  if (!issued.ok) throw new Error(`challenge refused: ${issued.reasons.join(",")}`);
  return { nonce: issued.nonce, expiresAt: issued.expiresAt };
}

function credentialFor(key: TestKeypair, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    credential_id: "cred:demo.admission",
    issuer_domain: "domain:participant.example",
    usage: ["AUTHENTICATION"],
    algorithm_family: "ed25519",
    public_key_canonical: key.publicKeyCanonical,
    not_before: BASE_TIME - 60_000,
    ...overrides,
  };
}

function participantRecord(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: PARTICIPANT_ID,
    kind: "AGENT",
    home_domain: HOME_DOMAIN,
    registered_at: BASE_TIME - 60_000,
    ...overrides,
  };
}

function descriptorFor(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: VERSION_ID,
    participant_id: PARTICIPANT_ID,
    version_label: "1.0.0",
    version_scheme: "SEMVER_2",
    declared_protocols: ["mcp", PROFILE_HASH_REF],
    public_credentials: [credentialFor(KEY)],
    lineage: [],
    published_at: BASE_TIME - 60_000,
    ...overrides,
  };
}

function resolvedParticipantRecord(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return participantRecord({
    id: RESOLVED_PARTICIPANT_ID,
    home_domain: RESOLVED_DOMAIN,
    ...overrides,
  });
}

function resolvedDescriptor(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return descriptorFor({
    id: RESOLVED_VERSION_ID,
    participant_id: RESOLVED_PARTICIPANT_ID,
    ...overrides,
  });
}

function publicationEnvelope(
  participant: Record<string, unknown> = resolvedParticipantRecord(),
  version: Record<string, unknown> = resolvedDescriptor(),
): Record<string, unknown> {
  return {
    format: IDENTITY_PUBLICATION_FORMAT,
    participant_record: participant,
    identity_version_descriptor: version,
  };
}

function publicationBytes(value: unknown = publicationEnvelope()): Uint8Array {
  return profileBytesOf(JSON.stringify(value));
}

function expectedPublicationDigest(
  participant: Record<string, unknown>,
  version: Record<string, unknown>,
): string {
  const hex = createHash("sha256")
    .update(
      canonicalizeToBytes({
        format: IDENTITY_PUBLICATION_FORMAT,
        participant_record: participant,
        identity_version_descriptor: version,
      }),
    )
    .digest("hex");
  return `urn:hash:sha256:${hex}`;
}

interface ResolvedRequestOptions {
  readonly participant_id?: string;
  readonly identity_version_id?: string;
  readonly nonce: string;
  readonly idempotencyKey?: string;
  readonly signature?: string;
  readonly signKey?: TestKeypair;
  readonly descriptorHashOverride?: string;
  readonly descriptor?: Record<string, unknown>;
  readonly participant?: Record<string, unknown>;
  readonly skipSign?: boolean;
  readonly visibility?: "public" | "unlisted";
}

function makeResolvedRequest(options: ResolvedRequestOptions): ResolvedRegistrationRequest {
  const descriptorValue = options.descriptor ?? resolvedDescriptor();
  const fields = {
    participant_id: options.participant_id ?? RESOLVED_PARTICIPANT_ID,
    identity_version_id: options.identity_version_id ?? RESOLVED_VERSION_ID,
    nonce: options.nonce,
    idempotencyKey: options.idempotencyKey ?? `resolved-${options.nonce}`,
    ...(options.visibility === undefined ? {} : { visibility: options.visibility }),
  };
  let signature = options.signature;
  if (signature === undefined) {
    if (options.skipSign === true) {
      signature = "unsigned";
    } else {
      try {
        const hash = options.descriptorHashOverride ?? requireUia().descriptorHash(descriptorValue);
        const payload = resolvedRegistrationSigningPayload({ ...fields, signature: "" }, hash);
        signature = Buffer.from(
          cryptoSign(null, Buffer.from(payload), (options.signKey ?? KEY).privateKey),
        ).toString("base64url");
      } catch {
        signature = "unsigned";
      }
    }
  }
  return { ...fields, signature };
}

function identityFetchFor(
  bytes: Uint8Array = publicationBytes(),
  domain: string = RESOLVED_DOMAIN,
): AdmissionIdentityPublicationFetcher {
  return async (homeDomain: string): Promise<IdentityFetchResult> => {
    if (homeDomain !== domain) return { ok: false, reason: "identity_fetch_failed" };
    return { ok: true, url: `https://${domain}${IDENTITY_PUBLICATION_PATH}`, bytes };
  };
}

interface RequestOptions {
  readonly participant_id?: string;
  readonly identity_version_id?: string;
  readonly profileHashRef?: string;
  readonly nonce: string;
  readonly idempotencyKey?: string;
  readonly participant_record?: Record<string, unknown>;
  readonly identity_version_descriptor?: Record<string, unknown>;
  readonly participantRecordOverrides?: Record<string, unknown>;
  readonly descriptorOverrides?: Record<string, unknown>;
  readonly signature?: string;
  readonly signKey?: TestKeypair;
  readonly descriptorHashOverride?: string;
  readonly skipSign?: boolean;
}

function signRequestFields(
  fields: Omit<RegistrationRequest, "signature">,
  key: TestKeypair,
  descriptorHash?: string,
): string {
  const library = requireUia();
  const hash = descriptorHash ?? library.descriptorHash(fields.identity_version_descriptor);
  const payload = registrationSigningPayload({ ...fields, signature: "" }, hash);
  return Buffer.from(cryptoSign(null, Buffer.from(payload), key.privateKey)).toString("base64url");
}

function makeRequest(options: RequestOptions): RegistrationRequest {
  const participant_id = options.participant_id ?? PARTICIPANT_ID;
  const identity_version_id = options.identity_version_id ?? VERSION_ID;
  const profileHashRef = options.profileHashRef ?? PROFILE_HASH_REF;
  const participant_record =
    options.participant_record ?? participantRecord(options.participantRecordOverrides ?? {});
  const identity_version_descriptor =
    options.identity_version_descriptor ?? descriptorFor(options.descriptorOverrides ?? {});
  const idempotencyKey = options.idempotencyKey ?? `idem-${options.nonce}`;
  const fields = {
    participant_id,
    identity_version_id,
    profileHashRef,
    nonce: options.nonce,
    idempotencyKey,
    participant_record,
    identity_version_descriptor,
  };
  let signature = options.signature;
  if (signature === undefined) {
    if (options.skipSign === true) {
      signature = "unsigned";
    } else {
      try {
        signature = signRequestFields(fields, options.signKey ?? KEY, options.descriptorHashOverride);
      } catch {
        signature = "unsigned";
      }
    }
  }
  return { ...fields, signature };
}

interface Harness {
  readonly registry: AdmissionRegistry;
  readonly store: AdmissionStore;
  readonly clock: { value: number };
  readonly errors: unknown[];
  readonly identityFailures: readonly IdentityResolutionFailure[];
  readonly fetchCalls: () => number;
  readonly identityFetchCalls: () => number;
}

function makeHarness(
  options: {
    readonly store?: AdmissionStore;
    readonly clock?: { value: number };
    readonly fetchProfile?: (homeDomain: string) => Promise<ProfileFetchResult>;
    readonly fetchIdentityPublication?: AdmissionIdentityPublicationFetcher;
    readonly onInternalError?: (error: unknown) => void;
    readonly onIdentityResolutionFailure?: (failure: IdentityResolutionFailure) => void;
    readonly maxOutstandingChallenges?: number;
    readonly maxAcceptanceRecords?: number;
    readonly maxIdentityPositiveCacheEntries?: number;
    readonly maxIdentityNegativeCacheEntries?: number;
    readonly operatorToken?: string | null;
    readonly admissionQuotaConfig?: unknown;
  } = {},
): Harness {
  const library = requireUia();
  const store = options.store ?? new MemoryAdmissionStore();
  const clock = options.clock ?? { value: BASE_TIME };
  const errors: unknown[] = [];
  const identityFailures: IdentityResolutionFailure[] = [];
  let calls = 0;
  let identityCalls = 0;
  const fetchProfile =
    options.fetchProfile ??
    (async (homeDomain: string): Promise<ProfileFetchResult> => {
      calls += 1;
      if (homeDomain !== HOME_DOMAIN && homeDomain !== RESOLVED_DOMAIN) {
        return { ok: false, reason: "profile_fetch_failed" };
      }
      return {
        ok: true,
        url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
        bytes: PROFILE_BYTES,
      };
    });
  const fetchIdentityPublication = async (homeDomain: string): Promise<IdentityFetchResult> => {
    identityCalls += 1;
    return (options.fetchIdentityPublication ?? identityFetchFor())(homeDomain);
  };
  const registry = new AdmissionRegistry({
    store,
    uia: library,
    now: () => clock.value,
    fetchProfile,
    fetchIdentityPublication,
    ...(options.operatorToken === null ? {} : { operatorToken: options.operatorToken ?? OPERATOR_TOKEN }),
    onInternalError: options.onInternalError ?? ((error) => errors.push(error)),
    onIdentityResolutionFailure: (failure) => {
      identityFailures.push(failure);
      options.onIdentityResolutionFailure?.(failure);
    },
    ...(options.maxOutstandingChallenges === undefined
      ? {}
      : { maxOutstandingChallenges: options.maxOutstandingChallenges }),
    ...(options.maxAcceptanceRecords === undefined
      ? {}
      : { maxAcceptanceRecords: options.maxAcceptanceRecords }),
    ...(options.maxIdentityPositiveCacheEntries === undefined
      ? {}
      : { maxIdentityPositiveCacheEntries: options.maxIdentityPositiveCacheEntries }),
    ...(options.maxIdentityNegativeCacheEntries === undefined
      ? {}
      : { maxIdentityNegativeCacheEntries: options.maxIdentityNegativeCacheEntries }),
    ...(options.admissionQuotaConfig === undefined
      ? {}
      : { admissionQuotaConfig: options.admissionQuotaConfig }),
  });
  return {
    registry,
    store,
    clock,
    errors,
    identityFailures,
    fetchCalls: () => calls,
    identityFetchCalls: () => identityCalls,
  };
}

async function registerWithChallenge(
  harness: Harness,
  options: Omit<RequestOptions, "nonce"> = {},
): Promise<{ request: RegistrationRequest; outcome: RegistrationOutcome }> {
  const challenge = issueChallenge(harness.registry);
  const request = makeRequest({ ...options, nonce: challenge.nonce });
  const outcome = await submit(harness.registry, request);
  return { request, outcome };
}

async function submitResolved(registry: AdmissionRegistry, request: unknown): Promise<RegistrationOutcome> {
  return registry.register(request);
}

async function registerResolved(
  harness: Harness,
  options: Omit<ResolvedRequestOptions, "nonce"> = {},
): Promise<{ request: ResolvedRegistrationRequest; outcome: RegistrationOutcome }> {
  const challenge = issueChallenge(harness.registry);
  const request = makeResolvedRequest({ ...options, nonce: challenge.nonce });
  const outcome = await submitResolved(harness.registry, request);
  return { request, outcome };
}

/** Registers once and replays the exact same request under the same idempotency key. */
async function registerResolvedAndReplay(
  registry: AdmissionRegistry,
  request: ResolvedRegistrationRequest,
): Promise<AdmissionAcceptanceRecord> {
  const first = await registry.register(request, null);
  expect(first.ok).toBe(true);
  if (!first.ok) throw new Error("first resolved registration was refused");
  const replay = await registry.register(request, null);
  expect(replay.ok).toBe(true);
  if (replay.ok) expect(replay.record.acceptance_id).toBe(first.record.acceptance_id);
  return first.record;
}

const ACCEPTANCE_FIELDS = [
  "acceptance_id",
  "subject_version_id",
  "accepting_domain",
  "context_scope",
  "grounding_assessments",
  "decision",
  "policy_rule_ref",
  "decided_by_principal",
  "decided_at",
].sort();
const EVENT_FIELDS = [
  "event_id",
  "acceptance_id",
  "new_state",
  "transition_reason",
  "evidence_refs",
  "effective_at",
].sort();

describe("admission parsing and challenge", () => {
  test("registration request parsing is strict and returns problems, not exceptions", () => {
    const valid = makeRequest({ nonce: "n1" });
    expect(parseRegistrationRequest(valid).ok).toBe(true);
    const extra = parseRegistrationRequest({ ...valid, token: "x" });
    expect(extra.ok).toBe(false);
    if (!extra.ok) expect(extra.problems.some((line) => line.includes("Unknown field"))).toBe(true);
    expect(parseRegistrationRequest(null).ok).toBe(false);
    expect(parseRegistrationRequest("body").ok).toBe(false);
    const missing = { ...valid } as Record<string, unknown>;
    delete missing.participant_record;
    expect(parseRegistrationRequest(missing).ok).toBe(false);
    expect(parseRegistrationRequest({ ...valid, participant_record: "not-object" }).ok).toBe(false);
  });

  test("resolved v2 registration request parsing is strict and rejects inline v1 fields", () => {
    const valid = {
      participant_id: RESOLVED_PARTICIPANT_ID,
      identity_version_id: RESOLVED_VERSION_ID,
      nonce: "n2",
      idempotencyKey: "resolved-n2",
      signature: "signed",
    };
    const parsed = parseResolvedRegistrationRequest(valid);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.request.visibility).toBe("unlisted");
    expect(parseResolvedRegistrationRequest({ ...valid, extra: true }).ok).toBe(false);
    expect(parseResolvedRegistrationRequest({ ...valid, participant_record: {} }).ok).toBe(false);
    expect(parseResolvedRegistrationRequest({ ...valid, participant_id: "" }).ok).toBe(false);
    expect(parseResolvedRegistrationRequest(null).ok).toBe(false);
  });

  test("resolved v2 visibility parsing defaults to unlisted, accepts public/unlisted, and refuses unknown values", () => {
    const valid = {
      participant_id: RESOLVED_PARTICIPANT_ID,
      identity_version_id: RESOLVED_VERSION_ID,
      nonce: "n3",
      idempotencyKey: "resolved-n3",
      signature: "signed",
    };
    for (const visibility of ["public", "unlisted"] as const) {
      const parsed = parseResolvedRegistrationRequest({ ...valid, visibility });
      expect(parsed.ok).toBe(true);
      if (parsed.ok) expect(parsed.request.visibility).toBe(visibility);
    }
    for (const bad of ["private", "", null, 1, true, {}, ["public"]]) {
      const parsed = parseResolvedRegistrationRequest({ ...valid, visibility: bad });
      expect(parsed.ok).toBe(false);
      if (!parsed.ok) {
        expect(parsed.problems.some((line) => line.includes("visibility"))).toBe(true);
      }
    }
    // Visibility remains v2-only: the inline v1 body still rejects it as an unknown field.
    const v1 = makeRequest({ nonce: "v1-visibility" });
    expect(parseRegistrationRequest({ ...v1, visibility: "public" }).ok).toBe(false);
  });

  test("visibility is not part of the v2 signed statement", () => {
    const descriptor = resolvedDescriptor();
    const hash = requireUia().descriptorHash(descriptor);
    const base = {
      participant_id: RESOLVED_PARTICIPANT_ID,
      identity_version_id: RESOLVED_VERSION_ID,
      nonce: "signed-visibility",
      idempotencyKey: "signed-visibility-key",
      signature: "signed",
    };
    const withoutVisibility = resolvedRegistrationSigningPayload(base, hash);
    const publicPayload = resolvedRegistrationSigningPayload({ ...base, visibility: "public" }, hash);
    const unlistedPayload = resolvedRegistrationSigningPayload({ ...base, visibility: "unlisted" }, hash);
    expect(Buffer.from(publicPayload).equals(Buffer.from(withoutVisibility))).toBe(true);
    expect(Buffer.from(unlistedPayload).equals(Buffer.from(withoutVisibility))).toBe(true);
    const parsed = JSON.parse(new TextDecoder().decode(publicPayload)) as Record<string, unknown>;
    expect("visibility" in parsed).toBe(false);
    expect(Object.keys(parsed).sort()).toEqual(
      ["type", "participant_id", "identity_version_id", "nonce", "idempotencyKey", "descriptor_hash"].sort(),
    );
  });

  test("revoke parsing is strict", () => {
    expect(parseRevokeRequest({ acceptance_id: "a", reason: "why", evidence_refs: ["ref"] }).ok).toBe(true);
    expect(parseRevokeRequest({ acceptance_id: "a", reason: "" }).ok).toBe(false);
    expect(parseRevokeRequest({ acceptance_id: "a", reason: "why", extra: true }).ok).toBe(false);
  });

  test("challenge has the exact { nonce, expiresAt } shape and 120s TTL", () => {
    const registry = new AdmissionRegistry({ store: new MemoryAdmissionStore(), now: () => BASE_TIME });
    const first = issueChallenge(registry);
    expect(Object.keys(first).sort()).toEqual(["expiresAt", "nonce"]);
    expect(first.expiresAt).toBe(BASE_TIME + NONCE_TTL_MS);
    expect(first.nonce.length).toBeGreaterThanOrEqual(32);
    const second = issueChallenge(registry);
    expect(second.nonce).not.toBe(first.nonce);
    expect(NONCE_TTL_MS).toBe(120_000);
  });

  uiaTest("the outstanding challenge cap is enforced for consumed and in-flight entries", async () => {
    const capped = makeHarness({ maxOutstandingChallenges: 2 });

    // Full consumed registry: completed entries are reclaimed safely.
    const first = issueChallenge(capped.registry);
    const second = issueChallenge(capped.registry);
    expect(
      await submit(capped.registry, makeRequest({ nonce: first.nonce, idempotencyKey: "cap-1" })),
    ).toMatchObject({ ok: true });
    expect(
      await submit(capped.registry, makeRequest({ nonce: second.nonce, idempotencyKey: "cap-2" })),
    ).toMatchObject({ ok: true });
    expect(capped.registry.outstandingChallengeCount()).toBe(2);
    const third = capped.registry.issueChallenge();
    expect(third.ok).toBe(true);
    expect(capped.registry.outstandingChallengeCount()).toBeLessThanOrEqual(2);
    const replay = await submit(
      capped.registry,
      makeRequest({ nonce: first.nonce, idempotencyKey: "cap-replay" }),
    );
    expect(replay).toMatchObject({ ok: false, reasons: ["nonce_unknown"] });

    // Full issued registry: oldest unused challenges are invalidated to keep
    // the bound, still never exceeding it.
    const issuedHarness = makeHarness({ maxOutstandingChallenges: 2 });
    const issuedFirst = issueChallenge(issuedHarness.registry);
    issueChallenge(issuedHarness.registry);
    expect(issuedHarness.registry.outstandingChallengeCount()).toBe(2);
    const issuedThird = issuedHarness.registry.issueChallenge();
    expect(issuedThird.ok).toBe(true);
    expect(issuedHarness.registry.outstandingChallengeCount()).toBeLessThanOrEqual(2);
    const evicted = await submit(
      issuedHarness.registry,
      makeRequest({ nonce: issuedFirst.nonce, idempotencyKey: "evicted" }),
    );
    expect(evicted).toMatchObject({ ok: false, reasons: ["nonce_unknown"] });

    // Full in-flight registry: all capacity genuinely in-flight -> refuse
    // issuance, map never exceeds the bound, and capacity returns after settle.
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const inFlight = makeHarness({
      maxOutstandingChallenges: 2,
      fetchProfile: async () => {
        await gate;
        return { ok: true, url: "https://participant.example/profile", bytes: PROFILE_BYTES };
      },
    });
    const c1 = issueChallenge(inFlight.registry);
    const c2 = issueChallenge(inFlight.registry);
    const p1 = submit(inFlight.registry, makeRequest({ nonce: c1.nonce, idempotencyKey: "inflight-1" }));
    const p2 = submit(inFlight.registry, makeRequest({ nonce: c2.nonce, idempotencyKey: "inflight-2" }));
    expect(inFlight.registry.outstandingChallengeCount()).toBe(2);
    const refused = inFlight.registry.issueChallenge();
    expect(refused).toMatchObject({ ok: false, reasons: ["challenge_capacity_exhausted"] });
    expect(inFlight.registry.outstandingChallengeCount()).toBe(2);
    expect(admissionRefusalHttpStatus("challenge_capacity_exhausted")).toBe(503);
    release?.();
    const [o1, o2] = await Promise.all([p1, p2]);
    expect(o1.ok).toBe(true);
    expect(o2.ok).toBe(true);
    const after = inFlight.registry.issueChallenge();
    expect(after.ok).toBe(true);
    expect(inFlight.registry.outstandingChallengeCount()).toBeLessThanOrEqual(2);
  });

  uiaTest("unknown and expired nonces are refused with distinct reasons", async () => {
    const harness = makeHarness();
    const unknown = await submit(harness.registry, makeRequest({ nonce: "unknown-nonce" }));
    expect(unknown).toMatchObject({ ok: false, reasons: ["nonce_unknown"] });

    const challenge = issueChallenge(harness.registry);
    const request = makeRequest({ nonce: challenge.nonce });
    harness.clock.value = challenge.expiresAt;
    const expired = await submit(harness.registry, request);
    expect(expired).toMatchObject({ ok: false, reasons: ["nonce_expired"] });
    expect(harness.store.listRecords()).toHaveLength(0);
  });

  uiaTest("a nonce is single-use and consumed atomically under concurrency", async () => {
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let fetches = 0;
    const harness = makeHarness({
      fetchProfile: async () => {
        fetches += 1;
        await gate;
        return { ok: true, url: "https://participant.example/profile", bytes: PROFILE_BYTES };
      },
    });
    const challenge = issueChallenge(harness.registry);
    const first = makeRequest({ nonce: challenge.nonce, idempotencyKey: "concurrent-a" });
    const second = makeRequest({ nonce: challenge.nonce, idempotencyKey: "concurrent-b" });
    const pendingFirst = submit(harness.registry, first);
    const pendingSecond = submit(harness.registry, second);
    await Promise.resolve();
    release?.();
    const [firstOutcome, secondOutcome] = await Promise.all([pendingFirst, pendingSecond]);
    const outcomes = [firstOutcome, secondOutcome];
    expect(outcomes.filter((outcome) => outcome.ok)).toHaveLength(1);
    expect(outcomes.some((outcome) => !outcome.ok && outcome.reasons.includes("nonce_replayed"))).toBe(true);
    expect(fetches).toBe(1);
    expect(harness.store.listRecords()).toHaveLength(1);

    const replay = await submit(
      harness.registry,
      makeRequest({ nonce: challenge.nonce, idempotencyKey: "replay-after" }),
    );
    expect(replay).toMatchObject({ ok: false, reasons: ["nonce_replayed"] });
  });
});

describe("admission acceptance records and persistence", () => {
  uiaTest("successful registration returns an exact immutable UIA §9.1 record", async () => {
    const harness = makeHarness();
    const { outcome } = await registerWithChallenge(harness);
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    const record = outcome.record;
    expect(Object.keys(record).sort()).toEqual(ACCEPTANCE_FIELDS);
    expect(record.subject_version_id).toBe(VERSION_ID);
    expect(record.accepting_domain).toBe(GATEWAY_DOMAIN);
    expect(record.context_scope).toBe(ADMISSION_CONTEXT_SCOPE);
    expect(record.context_scope).toBe("probation");
    expect(record.grounding_assessments).toEqual([]);
    expect(record.decision).toBe("ACCEPTED");
    expect(record.policy_rule_ref).toBe(ADMISSION_POLICY_RULE_REF);
    expect(record.decided_by_principal.length).toBeGreaterThan(0);
    expect(record.decided_at).toBe(BASE_TIME);
    expect(Object.isFrozen(record)).toBe(true);
    expect(Object.isFrozen(record.grounding_assessments)).toBe(true);
    expect(requireUia().createLocalAcceptanceRecord(record).ok).toBe(true);
    expect(harness.fetchCalls()).toBe(1);
  });

  uiaTest(
    "profiles are canonicalized before hashing: pretty-printed bytes match the canonical URN",
    async () => {
      const prettyBytes = profileBytesOf(
        JSON.stringify(
          {
            role: "worker",
            constraints: {},
            capabilities: [],
            profile_version: "0.1.0",
            interfaces: [],
          },
          null,
          2,
        ),
      );
      const digest = canonicalProfileFromBytes(prettyBytes);
      expect(digest.ok).toBe(true);
      if (!digest.ok) return;
      expect(digest.urn).toBe(PROFILE_HASH_REF);
      const harness = makeHarness({
        fetchProfile: async () => ({
          ok: true,
          url: "https://participant.example/profile",
          bytes: prettyBytes,
        }),
      });
      const { outcome } = await registerWithChallenge(harness);
      expect(outcome.ok).toBe(true);
    },
  );

  uiaTest("profile_ref registers inline and is the authoritative reference when present", async () => {
    const legacyHarness = makeHarness();
    const legacy = await registerWithChallenge(legacyHarness, { idempotencyKey: "legacy-parity" });
    expect(legacy.outcome.ok).toBe(true);
    if (!legacy.outcome.ok) return;

    const profileRefDescriptor = descriptorFor({
      declared_protocols: ["mcp"],
      profile_ref: PROFILE_REFERENCE,
    });
    const modernHarness = makeHarness();
    const modern = await registerWithChallenge(modernHarness, {
      identity_version_descriptor: profileRefDescriptor,
      // The legacy request-level field is kept for the v1 wire signature, but
      // profile_ref is authoritative when present.
      profileHashRef: `urn:agent-federation:profile:sha256:${"c".repeat(64)}`,
      idempotencyKey: "profile-ref-inline",
    });
    expect(modern.outcome.ok).toBe(true);
    if (!modern.outcome.ok) return;
    expect(Object.keys(modern.outcome.record).sort()).toEqual(ACCEPTANCE_FIELDS);
    expect(modern.outcome.record.subject_version_id).toBe(VERSION_ID);
    expect(modernHarness.fetchCalls()).toBe(1);
    expect(legacy.outcome.record.subject_version_id).toBe(modern.outcome.record.subject_version_id);
    expect(PROFILE_REFERENCE.hash.value).toBe(PROFILE_DIGEST.sha256);
    expect(`urn:agent-federation:profile:sha256:${PROFILE_REFERENCE.hash.value}`).toBe(PROFILE_HASH_REF);
  });

  uiaTest("inline profile_ref rejects both sources, malformed profile_ref and digest mismatch", async () => {
    const harness = makeHarness();
    const both = await registerWithChallenge(harness, {
      identity_version_descriptor: descriptorFor({
        declared_protocols: ["mcp", PROFILE_HASH_REF],
        profile_ref: PROFILE_REFERENCE,
      }),
      skipSign: true,
      idempotencyKey: "inline-both-profile-sources",
    });
    expect(both.outcome).toMatchObject({ ok: false, reasons: ["identity_descriptor_invalid"] });

    const malformed = await registerWithChallenge(harness, {
      identity_version_descriptor: descriptorFor({
        declared_protocols: ["mcp"],
        profile_ref: { ...PROFILE_REFERENCE, hash: { algorithm: "sha256", value: "not-hex" } },
      }),
      skipSign: true,
      idempotencyKey: "inline-malformed-profile-ref",
    });
    expect(malformed.outcome).toMatchObject({ ok: false, reasons: ["identity_descriptor_invalid"] });

    const mismatchHarness = makeHarness();
    const mismatch = await registerWithChallenge(mismatchHarness, {
      identity_version_descriptor: descriptorFor({
        declared_protocols: ["mcp"],
        profile_ref: { ...PROFILE_REFERENCE, hash: { algorithm: "sha256", value: "b".repeat(64) } },
      }),
      idempotencyKey: "inline-profile-ref-mismatch",
    });
    expect(mismatch.outcome).toMatchObject({ ok: false, reasons: ["profile_hash_mismatch"] });
    expect(mismatchHarness.store.listRecords()).toHaveLength(0);

    const malformedRequestRef = await registerWithChallenge(harness, {
      identity_version_descriptor: descriptorFor({
        declared_protocols: ["mcp"],
        profile_ref: PROFILE_REFERENCE,
      }),
      profileHashRef: "not-a-profile-ref",
      skipSign: true,
      idempotencyKey: "inline-malformed-request-profile-ref",
    });
    expect(malformedRequestRef.outcome).toMatchObject({
      ok: false,
      reasons: ["profile_ref_invalid"],
    });
  });

  uiaTest("invalid profile documents are refused with distinct content reasons", async () => {
    const cases: readonly { readonly label: string; readonly bytes: Uint8Array; readonly reason: string }[] =
      [
        {
          label: "invalid json",
          bytes: profileBytesOf("not json at all"),
          reason: "profile_invalid_json",
        },
        {
          label: "duplicate json key",
          bytes: profileBytesOf(
            '{"profile_version":"0.1.0","role":"worker","role":"gateway","capabilities":[],"interfaces":[],"constraints":{}}',
          ),
          reason: "profile_invalid_json",
        },
        {
          label: "BOM",
          bytes: profileBytesOf(`\uFEFF${PROFILE_TEXT}`),
          reason: "profile_invalid_encoding",
        },
        {
          label: "invalid UTF-8",
          bytes: new Uint8Array([0xff, 0xfe, 0x7b, 0x7d]),
          reason: "profile_invalid_encoding",
        },
        {
          label: "unknown field",
          bytes: profileBytesOf(
            '{"profile_version":"0.1.0","role":"worker","capabilities":[],"interfaces":[],"constraints":{},"unexpected":true}',
          ),
          reason: "profile_schema_invalid",
        },
        {
          label: "wrong version",
          bytes: profileBytesOf(
            '{"profile_version":"0.2.0","role":"worker","capabilities":[],"interfaces":[],"constraints":{}}',
          ),
          reason: "profile_schema_invalid",
        },
        {
          label: "oversized",
          bytes: profileBytesOf(`{"profile_version":"0.1.0","description":"${"x".repeat(16_384)}"}`),
          reason: "profile_body_too_large",
        },
      ];
    for (const item of cases) {
      const harness = makeHarness({
        fetchProfile: async () => ({
          ok: true,
          url: "https://participant.example/profile",
          bytes: item.bytes,
        }),
      });
      const { outcome } = await registerWithChallenge(harness);
      expect(outcome, item.label).toMatchObject({ ok: false, reasons: [item.reason] });
      expect(harness.store.listRecords(), item.label).toHaveLength(0);
    }
  });

  uiaTest("file store persists exact §9.1 records and §9.3 events as JSONL", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-admission-store-"));
    try {
      const store = new FileAdmissionStore(dir);
      const harness = makeHarness({ store });
      const { outcome: first } = await registerWithChallenge(harness, {
        idempotencyKey: "file-first",
      });
      expect(first.ok).toBe(true);
      if (!first.ok) return;
      harness.clock.value = BASE_TIME + 1_000;
      const { outcome: second } = await registerWithChallenge(harness, {
        idempotencyKey: "file-second",
      });
      expect(second.ok).toBe(true);
      if (!second.ok) return;
      const revoke = await harness.registry.revoke({
        acceptance_id: second.record.acceptance_id,
        reason: "operator withdrew it",
        evidence_refs: ["evidence:operator:1"],
      });
      expect(revoke.ok).toBe(true);

      const recordLines = readFileSync(store.recordsPath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(recordLines).toHaveLength(2);
      for (const line of recordLines) {
        expect(Object.keys(line).sort()).toEqual(ACCEPTANCE_FIELDS);
      }
      expect(recordLines[0]).toEqual({ ...first.record });
      const eventLines = readFileSync(store.eventsPath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(eventLines).toHaveLength(2);
      for (const line of eventLines) {
        expect(Object.keys(line).sort()).toEqual(EVENT_FIELDS);
        expect(requireUia().createLocalAcceptanceLifecycleEvent(line).ok).toBe(true);
      }

      // A fresh process/store instance derives the same state from disk.
      const reloaded = acceptanceViews(new FileAdmissionStore(dir));
      expect(reloaded.map((view) => view.lifecycle_state).sort()).toEqual(["REVOKED", "REVOKED"]);
      const freshRegistry = new AdmissionRegistry({
        store: new FileAdmissionStore(dir),
        uia: requireUia(),
        now: () => BASE_TIME + 2_000,
      });
      expect(freshRegistry.listAcceptances()).toHaveLength(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("admission store crash consistency", () => {
  uiaTest("supersession recovers atomically from a fault at every append boundary", async () => {
    for (const boundary of ["transaction", "event", "record"] as const) {
      const dir = mkdtempSync(path.join(tmpdir(), `tagw-admission-fault-${boundary}-`));
      try {
        let failBoundary: FileAdmissionAppendBoundary | null = null;
        const store = new FileAdmissionStore(dir, {
          onBeforeAppend: (current) => {
            if (current === failBoundary) {
              failBoundary = null;
              throw new Error(`injected fault at ${current}`);
            }
          },
        });
        const harness = makeHarness({ store });
        const { outcome: first } = await registerWithChallenge(harness, {
          idempotencyKey: "fault-first",
        });
        expect(first.ok).toBe(true);
        if (!first.ok) return;

        failBoundary = boundary;
        const { outcome: second } = await registerWithChallenge(harness, {
          idempotencyKey: "fault-second",
        });
        expect(second).toMatchObject({ ok: false, reasons: ["internal_error"] });

        const recoveredStore = new FileAdmissionStore(dir);
        const recovered = acceptanceViews(recoveredStore);
        if (boundary === "transaction") {
          // The intent was never written: the prior accepted record stays
          // active and intact; no replacement is committed.
          expect(recovered).toHaveLength(1);
          expect(recovered[0]?.acceptance_id).toBe(first.record.acceptance_id);
          expect(recovered[0]?.lifecycle_state).toBe("ACTIVE");
          expect(recoveredStore.listEvents()).toHaveLength(0);
        } else {
          // The intent was durable: recovery completes both the supersession
          // event and the replacement record; never old revoked without a new
          // active acceptance.
          expect(recovered).toHaveLength(2);
          const old = recovered.find((view) => view.acceptance_id === first.record.acceptance_id);
          const replacement = recovered.find((view) => view.acceptance_id !== first.record.acceptance_id);
          expect(old?.lifecycle_state).toBe("REVOKED");
          expect(replacement?.lifecycle_state).toBe("ACTIVE");
          expect(replacement?.subject_version_id).toBe(VERSION_ID);
          expect(recoveredStore.listEvents()).toHaveLength(1);
        }
        for (const record of recoveredStore.listRecords()) {
          expect(Object.keys(record).sort()).toEqual(ACCEPTANCE_FIELDS);
        }
        for (const event of recoveredStore.listEvents()) {
          expect(Object.keys(event).sort()).toEqual(EVENT_FIELDS);
          expect(requireUia().createLocalAcceptanceLifecycleEvent(event).ok).toBe(true);
        }
        // Recovery is idempotent across restarts.
        expect(acceptanceViews(new FileAdmissionStore(dir))).toEqual(recovered);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  uiaTest("a partial multi-event supersession is completed on recovery", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-admission-multi-fault-"));
    try {
      let eventCount = 0;
      let failSecondEvent = false;
      const store = new FileAdmissionStore(dir, {
        onBeforeAppend: (boundary) => {
          if (boundary === "event" && failSecondEvent) {
            eventCount += 1;
            if (eventCount === 2) {
              failSecondEvent = false;
              throw new Error("injected fault at second event");
            }
          }
        },
      });
      const harness = makeHarness({ store });
      const { outcome: first } = await registerWithChallenge(harness, {
        idempotencyKey: "multi-first",
      });
      expect(first.ok).toBe(true);
      if (!first.ok) return;
      // Seed a second non-terminal prior record for the same subject version
      // to exercise partial supersession across multiple prior records.
      const prior2: AdmissionAcceptanceRecord = {
        ...first.record,
        acceptance_id: "acceptance:admission:prior-2",
      };
      store.commit({ record: prior2 });
      expect(store.listRecords()).toHaveLength(2);

      failSecondEvent = true;
      const { outcome: third } = await registerWithChallenge(harness, {
        idempotencyKey: "multi-third",
      });
      expect(third).toMatchObject({ ok: false, reasons: ["internal_error"] });
      expect(eventCount).toBe(2);

      const recoveredStore = new FileAdmissionStore(dir);
      const recovered = acceptanceViews(recoveredStore);
      expect(recovered).toHaveLength(3);
      const priorStates = recovered
        .filter(
          (view) =>
            view.subject_version_id === VERSION_ID &&
            (view.acceptance_id === first.record.acceptance_id ||
              view.acceptance_id === prior2.acceptance_id),
        )
        .map((view) => view.lifecycle_state)
        .sort();
      expect(priorStates).toEqual(["REVOKED", "REVOKED"]);
      expect(recovered.filter((view) => view.lifecycle_state === "ACTIVE")).toHaveLength(1);
      expect(recoveredStore.listEvents()).toHaveLength(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  uiaTest("a torn trailing line is repaired before replay", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-admission-torn-"));
    try {
      const store = new FileAdmissionStore(dir);
      const harness = makeHarness({ store });
      const { outcome } = await registerWithChallenge(harness, { idempotencyKey: "torn-first" });
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;
      // Simulate a process crash mid-append of the record file.
      appendFileSync(store.recordsPath, '{"acceptance_id":"torn-partial"');
      const recovered = new FileAdmissionStore(dir);
      expect(acceptanceViews(recovered).map((view) => view.acceptance_id)).toEqual([
        outcome.record.acceptance_id,
      ]);
      expect(recovered.listRecords()).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("admission idempotency", () => {
  uiaTest("same idempotencyKey + same request returns the same record without new work", async () => {
    const harness = makeHarness();
    const challenge = issueChallenge(harness.registry);
    const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "retry-key" });
    const first = await submit(harness.registry, request);
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const second = await submit(harness.registry, request);
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    expect(second.record.acceptance_id).toBe(first.record.acceptance_id);
    expect(harness.fetchCalls()).toBe(1);
    expect(harness.store.listRecords()).toHaveLength(1);
    expect(harness.store.listEvents()).toHaveLength(0);
  });

  uiaTest("concurrent retries with the same key share one pending decision", async () => {
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let fetches = 0;
    const harness = makeHarness({
      fetchProfile: async () => {
        fetches += 1;
        await gate;
        return { ok: true, url: "https://participant.example/profile", bytes: PROFILE_BYTES };
      },
    });
    const challenge = issueChallenge(harness.registry);
    const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "shared-key" });
    const pendingFirst = submit(harness.registry, request);
    const pendingSecond = submit(harness.registry, request);
    await Promise.resolve();
    release?.();
    const [first, second] = await Promise.all([pendingFirst, pendingSecond]);
    expect(first.ok).toBe(true);
    expect(second.ok).toBe(true);
    if (first.ok && second.ok) {
      expect(second.record.acceptance_id).toBe(first.record.acceptance_id);
    }
    expect(fetches).toBe(1);
    expect(harness.store.listRecords()).toHaveLength(1);
  });

  uiaTest("same idempotencyKey with a different request is a conflict", async () => {
    const harness = makeHarness();
    const challenge = issueChallenge(harness.registry);
    const firstRequest = makeRequest({ nonce: challenge.nonce, idempotencyKey: "conflict-key" });
    const first = await submit(harness.registry, firstRequest);
    expect(first.ok).toBe(true);
    const challenge2 = issueChallenge(harness.registry);
    const different = makeRequest({
      nonce: challenge2.nonce,
      idempotencyKey: "conflict-key",
      participantRecordOverrides: { home_domain: "other.example" },
    });
    const conflict = await submit(harness.registry, different);
    expect(conflict).toMatchObject({ ok: false, reasons: ["idempotency_conflict"] });
    expect(harness.store.listRecords()).toHaveLength(1);
  });

  uiaTest("an internal error releases the nonce and does not poison the idempotency key", async () => {
    let fail = true;
    let fetches = 0;
    const harness = makeHarness({
      fetchProfile: async () => {
        fetches += 1;
        if (fail) throw new Error("secret internal path /tmp/workspace token=xyz");
        return { ok: true, url: "https://participant.example/profile", bytes: PROFILE_BYTES };
      },
    });
    const challenge = issueChallenge(harness.registry);
    const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "retry-after-error" });
    const first = await submit(harness.registry, request);
    expect(first).toMatchObject({ ok: false, reasons: ["internal_error"] });
    expect(JSON.stringify(first)).not.toContain("secret");
    expect(JSON.stringify(first)).not.toContain("token");
    expect(harness.errors).toHaveLength(1);
    fail = false;
    const retry = await submit(harness.registry, request);
    expect(retry.ok).toBe(true);
    expect(fetches).toBe(2);
    expect(harness.store.listRecords()).toHaveLength(1);
  });

  uiaTest("a completed refusal consumes the nonce and is idempotently replayed for its key", async () => {
    const harness = makeHarness({
      fetchProfile: async () => ({
        ok: true,
        url: "https://participant.example/profile",
        bytes: profileBytesOf(
          '{"profile_version":"0.1.0","role":"gateway","capabilities":[],"interfaces":[],"constraints":{}}',
        ),
      }),
    });
    const challenge = issueChallenge(harness.registry);
    const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "refusal-key" });
    const first = await submit(harness.registry, request);
    expect(first).toMatchObject({ ok: false, reasons: ["profile_hash_mismatch"] });
    const replaySameKey = await submit(harness.registry, request);
    expect(replaySameKey).toEqual(first);
    const newKeySameNonce = await submit(
      harness.registry,
      makeRequest({ nonce: challenge.nonce, idempotencyKey: "fresh-key" }),
    );
    expect(newKeySameNonce).toMatchObject({ ok: false, reasons: ["nonce_replayed"] });
  });
});

describe("admission verification failure matrix", () => {
  uiaTest("structural validation failures have distinct reasons", async () => {
    const harness = makeHarness();
    const invalidParticipant = await registerWithChallenge(harness, {
      participant_record: { id: PARTICIPANT_ID },
    });
    expect(invalidParticipant.outcome).toMatchObject({
      ok: false,
      reasons: ["participant_record_invalid"],
    });

    const invalidDescriptor = await registerWithChallenge(harness, {
      descriptorOverrides: { public_credentials: "not-an-array" },
      skipSign: true,
    });
    expect(invalidDescriptor.outcome).toMatchObject({
      ok: false,
      reasons: ["identity_descriptor_invalid"],
    });

    const participantMismatch = await registerWithChallenge(harness, {
      participantRecordOverrides: { id: "participant:someone.else" },
    });
    expect(participantMismatch.outcome).toMatchObject({
      ok: false,
      reasons: ["participant_id_mismatch"],
    });

    const versionMismatch = await registerWithChallenge(harness, {
      descriptorOverrides: { id: "idv:demo.admission@2" },
    });
    expect(versionMismatch.outcome).toMatchObject({
      ok: false,
      reasons: ["identity_version_id_mismatch"],
    });
  });

  uiaTest("profile reference must be well formed and declared in declared_protocols", async () => {
    const harness = makeHarness();
    const malformed = await registerWithChallenge(harness, {
      profileHashRef: "not-a-profile-ref",
      descriptorOverrides: { declared_protocols: ["mcp", "not-a-profile-ref"] },
    });
    expect(malformed.outcome).toMatchObject({ ok: false, reasons: ["profile_ref_invalid"] });

    const undeclared = await registerWithChallenge(harness, {
      descriptorOverrides: { declared_protocols: ["mcp"] },
    });
    expect(undeclared.outcome).toMatchObject({ ok: false, reasons: ["profile_ref_not_declared"] });
  });

  uiaTest("proof-of-possession requires a usable ed25519 key and a valid signature", async () => {
    const harness = makeHarness();

    const noCredentials = await registerWithChallenge(harness, {
      descriptorOverrides: { public_credentials: [] },
      skipSign: true,
    });
    expect(noCredentials.outcome).toMatchObject({
      ok: false,
      reasons: ["no_verification_key"],
    });

    const wrongUsage = await registerWithChallenge(harness, {
      descriptorOverrides: {
        public_credentials: [credentialFor(KEY, { usage: ["ENCRYPTION"] })],
      },
      skipSign: true,
    });
    expect(wrongUsage.outcome).toMatchObject({ ok: false, reasons: ["no_verification_key"] });

    const expired = await registerWithChallenge(harness, {
      descriptorOverrides: {
        public_credentials: [
          credentialFor(KEY, { not_before: BASE_TIME - 60_000, not_after: BASE_TIME - 1 }),
        ],
      },
      skipSign: true,
    });
    expect(expired.outcome).toMatchObject({ ok: false, reasons: ["no_verification_key"] });

    const wrongKey = await registerWithChallenge(harness, { signKey: OTHER_KEY });
    expect(wrongKey.outcome).toMatchObject({ ok: false, reasons: ["signature_invalid"] });

    const malformedSignature = await registerWithChallenge(harness, {
      signature: "not-base64url!",
    });
    expect(malformedSignature.outcome).toMatchObject({
      ok: false,
      reasons: ["signature_invalid"],
    });

    const challenge = issueChallenge(harness.registry);
    const signed = makeRequest({ nonce: challenge.nonce, idempotencyKey: "tamper-key" });
    const tampered = {
      ...signed,
      nonce: "different-nonce",
      identity_version_descriptor: {
        ...signed.identity_version_descriptor,
        version_label: "9.9.9",
      },
    };
    const tamperedOutcome = await submit(harness.registry, tampered);
    // The fresh challenge was not consumed by the tampered nonce field.
    expect(tamperedOutcome).toMatchObject({ ok: false, reasons: ["nonce_unknown"] });
    const tamperedDescriptor = {
      ...signed,
      idempotencyKey: "tamper-descriptor-key",
      identity_version_descriptor: {
        ...signed.identity_version_descriptor,
        version_label: "9.9.9",
      },
    };
    const descriptorOutcome = await submit(harness.registry, tamperedDescriptor);
    expect(descriptorOutcome).toMatchObject({ ok: false, reasons: ["signature_invalid"] });
  });

  uiaTest("profile fetch failures and hash mismatch propagate distinct reasons", async () => {
    for (const reason of [
      "profile_redirect",
      "profile_private_address",
      "profile_metadata_address",
      "profile_body_too_large",
      "profile_timeout",
      "profile_fetch_failed",
    ] as const) {
      const harness = makeHarness({
        fetchProfile: async () => ({ ok: false, reason }),
      });
      const { outcome } = await registerWithChallenge(harness);
      expect(outcome, reason).toMatchObject({ ok: false, reasons: [reason] });
      expect(harness.store.listRecords()).toHaveLength(0);
    }

    const mismatchHarness = makeHarness({
      fetchProfile: async () => ({
        ok: true,
        url: "https://participant.example/profile",
        bytes: profileBytesOf(
          '{"profile_version":"0.1.0","role":"gateway","capabilities":[],"interfaces":[],"constraints":{}}',
        ),
      }),
    });
    const mismatch = await registerWithChallenge(mismatchHarness);
    expect(mismatch.outcome).toMatchObject({ ok: false, reasons: ["profile_hash_mismatch"] });
  });

  uiaTest("the profile is fetched from the participant's home_domain", async () => {
    const requested: string[] = [];
    const harness = makeHarness({
      fetchProfile: async (homeDomain) => {
        requested.push(homeDomain);
        return {
          ok: true,
          url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
          bytes: PROFILE_BYTES,
        };
      },
    });
    const { outcome } = await registerWithChallenge(harness, {
      participantRecordOverrides: { home_domain: "agent.example.org" },
    });
    expect(outcome.ok).toBe(true);
    expect(requested).toEqual(["agent.example.org"]);
  });
});

describe("admission lifecycle: supersede and revoke", () => {
  uiaTest("a new registration for the same pair supersedes and emits one §9.3 event", async () => {
    const harness = makeHarness();
    const { outcome: first } = await registerWithChallenge(harness, { idempotencyKey: "one" });
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const originalSnapshot = structuredClone(first.record);

    harness.clock.value = BASE_TIME + 1_000;
    const { outcome: second } = await registerWithChallenge(harness, { idempotencyKey: "two" });
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    expect(second.record.acceptance_id).not.toBe(first.record.acceptance_id);
    expect(harness.store.listRecords()).toHaveLength(2);
    const storedFirst = harness.store.listRecords()[0];
    expect(storedFirst).toEqual(originalSnapshot);
    expect(Object.keys(storedFirst ?? {}).sort()).toEqual(ACCEPTANCE_FIELDS);

    const events = harness.store.listEvents();
    expect(events).toHaveLength(1);
    const event = events[0] as AdmissionLifecycleEvent;
    expect(Object.keys(event).sort()).toEqual(EVENT_FIELDS);
    expect(event.acceptance_id).toBe(first.record.acceptance_id);
    expect(event.new_state).toBe("REVOKED");
    expect(event.transition_reason).toContain(second.record.acceptance_id);
    expect(event.evidence_refs).toEqual([`acceptance:${second.record.acceptance_id}`]);
    expect(event.effective_at).toBe(BASE_TIME + 1_000);
    expect(requireUia().createLocalAcceptanceLifecycleEvent(event).ok).toBe(true);

    const states = new Map(
      harness.registry.listAcceptances().map((view) => [view.acceptance_id, view.lifecycle_state]),
    );
    expect(states.get(first.record.acceptance_id)).toBe("REVOKED");
    expect(states.get(second.record.acceptance_id)).toBe("ACTIVE");
    expect(isTerminalLifecycleState("REVOKED")).toBe(true);
    expect(isTerminalLifecycleState("ACTIVE")).toBe(false);

    // Third registration supersedes only the currently non-terminal acceptance.
    harness.clock.value = BASE_TIME + 2_000;
    const { outcome: third } = await registerWithChallenge(harness, { idempotencyKey: "three" });
    expect(third.ok).toBe(true);
    const eventsAfterThird = harness.store.listEvents();
    expect(eventsAfterThird).toHaveLength(2);
    expect(eventsAfterThird.at(-1)?.acceptance_id).toBe(second.record.acceptance_id);
    expect(eventsAfterThird.at(-1)?.transition_reason).toContain(third.ok ? third.record.acceptance_id : "");
  });

  uiaTest("concurrent registrations for the same subject version leave one ACTIVE record", async () => {
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const harness = makeHarness({
      fetchProfile: async () => {
        await gate;
        return { ok: true, url: "https://participant.example/profile", bytes: PROFILE_BYTES };
      },
    });
    const c1 = issueChallenge(harness.registry);
    const c2 = issueChallenge(harness.registry);
    const p1 = submit(harness.registry, makeRequest({ nonce: c1.nonce, idempotencyKey: "same-subject-1" }));
    const p2 = submit(harness.registry, makeRequest({ nonce: c2.nonce, idempotencyKey: "same-subject-2" }));
    await Promise.resolve();
    release?.();
    const [o1, o2] = await Promise.all([p1, p2]);
    expect(o1.ok).toBe(true);
    expect(o2.ok).toBe(true);
    const views = harness.registry.listAcceptances();
    expect(views).toHaveLength(2);
    expect(views.filter((view) => view.lifecycle_state === "ACTIVE")).toHaveLength(1);
    expect(views.filter((view) => view.lifecycle_state === "REVOKED")).toHaveLength(1);
    expect(harness.store.listEvents()).toHaveLength(1);
  });

  uiaTest("the acceptance store bound refuses new registrations without mutating prior state", async () => {
    const harness = makeHarness({ maxAcceptanceRecords: 1 });
    const { outcome: first } = await registerWithChallenge(harness);
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const { outcome: second } = await registerWithChallenge(harness);
    expect(second).toMatchObject({ ok: false, reasons: ["admission_store_full"] });
    const records = harness.store.listRecords();
    expect(records).toHaveLength(1);
    expect(records[0]?.acceptance_id).toBe(first.record.acceptance_id);
    expect(harness.store.listEvents()).toHaveLength(0);
  });

  uiaTest("a different identity version for the same participant does not supersede", async () => {
    const harness = makeHarness();
    const { outcome: first } = await registerWithChallenge(harness);
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const secondVersion = "idv:demo.admission@2";
    const { outcome: second } = await registerWithChallenge(harness, {
      identity_version_id: secondVersion,
      descriptorOverrides: { id: secondVersion },
    });
    expect(second.ok).toBe(true);
    expect(harness.store.listEvents()).toHaveLength(0);
    const views = harness.registry.listAcceptances();
    expect(views.map((view) => view.lifecycle_state)).toEqual(["ACTIVE", "ACTIVE"]);
  });

  uiaTest("operator revocation appends an event, never mutates the record", async () => {
    const harness = makeHarness();
    const { outcome } = await registerWithChallenge(harness);
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    const before = structuredClone(outcome.record);

    const unknown = await harness.registry.revoke({
      acceptance_id: "acceptance:admission:missing",
      reason: "no such record",
    });
    expect(unknown).toMatchObject({ ok: false, reasons: ["acceptance_not_found"] });
    expect(harness.store.listEvents()).toHaveLength(0);

    harness.clock.value = BASE_TIME + 5_000;
    const revoked = await harness.registry.revoke({
      acceptance_id: outcome.record.acceptance_id,
      reason: "operator withdrew the acceptance",
      evidence_refs: ["evidence:operator:2"],
    });
    expect(revoked.ok).toBe(true);
    if (!revoked.ok) return;
    expect(revoked.previous_state).toBe("ACTIVE");
    expect(revoked.lifecycle_state).toBe("REVOKED");
    expect(Object.keys(revoked.event).sort()).toEqual(EVENT_FIELDS);
    expect(revoked.event.transition_reason).toBe("operator withdrew the acceptance");
    expect(revoked.event.evidence_refs).toEqual(["evidence:operator:2"]);
    expect(revoked.event.effective_at).toBe(BASE_TIME + 5_000);
    expect(requireUia().createLocalAcceptanceLifecycleEvent(revoked.event).ok).toBe(true);
    expect(harness.store.listRecords()).toHaveLength(1);
    expect(harness.store.listRecords()[0]).toEqual(before);
    expect(lifecycleStateOf(outcome.record.acceptance_id, harness.store.listEvents())).toBe("REVOKED");

    const again = await harness.registry.revoke({
      acceptance_id: outcome.record.acceptance_id,
      reason: "second revoke",
    });
    expect(again).toMatchObject({ ok: false, reasons: ["acceptance_already_terminated"] });
    expect(harness.store.listEvents()).toHaveLength(1);

    const invalid = await harness.registry.revoke({ acceptance_id: "x" });
    expect(invalid).toMatchObject({ ok: false, reasons: ["invalid_request"] });
  });

  uiaTest("a registration after revocation creates ACTIVE without emitting a revoke event", async () => {
    const harness = makeHarness();
    const { outcome: first } = await registerWithChallenge(harness);
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const revoked = await harness.registry.revoke({
      acceptance_id: first.record.acceptance_id,
      reason: "operator withdrew",
    });
    expect(revoked.ok).toBe(true);
    const eventsBefore = harness.store.listEvents().length;
    const { outcome: second } = await registerWithChallenge(harness);
    expect(second.ok).toBe(true);
    expect(harness.store.listEvents()).toHaveLength(eventsBefore);
    const views = harness.registry.listAcceptances();
    expect(views.map((view) => view.lifecycle_state)).toEqual(["REVOKED", "ACTIVE"]);
  });
});

describe("admission visibility in discover_agents", () => {
  test("discover_agents exposes local acceptance state read-only and additive", async () => {
    const record: AdmissionAcceptanceRecord = {
      acceptance_id: "acceptance:admission:visible",
      subject_version_id: VERSION_ID,
      accepting_domain: GATEWAY_DOMAIN,
      context_scope: "probation",
      grounding_assessments: [],
      decision: "ACCEPTED",
      policy_rule_ref: ADMISSION_POLICY_RULE_REF,
      decided_by_principal: "gateway:admission-verifier",
      decided_at: BASE_TIME,
    };
    const store = new MemoryAdmissionStore();
    store.commit({ record });
    const view: AcceptanceView = acceptanceViews(store)[0] as AcceptanceView;
    expect(view.lifecycle_state).toBe("ACTIVE");

    const server = createGatewayServer({ admissionStore: store });
    const client = new Client({ name: "test-client", version: "0.0.1" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const result = await client.callTool({
        name: "discover_agents",
        arguments: { query: "demo" },
      });
      const payload = JSON.parse(
        ((result.content as unknown as { text: string }[])[0] as { text: string }).text,
      ) as {
        outcome: string;
        limitations: string[];
        local_acceptances: {
          total: number;
          limit: number;
          acceptances: (AcceptanceView & { participant_id?: string })[];
        };
      };
      expect(payload.outcome).toBe("unavailable");
      expect(payload.local_acceptances.total).toBe(1);
      expect(payload.local_acceptances.limit).toBeGreaterThan(0);
      expect(payload.local_acceptances.acceptances).toHaveLength(1);
      const exposed = payload.local_acceptances.acceptances[0];
      expect(exposed?.acceptance_id).toBe(record.acceptance_id);
      expect(exposed?.lifecycle_state).toBe("ACTIVE");
      expect(exposed?.identity_basis).toBe("self_asserted");
      expect(Object.keys(exposed ?? {}).sort()).toEqual(
        [...ACCEPTANCE_FIELDS, "lifecycle_state", "identity_basis"].sort(),
      );
      expect(exposed?.participant_id).toBeUndefined();
      expect(JSON.stringify(payload)).not.toContain("token");
      expect(JSON.stringify(payload)).not.toContain("credential");
      expect(JSON.stringify(payload)).not.toContain("signature");
      expect(JSON.stringify(payload)).not.toContain("public_key");
      expect(payload.limitations.some((line) => line.includes("ranking is not trust"))).toBe(true);
      expect(payload.limitations.some((line) => line.includes("self-declared"))).toBe(true);
    } finally {
      await client.close();
      await server.close();
    }
  });
  test("discover_agents returns only the latest N acceptances with a total count", async () => {
    const store = new MemoryAdmissionStore();
    for (const index of [1, 2, 3]) {
      store.commit({
        record: {
          acceptance_id: `acceptance:admission:${String(index)}`,
          subject_version_id: `idv:demo.admission@${String(index)}`,
          accepting_domain: GATEWAY_DOMAIN,
          context_scope: "probation",
          grounding_assessments: [],
          decision: "ACCEPTED",
          policy_rule_ref: ADMISSION_POLICY_RULE_REF,
          decided_by_principal: "gateway:admission-verifier",
          decided_at: BASE_TIME + index,
        },
      });
    }
    const server = createGatewayServer({ admissionStore: store, admissionDiscoveryLimit: 2 });
    const client = new Client({ name: "test-client", version: "0.0.1" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const result = await client.callTool({ name: "discover_agents", arguments: { query: "demo" } });
      const payload = JSON.parse(
        ((result.content as unknown as { text: string }[])[0] as { text: string }).text,
      ) as {
        local_acceptances: {
          total: number;
          limit: number;
          acceptances: AcceptanceView[];
        };
      };
      expect(payload.local_acceptances.total).toBe(3);
      expect(payload.local_acceptances.limit).toBe(2);
      expect(payload.local_acceptances.acceptances.map((view) => view.acceptance_id)).toEqual([
        "acceptance:admission:3",
        "acceptance:admission:2",
      ]);
      expect(
        payload.local_acceptances.acceptances.every((view) => view.identity_basis === "self_asserted"),
      ).toBe(true);
    } finally {
      await client.close();
      await server.close();
    }
  });
});

describe("admission HTTP endpoints", () => {
  function httpHarness(
    options: {
      readonly fetchProfile?: (homeDomain: string) => Promise<ProfileFetchResult>;
      readonly identityPublicationFetch?: AdmissionIdentityPublicationFetcher;
      readonly operatorToken?: string | null;
    } = {},
  ) {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-admission-http-"));
    const clock = { value: BASE_TIME };
    const logs: Record<string, unknown>[] = [];
    const handler = createHandler(
      {
        cbRepoRoot: "/pins/contract-builder",
        uiaRoot: UIA_ROOT_STRING ?? "/pins/uia",
        auditLedgerPath: path.join(dir, "audit.jsonl"),
        admissionStoreDir: path.join(dir, "admission"),
        now: BASE_TIME,
      },
      {
        env:
          options.operatorToken === null
            ? {}
            : { GATEWAY_ADMISSION_OPERATOR_TOKEN: options.operatorToken ?? OPERATOR_TOKEN },
        admissionNow: () => clock.value,
        profileFetch:
          options.fetchProfile ??
          (async (homeDomain: string) => ({
            ok: true,
            url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
            bytes: PROFILE_BYTES,
          })),
        ...(options.identityPublicationFetch === undefined
          ? {}
          : { identityPublicationFetch: options.identityPublicationFetch }),
        logger: (entry) => logs.push(entry),
      },
    );
    return {
      handler,
      clock,
      logs,
      storeDir: path.join(dir, "admission"),
      cleanup: () => rmSync(dir, { recursive: true, force: true }),
    };
  }

  test("GET /federation/challenge returns only { nonce, expiresAt } and rejects other methods", async () => {
    const harness = httpHarness();
    try {
      const response = await harness.handler(new Request("http://localhost:8080/federation/challenge"));
      expect(response.status).toBe(200);
      const body = (await response.json()) as Record<string, unknown>;
      expect(Object.keys(body).sort()).toEqual(["expiresAt", "nonce"]);
      expect(body.expiresAt).toBe(BASE_TIME + NONCE_TTL_MS);
      expect(typeof body.nonce).toBe("string");
      const wrongMethod = await harness.handler(
        new Request("http://localhost:8080/federation/challenge", { method: "POST" }),
      );
      expect(wrongMethod.status).toBe(405);
    } finally {
      harness.cleanup();
    }
  });

  test("register transport errors are bounded and machine-readable", async () => {
    const harness = httpHarness();
    try {
      const wrongMethod = await harness.handler(new Request("http://localhost:8080/federation/register"));
      expect(wrongMethod.status).toBe(405);

      const wrongType = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "text/plain", authorization: OPERATOR_AUTH },
          body: "{}",
        }),
      );
      expect(wrongType.status).toBe(415);

      const badJson = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: OPERATOR_AUTH },
          body: "{not json",
        }),
      );
      expect(badJson.status).toBe(400);
      expect(((await badJson.json()) as { error: { code: string } }).error.code).toBe("invalid_json");

      const huge = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: OPERATOR_AUTH },
          body: "x".repeat(64 * 1024 + 1),
        }),
      );
      expect(huge.status).toBe(413);
    } finally {
      harness.cleanup();
    }
  });

  test("register is closed with registration_disabled when no operator token is configured", async () => {
    const harness = httpHarness({ operatorToken: null });
    try {
      const challengeResponse = await harness.handler(
        new Request("http://localhost:8080/federation/challenge"),
      );
      expect(challengeResponse.status).toBe(200);
      const response = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: OPERATOR_AUTH },
          body: "{not even parsed",
        }),
      );
      expect(response.status).toBe(503);
      const body = (await response.json()) as {
        error: { code: string; message: string; reasons: string[] };
      };
      expect(body.error.code).toBe("registration_disabled");
      expect(body.error.reasons).toEqual(["registration_disabled"]);
      expect(existsSync(harness.storeDir)).toBe(false);
      expect(JSON.stringify(body)).not.toContain(OPERATOR_TOKEN);
    } finally {
      harness.cleanup();
    }
  });

  uiaTest(
    "register requires the operator bearer token and a valid token returns the §9.1 record",
    async () => {
      const harness = httpHarness();
      try {
        const challengeResponse = await harness.handler(
          new Request("http://localhost:8080/federation/challenge"),
        );
        const challenge = (await challengeResponse.json()) as { nonce: string };
        const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "token-test" });

        const missing = await harness.handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(request),
          }),
        );
        expect(missing.status).toBe(401);
        expect(missing.headers.get("www-authenticate")).toBe("Bearer");
        expect(((await missing.json()) as { error: { code: string } }).error.code).toBe(
          "registration_unauthorized",
        );

        const wrong = await harness.handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { "content-type": "application/json", authorization: "Bearer wrong-token" },
            body: JSON.stringify(request),
          }),
        );
        expect(wrong.status).toBe(401);
        // Failed authorization consumed no nonce and wrote nothing.
        const unused = await harness.handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { "content-type": "application/json", authorization: OPERATOR_AUTH },
            body: JSON.stringify(request),
          }),
        );
        expect(unused.status).toBe(200);
        const record = (await unused.json()) as Record<string, unknown>;
        expect(Object.keys(record).sort()).toEqual(ACCEPTANCE_FIELDS);
        expect(record.context_scope).toBe("probation");
      } finally {
        harness.cleanup();
      }
    },
  );

  uiaTest("register returns the UIA §9.1 record and refusals stay machine-readable", async () => {
    const harness = httpHarness();
    try {
      const challengeResponse = await harness.handler(
        new Request("http://localhost:8080/federation/challenge"),
      );
      const challenge = (await challengeResponse.json()) as { nonce: string; expiresAt: number };
      const request = makeRequest({
        nonce: challenge.nonce,
        idempotencyKey: "http-register-1",
      });
      const response = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: OPERATOR_AUTH },
          body: JSON.stringify(request),
        }),
      );
      expect(response.status).toBe(200);
      const body = (await response.json()) as Record<string, unknown>;
      expect(Object.keys(body).sort()).toEqual(ACCEPTANCE_FIELDS);
      expect(body.context_scope).toBe("probation");

      const stored = acceptanceViews(new FileAdmissionStore(harness.storeDir));
      expect(stored).toHaveLength(1);
      expect(stored[0]?.acceptance_id).toBe(String(body.acceptance_id));
      expect(stored[0]?.lifecycle_state).toBe("ACTIVE");

      const challenge2Response = await harness.handler(
        new Request("http://localhost:8080/federation/challenge"),
      );
      const challenge2 = (await challenge2Response.json()) as { nonce: string };
      const invalidRequest = makeRequest({
        nonce: challenge2.nonce,
        participantRecordOverrides: { id: "participant:wrong" },
      });
      const refusalResponse = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: OPERATOR_AUTH },
          body: JSON.stringify(invalidRequest),
        }),
      );
      expect(refusalResponse.status).toBe(400);
      const refusal = (await refusalResponse.json()) as {
        error: { code: string; message: string; reasons: string[] };
      };
      expect(refusal.error.code).toBe("participant_id_mismatch");
      expect(refusal.error.reasons).toEqual(["participant_id_mismatch"]);
      expect(refusal.error.message.length).toBeGreaterThan(0);
    } finally {
      harness.cleanup();
    }
  });

  uiaTest("HTTP /federation/register accepts a resolved v2 request without an operator token", async () => {
    const harness = httpHarness({
      operatorToken: null,
      identityPublicationFetch: identityFetchFor(),
    });
    try {
      const challengeResponse = await harness.handler(
        new Request("http://localhost:8080/federation/challenge"),
      );
      const challenge = (await challengeResponse.json()) as { nonce: string };
      const request = makeResolvedRequest({
        nonce: challenge.nonce,
        idempotencyKey: "http-resolved-no-token",
      });
      const response = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(request),
        }),
      );
      expect(response.status).toBe(200);
      const body = (await response.json()) as Record<string, unknown>;
      expect(Object.keys(body).sort()).toEqual(ACCEPTANCE_FIELDS);
      expect(body.subject_version_id).toBe(RESOLVED_VERSION_ID);
      expect("identity_basis" in body).toBe(false);

      const stored = acceptanceViews(new FileAdmissionStore(harness.storeDir));
      expect(stored).toHaveLength(1);
      const view = stored[0] as AcceptanceView;
      expect(view.identity_basis).toBe(ADMISSION_RESOLVED_BASIS);
      expect(view.identity_publication_url).toBe(RESOLVED_PUBLICATION_URL);
      expect(view.identity_publication_digest).toBe(
        expectedPublicationDigest(resolvedParticipantRecord(), resolvedDescriptor()),
      );
      expect(view.identity_resolved_at).toBe(BASE_TIME);

      // The v1 inline path on the same tokenless server remains disabled.
      const v1Request = makeRequest({ nonce: "unused", idempotencyKey: "http-v1-disabled" });
      const disabled = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(v1Request),
        }),
      );
      expect(disabled.status).toBe(503);
      expect(((await disabled.json()) as { error: { code: string } }).error.code).toBe(
        "registration_disabled",
      );
    } finally {
      harness.cleanup();
    }
  });

  uiaTest(
    "HTTP registration refuses invalid visibility with the static refusal shape and writes nothing",
    async () => {
      const harness = httpHarness({
        operatorToken: null,
        identityPublicationFetch: identityFetchFor(),
      });
      try {
        const challengeResponse = await harness.handler(
          new Request("http://localhost:8080/federation/challenge"),
        );
        const challenge = (await challengeResponse.json()) as { nonce: string };
        const base = makeResolvedRequest({
          nonce: challenge.nonce,
          idempotencyKey: "http-visibility-invalid",
        });
        for (const bad of ["private", "", null, 1, true, {}, ["public"]]) {
          const response = await harness.handler(
            new Request("http://localhost:8080/federation/register", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ ...base, visibility: bad }),
            }),
          );
          expect(response.status).toBe(400);
          const body = (await response.json()) as {
            error: { code: string; message: string; reasons: string[]; problems?: string[] };
          };
          expect(body.error.code).toBe("invalid_request");
          expect(body.error.reasons).toEqual(["invalid_request"]);
          expect(body.error.message).toBe("The request does not match the admission API shape.");
          expect(body.error.problems?.some((line) => line.includes("visibility"))).toBe(true);
        }
        expect(acceptanceViews(new FileAdmissionStore(harness.storeDir))).toHaveLength(0);

        // A refused parse consumes no nonce: the same challenge still registers.
        const accepted = await harness.handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ ...base, visibility: "public" }),
          }),
        );
        expect(accepted.status).toBe(200);
        const record = (await accepted.json()) as Record<string, unknown>;
        expect(Object.keys(record).sort()).toEqual(ACCEPTANCE_FIELDS);
        const stored = new FileAdmissionStore(harness.storeDir);
        const entries = stored.listVisibility?.() ?? [];
        expect(entries).toHaveLength(1);
        expect(entries[0]).toMatchObject({
          acceptance_id: record.acceptance_id,
          participant_id: RESOLVED_PARTICIPANT_ID,
          visibility: "public",
        });
      } finally {
        harness.cleanup();
      }
    },
  );

  uiaTest("private-address and NXDOMAIN publication failures are indistinguishable to callers", async () => {
    const attempt = async (
      reason: "profile_private_address" | "identity_fetch_failed",
    ): Promise<{
      readonly status: number;
      readonly text: string;
      readonly logs: readonly Record<string, unknown>[];
    }> => {
      const harness = httpHarness({
        operatorToken: null,
        identityPublicationFetch: async () => ({ ok: false, reason }),
      });
      try {
        const challengeResponse = await harness.handler(
          new Request("http://localhost:8080/federation/challenge"),
        );
        const challenge = (await challengeResponse.json()) as { nonce: string };
        const request = makeResolvedRequest({
          nonce: challenge.nonce,
          idempotencyKey: `oracle-${reason}`,
        });
        const response = await harness.handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(request),
          }),
        );
        return { status: response.status, text: await response.text(), logs: harness.logs };
      } finally {
        harness.cleanup();
      }
    };
    const privateAttempt = await attempt("profile_private_address");
    const nxdomainAttempt = await attempt("identity_fetch_failed");
    expect(privateAttempt.status).toBe(422);
    expect(nxdomainAttempt.status).toBe(privateAttempt.status);
    expect(privateAttempt.text).toBe(nxdomainAttempt.text);
    const parsed = JSON.parse(privateAttempt.text) as { error: { code: string; reasons: string[] } };
    expect(parsed.error.code).toBe("identity_fetch_failed");
    expect(parsed.error.reasons).toEqual(["identity_fetch_failed"]);
    expect(
      privateAttempt.logs.some(
        (entry) =>
          entry.route === "/federation" &&
          entry.outcome === "identity_resolution_refused" &&
          entry.reason === "profile_private_address" &&
          entry.reported === "identity_fetch_failed",
      ),
    ).toBe(true);
    expect(
      nxdomainAttempt.logs.some(
        (entry) =>
          entry.route === "/federation" &&
          entry.outcome === "identity_resolution_refused" &&
          entry.reason === "identity_fetch_failed" &&
          entry.reported === "identity_fetch_failed",
      ),
    ).toBe(true);
  });

  uiaTest("an internal admission failure never leaks exception text to the client", async () => {
    const harness = httpHarness({
      fetchProfile: async () => {
        throw new Error("secret /tmp/workspace token=sk-hidden-123");
      },
    });
    try {
      const challengeResponse = await harness.handler(
        new Request("http://localhost:8080/federation/challenge"),
      );
      const challenge = (await challengeResponse.json()) as { nonce: string };
      const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "leak-check" });
      const response = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: OPERATOR_AUTH },
          body: JSON.stringify(request),
        }),
      );
      expect(response.status).toBe(500);
      const text = await response.text();
      expect(text).not.toContain("secret");
      expect(text).not.toContain("/tmp/workspace");
      expect(text).not.toContain("sk-hidden-123");
      expect(text).not.toContain("token");
      const body = JSON.parse(text) as { error: { code: string; message: string } };
      expect(body.error.code).toBe("internal_error");
      expect(body.error.message).toBe("The admission operation could not be completed.");
      expect(harness.logs.some((entry) => entry.route === "/federation")).toBe(true);
    } finally {
      harness.cleanup();
    }
  });
});

describe("resolved identity registration (Slice 2)", () => {
  uiaTest(
    "a participant under its own domain registers without an operator token; basis is resolved and §9.1 stays exact",
    async () => {
      const harness = makeHarness({ operatorToken: null });
      const challenge = issueChallenge(harness.registry);
      const request = makeResolvedRequest({ nonce: challenge.nonce, idempotencyKey: "resolved-first" });
      const outcome = await harness.registry.register(request, null);
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;
      expect(Object.keys(outcome.record).sort()).toEqual(ACCEPTANCE_FIELDS);
      expect(outcome.record.subject_version_id).toBe(RESOLVED_VERSION_ID);
      expect(outcome.record.context_scope).toBe("probation");
      expect(requireUia().createLocalAcceptanceRecord(outcome.record).ok).toBe(true);
      expect("identity_basis" in outcome.record).toBe(false);

      const views = harness.registry.listAcceptances();
      expect(views).toHaveLength(1);
      const view = views[0] as AcceptanceView;
      expect(view.identity_basis).toBe(ADMISSION_RESOLVED_BASIS);
      expect(view.lifecycle_state).toBe("ACTIVE");
      expect(view.identity_publication_url).toBe(RESOLVED_PUBLICATION_URL);
      expect(view.identity_publication_digest).toBe(
        expectedPublicationDigest(resolvedParticipantRecord(), resolvedDescriptor()),
      );
      expect(view.identity_resolved_at).toBe(BASE_TIME);
      expect(Object.keys(view).sort()).toEqual(
        [
          ...ACCEPTANCE_FIELDS,
          "lifecycle_state",
          "identity_basis",
          "identity_publication_url",
          "identity_publication_digest",
          "identity_resolved_at",
        ].sort(),
      );
      expect(harness.identityFetchCalls()).toBe(1);
      expect(harness.fetchCalls()).toBe(1);

      // The stored §9.1 record itself has exactly nine fields; the basis and
      // resolution metadata live in the store's projection sidecar.
      expect(harness.store.listRecords()).toHaveLength(1);
      expect(Object.keys(harness.store.listRecords()[0] ?? {}).sort()).toEqual(ACCEPTANCE_FIELDS);
      expect(harness.store.listProjections?.() ?? []).toEqual([
        {
          acceptance_id: outcome.record.acceptance_id,
          identity_basis: ADMISSION_RESOLVED_BASIS,
          identity_publication_url: RESOLVED_PUBLICATION_URL,
          identity_publication_digest: expectedPublicationDigest(
            resolvedParticipantRecord(),
            resolvedDescriptor(),
          ),
          identity_resolved_at: BASE_TIME,
        },
      ]);
    },
  );

  uiaTest(
    "the v1 inline path stays token-only and self_asserted while v2 works without a token",
    async () => {
      const noToken = makeHarness({ operatorToken: null });
      const v1Challenge = issueChallenge(noToken.registry);
      const v1Request = makeRequest({ nonce: v1Challenge.nonce, idempotencyKey: "v1-no-token" });
      const v1Refused = await noToken.registry.register(v1Request, OPERATOR_AUTH);
      expect(v1Refused).toMatchObject({ ok: false, reasons: ["registration_disabled"] });
      expect(noToken.store.listRecords()).toHaveLength(0);
      // The refused v1 attempt consumed no nonce, so a v2 registration works.
      const resolved = await registerResolved(noToken, { idempotencyKey: "v2-no-token" });
      expect(resolved.outcome.ok).toBe(true);

      const withToken = makeHarness();
      const challenge = issueChallenge(withToken.registry);
      const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "v1-token" });
      const unauthorized = await withToken.registry.register(request, "Bearer wrong-token");
      expect(unauthorized).toMatchObject({ ok: false, reasons: ["registration_unauthorized"] });
      const accepted = await withToken.registry.register(request, OPERATOR_AUTH);
      expect(accepted.ok).toBe(true);
      const view = withToken.registry.listAcceptances()[0] as AcceptanceView;
      expect(view.identity_basis).toBe(ADMISSION_SELF_ASSERTED_BASIS);
      expect(Object.keys(view).sort()).toEqual(
        [...ACCEPTANCE_FIELDS, "lifecycle_state", "identity_basis"].sort(),
      );
    },
  );

  uiaTest(
    "impersonation: a victim participant_id served from an attacker domain is refused with identity_domain_mismatch",
    async () => {
      const attackerDomain = "attacker.example";
      const victimId = "participant:victim.example";
      const attackerPublication = publicationEnvelope(
        resolvedParticipantRecord({ id: `participant:${attackerDomain}`, home_domain: attackerDomain }),
        resolvedDescriptor({ participant_id: `participant:${attackerDomain}` }),
      );
      const harness = makeHarness({
        fetchIdentityPublication: async () => ({
          ok: true,
          url: `https://${attackerDomain}${IDENTITY_PUBLICATION_PATH}`,
          bytes: publicationBytes(attackerPublication),
        }),
      });
      const challenge = issueChallenge(harness.registry);
      const request = makeResolvedRequest({
        participant_id: victimId,
        identity_version_id: "idv:victim.example@1",
        nonce: challenge.nonce,
        idempotencyKey: "impersonation-victim",
      });
      const outcome = await harness.registry.register(request, null);
      expect(outcome).toMatchObject({ ok: false, reasons: ["identity_domain_mismatch"] });
      expect(harness.store.listRecords()).toHaveLength(0);
      expect(harness.store.listEvents()).toHaveLength(0);

      // The same refusal when an attacker-hosted publication names the victim
      // participant in its UIA record.
      const attackerParticipant = resolvedParticipantRecord({
        id: victimId,
        home_domain: attackerDomain,
      });
      const attackerDescriptor = resolvedDescriptor({ participant_id: victimId });
      const namedVictim = makeHarness({
        fetchIdentityPublication: identityFetchFor(
          publicationBytes(publicationEnvelope(attackerParticipant, attackerDescriptor)),
          attackerDomain,
        ),
      });
      const challenge2 = issueChallenge(namedVictim.registry);
      const outcome2 = await namedVictim.registry.register(
        makeResolvedRequest({
          participant_id: `participant:${attackerDomain}`,
          identity_version_id: RESOLVED_VERSION_ID,
          nonce: challenge2.nonce,
          idempotencyKey: "impersonation-named-victim",
        }),
        null,
      );
      expect(outcome2).toMatchObject({ ok: false, reasons: ["identity_domain_mismatch"] });
      expect(namedVictim.store.listRecords()).toHaveLength(0);
    },
  );

  uiaTest("publication from the right host naming another participant is refused", async () => {
    const otherId = "participant:other.example";
    const namingOther = publicationEnvelope(
      resolvedParticipantRecord({ id: otherId }),
      resolvedDescriptor({ participant_id: otherId }),
    );
    const wrongParticipant = makeHarness({
      fetchIdentityPublication: identityFetchFor(publicationBytes(namingOther)),
    });
    const first = await registerResolved(wrongParticipant, { idempotencyKey: "naming-other" });
    expect(first.outcome).toMatchObject({ ok: false, reasons: ["identity_domain_mismatch"] });

    const wrongHome = publicationEnvelope(
      resolvedParticipantRecord({ home_domain: "attacker.example" }),
      resolvedDescriptor(),
    );
    const wrongDomain = makeHarness({
      fetchIdentityPublication: identityFetchFor(publicationBytes(wrongHome)),
    });
    const second = await registerResolved(wrongDomain, { idempotencyKey: "wrong-home-domain" });
    expect(second.outcome).toMatchObject({ ok: false, reasons: ["identity_domain_mismatch"] });
  });

  uiaTest(
    "descriptor id must match the requested identity_version_id and is not negative-cached",
    async () => {
      const publication = publicationEnvelope(
        resolvedParticipantRecord(),
        resolvedDescriptor({ id: "idv:resolved.example@2" }),
      );
      let corrected = false;
      const harness = makeHarness({
        fetchIdentityPublication: async (homeDomain) => {
          if (homeDomain !== RESOLVED_DOMAIN) return { ok: false, reason: "identity_fetch_failed" };
          return {
            ok: true,
            url: `https://${RESOLVED_DOMAIN}${IDENTITY_PUBLICATION_PATH}`,
            bytes: corrected ? publicationBytes() : publicationBytes(publication),
          };
        },
      });
      const first = await registerResolved(harness, { idempotencyKey: "version-mismatch" });
      expect(first.outcome).toMatchObject({ ok: false, reasons: ["identity_version_mismatch"] });
      corrected = true;
      const second = await registerResolved(harness, { idempotencyKey: "version-corrected" });
      expect(second.outcome.ok).toBe(true);
      expect(harness.identityFetchCalls()).toBe(2);
    },
  );

  uiaTest(
    "publication fetch/classification failures collapse to identity_fetch_failed while operator logs keep the precise reason",
    async () => {
      const invalidId = makeHarness();
      const badIdChallenge = issueChallenge(invalidId.registry);
      const badId = await invalidId.registry.register(
        makeResolvedRequest({
          participant_id: "participant:bad..example",
          identity_version_id: RESOLVED_VERSION_ID,
          nonce: badIdChallenge.nonce,
          idempotencyKey: "bad-identity-url",
        }),
        null,
      );
      expect(badId).toMatchObject({ ok: false, reasons: ["identity_url_invalid"] });
      expect(invalidId.identityFetchCalls()).toBe(0);

      for (const reason of [
        "identity_fetch_failed",
        "profile_redirect",
        "profile_private_address",
        "profile_metadata_address",
        "profile_body_too_large",
        "profile_timeout",
        "profile_content_type_invalid",
      ] as const) {
        const harness = makeHarness({
          fetchIdentityPublication: async () => ({ ok: false, reason }),
        });
        const result = await registerResolved(harness, { idempotencyKey: `fetch-${reason}` });
        expect(result.outcome, reason).toMatchObject({
          ok: false,
          reasons: ["identity_fetch_failed"],
        });
        expect(
          harness.identityFailures.some(
            (failure) =>
              failure.stage === "fetch" &&
              failure.reason === reason &&
              failure.reported === "identity_fetch_failed",
          ),
          reason,
        ).toBe(true);
        expect(harness.store.listRecords()).toHaveLength(0);
      }
    },
  );

  uiaTest("unknown fields and invalid publication records are refused on the resolved path", async () => {
    const unknownEnvelope = makeHarness({
      fetchIdentityPublication: identityFetchFor(
        publicationBytes({ ...publicationEnvelope(), unexpected: true }),
      ),
    });
    expect((await registerResolved(unknownEnvelope)).outcome).toMatchObject({
      ok: false,
      reasons: ["identity_publication_invalid"],
    });

    const unknownParticipantField = makeHarness({
      fetchIdentityPublication: identityFetchFor(
        publicationBytes(
          publicationEnvelope(resolvedParticipantRecord({ extra: true }), resolvedDescriptor()),
        ),
      ),
    });
    expect((await registerResolved(unknownParticipantField)).outcome).toMatchObject({
      ok: false,
      reasons: ["participant_record_invalid"],
    });

    const invalidJson = makeHarness({
      fetchIdentityPublication: identityFetchFor(profileBytesOf("{not json")),
    });
    expect((await registerResolved(invalidJson)).outcome).toMatchObject({
      ok: false,
      reasons: ["identity_publication_invalid"],
    });
  });

  uiaTest("resolved path enforces the profile reference rule and canonical profile hash", async () => {
    const missing = makeHarness({
      fetchIdentityPublication: identityFetchFor(
        publicationBytes(
          publicationEnvelope(
            resolvedParticipantRecord(),
            resolvedDescriptor({ declared_protocols: ["mcp"] }),
          ),
        ),
      ),
    });
    const missingResult = await missing.registry.register(
      makeResolvedRequest({
        nonce: issueChallenge(missing.registry).nonce,
        descriptor: resolvedDescriptor({ declared_protocols: ["mcp"] }),
        idempotencyKey: "missing-profile-ref",
      }),
      null,
    );
    expect(missingResult).toMatchObject({ ok: false, reasons: ["identity_profile_ref_missing"] });

    const secondRef = `urn:agent-federation:profile:sha256:${"b".repeat(64)}`;
    const ambiguousDescriptor = resolvedDescriptor({
      declared_protocols: ["mcp", PROFILE_HASH_REF, secondRef],
    });
    const ambiguous = makeHarness({
      fetchIdentityPublication: identityFetchFor(
        publicationBytes(publicationEnvelope(resolvedParticipantRecord(), ambiguousDescriptor)),
      ),
    });
    const ambiguousResult = await ambiguous.registry.register(
      makeResolvedRequest({
        nonce: issueChallenge(ambiguous.registry).nonce,
        descriptor: ambiguousDescriptor,
        idempotencyKey: "ambiguous-profile-ref",
      }),
      null,
    );
    expect(ambiguousResult).toMatchObject({
      ok: false,
      reasons: ["identity_profile_ref_ambiguous"],
    });

    const mismatch = makeHarness({
      fetchProfile: async () => ({
        ok: true,
        url: `https://${RESOLVED_DOMAIN}/.well-known/agent-federation/profile.json`,
        bytes: profileBytesOf(
          '{"profile_version":"0.1.0","role":"gateway","capabilities":[],"interfaces":[],"constraints":{}}',
        ),
      }),
    });
    const mismatchResult = await registerResolved(mismatch, { idempotencyKey: "resolved-hash-mismatch" });
    expect(mismatchResult.outcome).toMatchObject({ ok: false, reasons: ["profile_hash_mismatch"] });
  });

  uiaTest("resolved path accepts profile_ref with Projection v2 and parity with the legacy URN", async () => {
    const profileRefDescriptor = resolvedDescriptor({
      declared_protocols: ["mcp"],
      profile_ref: PROFILE_REFERENCE,
    });
    const modern = makeHarness({
      operatorToken: null,
      fetchIdentityPublication: identityFetchFor(
        publicationBytes(publicationEnvelope(resolvedParticipantRecord(), profileRefDescriptor)),
      ),
    });
    const modernResult = await registerResolved(modern, {
      descriptor: profileRefDescriptor,
      idempotencyKey: "resolved-profile-ref",
    });
    expect(modernResult.outcome.ok).toBe(true);
    if (!modernResult.outcome.ok) return;
    expect(Object.keys(modernResult.outcome.record).sort()).toEqual(ACCEPTANCE_FIELDS);
    expect(modernResult.outcome.record.subject_version_id).toBe(RESOLVED_VERSION_ID);
    const view = modern.registry.listAcceptances()[0] as AcceptanceView;
    expect(view.identity_basis).toBe(ADMISSION_RESOLVED_BASIS);
    expect(view.identity_publication_url).toBe(RESOLVED_PUBLICATION_URL);
    expect(view.identity_publication_digest).toBe(
      expectedPublicationDigest(resolvedParticipantRecord(), profileRefDescriptor),
    );
    expect(Object.keys(view).sort()).toEqual(
      [
        ...ACCEPTANCE_FIELDS,
        "lifecycle_state",
        "identity_basis",
        "identity_publication_url",
        "identity_publication_digest",
        "identity_resolved_at",
      ].sort(),
    );

    const legacy = makeHarness();
    const legacyResult = await registerResolved(legacy, {
      idempotencyKey: "resolved-legacy-parity",
    });
    expect(legacyResult.outcome.ok).toBe(true);
    if (!legacyResult.outcome.ok) return;
    expect(legacyResult.outcome.record.subject_version_id).toBe(
      modernResult.outcome.record.subject_version_id,
    );
    expect(PROFILE_REFERENCE.hash.value).toBe(PROFILE_DIGEST.sha256);
    expect(`urn:agent-federation:profile:sha256:${PROFILE_REFERENCE.hash.value}`).toBe(PROFILE_HASH_REF);
  });

  uiaTest(
    "resolved path rejects both profile sources, malformed profile_ref and profile_ref mismatch",
    async () => {
      const bothDescriptor = resolvedDescriptor({
        declared_protocols: ["mcp", PROFILE_HASH_REF],
        profile_ref: PROFILE_REFERENCE,
      });
      const both = makeHarness({
        fetchIdentityPublication: identityFetchFor(
          publicationBytes(publicationEnvelope(resolvedParticipantRecord(), bothDescriptor)),
        ),
      });
      const bothResult = await registerResolved(both, {
        descriptor: bothDescriptor,
        skipSign: true,
        idempotencyKey: "resolved-both-profile-sources",
      });
      expect(bothResult.outcome).toMatchObject({ ok: false, reasons: ["identity_descriptor_invalid"] });

      const malformedDescriptor = resolvedDescriptor({
        declared_protocols: ["mcp"],
        profile_ref: { ...PROFILE_REFERENCE, hash: { algorithm: "sha256", value: "A".repeat(64) } },
      });
      const malformed = makeHarness({
        fetchIdentityPublication: identityFetchFor(
          publicationBytes(publicationEnvelope(resolvedParticipantRecord(), malformedDescriptor)),
        ),
      });
      const malformedResult = await registerResolved(malformed, {
        descriptor: malformedDescriptor,
        skipSign: true,
        idempotencyKey: "resolved-malformed-profile-ref",
      });
      expect(malformedResult.outcome).toMatchObject({
        ok: false,
        reasons: ["identity_descriptor_invalid"],
      });

      const wrongRefDescriptor = resolvedDescriptor({
        declared_protocols: ["mcp"],
        profile_ref: { ...PROFILE_REFERENCE, hash: { algorithm: "sha256", value: "c".repeat(64) } },
      });
      const mismatch = makeHarness({
        fetchIdentityPublication: identityFetchFor(
          publicationBytes(publicationEnvelope(resolvedParticipantRecord(), wrongRefDescriptor)),
        ),
      });
      const mismatchResult = await registerResolved(mismatch, {
        descriptor: wrongRefDescriptor,
        idempotencyKey: "resolved-profile-ref-mismatch",
      });
      expect(mismatchResult.outcome).toMatchObject({ ok: false, reasons: ["profile_hash_mismatch"] });
      expect(mismatch.store.listRecords()).toHaveLength(0);
    },
  );

  uiaTest("registration v2 signature binds the request fields and descriptor hash", async () => {
    const wrongKey = makeHarness();
    expect((await registerResolved(wrongKey, { signKey: OTHER_KEY })).outcome).toMatchObject({
      ok: false,
      reasons: ["signature_invalid"],
    });

    const noCredentials = resolvedDescriptor({ public_credentials: [] });
    const noKey = makeHarness({
      fetchIdentityPublication: identityFetchFor(
        publicationBytes(publicationEnvelope(resolvedParticipantRecord(), noCredentials)),
      ),
    });
    const noKeyOutcome = await noKey.registry.register(
      makeResolvedRequest({
        nonce: issueChallenge(noKey.registry).nonce,
        descriptor: noCredentials,
        skipSign: true,
        idempotencyKey: "resolved-no-key",
      }),
      null,
    );
    expect(noKeyOutcome).toMatchObject({ ok: false, reasons: ["no_verification_key"] });

    const tamperedHarness = makeHarness();
    const challenge = issueChallenge(tamperedHarness.registry);
    const signed = makeResolvedRequest({ nonce: challenge.nonce, idempotencyKey: "resolved-tamper" });
    const tampered = { ...signed, idempotencyKey: "resolved-tampered" };
    const tamperedOutcome = await tamperedHarness.registry.register(tampered, null);
    expect(tamperedOutcome).toMatchObject({ ok: false, reasons: ["signature_invalid"] });

    const payload = resolvedRegistrationSigningPayload(
      {
        participant_id: RESOLVED_PARTICIPANT_ID,
        identity_version_id: RESOLVED_VERSION_ID,
        nonce: "nonce-1",
        idempotencyKey: "key-1",
        signature: "",
      },
      requireUia().descriptorHash(resolvedDescriptor()),
    );
    const parsedPayload = JSON.parse(new TextDecoder().decode(payload)) as Record<string, unknown>;
    expect(Object.keys(parsedPayload).sort()).toEqual(
      ["type", "participant_id", "identity_version_id", "nonce", "idempotencyKey", "descriptor_hash"].sort(),
    );
    expect(parsedPayload.type).toBe("agent-federation:registration:v2");
  });

  uiaTest("idempotency, positive 300 s cache and negative 60 s cache bound resolution work", async () => {
    const harness = makeHarness();
    const challenge = issueChallenge(harness.registry);
    const request = makeResolvedRequest({
      nonce: challenge.nonce,
      idempotencyKey: "cache-idempotent",
      visibility: "public",
    });
    await registerResolvedAndReplay(harness.registry, request);
    expect(harness.identityFetchCalls()).toBe(1);
    expect(harness.fetchCalls()).toBe(1);

    harness.clock.value = BASE_TIME + 1_000;
    const second = await registerResolved(harness, {
      idempotencyKey: "cache-second",
      visibility: "public",
    });
    expect(second.outcome.ok).toBe(true);
    expect(harness.identityFetchCalls()).toBe(1);
    expect(harness.fetchCalls()).toBe(2);
    expect(harness.store.listRecords()).toHaveLength(2);
    expect(harness.store.listEvents()).toHaveLength(1);

    // The positive TTL is 300 s from resolution and is not silently extended
    // by a cache hit; after it expires the publication is fetched again.
    harness.clock.value = BASE_TIME + 1_000 + IDENTITY_POSITIVE_CACHE_TTL_MS;
    const third = await registerResolved(harness, {
      idempotencyKey: "cache-third",
      visibility: "public",
    });
    expect(third.outcome.ok).toBe(true);
    expect(harness.identityFetchCalls()).toBe(2);

    let available = false;
    let calls = 0;
    harness.clock.value = BASE_TIME;
    const negativeHarness = makeHarness({
      fetchIdentityPublication: async (homeDomain) => {
        calls += 1;
        if (!available || homeDomain !== RESOLVED_DOMAIN) {
          return { ok: false, reason: "identity_fetch_failed" };
        }
        return {
          ok: true,
          url: `https://${RESOLVED_DOMAIN}${IDENTITY_PUBLICATION_PATH}`,
          bytes: publicationBytes(),
        };
      },
    });
    const negativeFirst = await registerResolved(negativeHarness, { idempotencyKey: "neg-1" });
    expect(negativeFirst.outcome).toMatchObject({ ok: false, reasons: ["identity_fetch_failed"] });
    expect(calls).toBe(1);
    available = true;
    const negativeCached = await registerResolved(negativeHarness, { idempotencyKey: "neg-2" });
    expect(negativeCached.outcome).toMatchObject({ ok: false, reasons: ["identity_fetch_failed"] });
    expect(calls).toBe(1);
    negativeHarness.clock.value = BASE_TIME + IDENTITY_NEGATIVE_CACHE_TTL_MS;
    const recovered = await registerResolved(negativeHarness, { idempotencyKey: "neg-3" });
    expect(recovered.outcome.ok).toBe(true);
    expect(calls).toBe(2);
  });

  uiaTest("resolved registrations persist projection metadata without changing the §9.1 record", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-resolved-store-"));
    try {
      const store = new FileAdmissionStore(dir);
      const harness = makeHarness({ store });
      const { outcome } = await registerResolved(harness, { idempotencyKey: "resolved-persist" });
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;
      const lines = readFileSync(store.recordsPath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(lines).toHaveLength(1);
      expect(Object.keys(lines[0] ?? {}).sort()).toEqual(ACCEPTANCE_FIELDS);
      const projectionLines = readFileSync(store.projectionsPath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(projectionLines).toHaveLength(1);
      expect(projectionLines[0]?.identity_basis).toBe(ADMISSION_RESOLVED_BASIS);

      const reloaded = acceptanceViews(new FileAdmissionStore(dir));
      expect(reloaded).toHaveLength(1);
      const view = reloaded[0] as AcceptanceView;
      expect(view.identity_basis).toBe(ADMISSION_RESOLVED_BASIS);
      expect(view.identity_publication_url).toBe(RESOLVED_PUBLICATION_URL);
      expect(view.identity_publication_digest).toBe(
        expectedPublicationDigest(resolvedParticipantRecord(), resolvedDescriptor()),
      );
      expect(view.identity_resolved_at).toBe(BASE_TIME);
      expect(Object.keys(view).sort()).toEqual(
        [
          ...ACCEPTANCE_FIELDS,
          "lifecycle_state",
          "identity_basis",
          "identity_publication_url",
          "identity_publication_digest",
          "identity_resolved_at",
        ].sort(),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  uiaTest("resolved supersede emits one REVOKED per previous acceptance under concurrency", async () => {
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const harness = makeHarness({
      fetchProfile: async () => {
        await gate;
        return {
          ok: true,
          url: `https://${RESOLVED_DOMAIN}/.well-known/agent-federation/profile.json`,
          bytes: PROFILE_BYTES,
        };
      },
    });
    const c1 = issueChallenge(harness.registry);
    const c2 = issueChallenge(harness.registry);
    const p1 = submitResolved(
      harness.registry,
      makeResolvedRequest({
        nonce: c1.nonce,
        idempotencyKey: "resolved-concurrent-1",
        visibility: "public",
      }),
    );
    const p2 = submitResolved(
      harness.registry,
      makeResolvedRequest({
        nonce: c2.nonce,
        idempotencyKey: "resolved-concurrent-2",
        visibility: "public",
      }),
    );
    await Promise.resolve();
    release?.();
    const [o1, o2] = await Promise.all([p1, p2]);
    expect(o1.ok).toBe(true);
    expect(o2.ok).toBe(true);
    const views = harness.registry.listAcceptances();
    expect(views).toHaveLength(2);
    expect(views.filter((view) => view.lifecycle_state === "ACTIVE")).toHaveLength(1);
    expect(views.filter((view) => view.lifecycle_state === "REVOKED")).toHaveLength(1);
    expect(harness.store.listEvents()).toHaveLength(1);
    expect(harness.store.listEvents()[0]?.new_state).toBe("REVOKED");
    expect(harness.store.listProjections?.() ?? []).toHaveLength(2);
  });
});

describe("registration-time visibility (S4a, Issue #123)", () => {
  test("visibility metadata is keyed by acceptance_id, latest wins, and indexes by participant_id", () => {
    const entries: AcceptanceVisibility[] = [
      {
        visibility_id: "visibility:test:1",
        acceptance_id: "acceptance:admission:a1",
        participant_id: "participant:one.example",
        visibility: "public",
      },
      {
        visibility_id: "visibility:test:2",
        acceptance_id: "acceptance:admission:a1",
        participant_id: "participant:one.example",
        visibility: "unlisted",
      },
      {
        visibility_id: "visibility:test:3",
        acceptance_id: "acceptance:admission:a2",
        participant_id: "participant:two.example",
        visibility: "public",
      },
    ];
    const latest = latestVisibilityByAcceptance(entries);
    expect([...latest.keys()].sort()).toEqual(["acceptance:admission:a1", "acceptance:admission:a2"]);
    expect(latest.get("acceptance:admission:a1")?.visibility).toBe("unlisted");
    expect(latest.get("acceptance:admission:a2")?.visibility).toBe("public");
    const index = visibilityByParticipant(entries);
    expect([...index.keys()].sort()).toEqual(["participant:one.example", "participant:two.example"]);
    expect(index.get("participant:one.example")?.map((entry) => entry.visibility)).toEqual(["unlisted"]);
    expect(index.get("participant:two.example")?.map((entry) => entry.visibility)).toEqual(["public"]);
  });

  uiaTest("missing visibility defaults to unlisted and leaves the §9.1 record shape unchanged", async () => {
    const harness = makeHarness();
    const { outcome } = await registerResolved(harness, { idempotencyKey: "visibility-default" });
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    expect(Object.keys(outcome.record).sort()).toEqual(ACCEPTANCE_FIELDS);
    expect(harness.store.listRecords()).toHaveLength(1);
    expect(Object.keys(harness.store.listRecords()[0] ?? {}).sort()).toEqual(ACCEPTANCE_FIELDS);
    const entries = harness.store.listVisibility?.() ?? [];
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      acceptance_id: outcome.record.acceptance_id,
      participant_id: RESOLVED_PARTICIPANT_ID,
      visibility: "unlisted",
    });
    expect(Object.keys(entries[0] ?? {}).sort()).toEqual(
      ["visibility_id", "acceptance_id", "participant_id", "visibility"].sort(),
    );
    const view = harness.registry.listAcceptances()[0] as AcceptanceView;
    expect(Object.keys(view).sort()).toEqual(
      [
        ...ACCEPTANCE_FIELDS,
        "lifecycle_state",
        "identity_basis",
        "identity_publication_url",
        "identity_publication_digest",
        "identity_resolved_at",
      ].sort(),
    );
  });

  uiaTest("explicit public and unlisted values are stored as local metadata", async () => {
    for (const visibility of ["public", "unlisted"] as const) {
      const harness = makeHarness();
      const { outcome } = await registerResolved(harness, {
        idempotencyKey: `visibility-${visibility}`,
        visibility,
      });
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) continue;
      expect(Object.keys(outcome.record).sort()).toEqual(ACCEPTANCE_FIELDS);
      const entries = harness.store.listVisibility?.() ?? [];
      expect(entries).toHaveLength(1);
      expect(entries[0]).toMatchObject({
        acceptance_id: outcome.record.acceptance_id,
        participant_id: RESOLVED_PARTICIPANT_ID,
        visibility,
      });
    }
  });

  uiaTest(
    "invalid visibility is refused with the existing static refusal shape and consumes no nonce",
    async () => {
      const harness = makeHarness();
      const challenge = issueChallenge(harness.registry);
      const base = makeResolvedRequest({
        nonce: challenge.nonce,
        idempotencyKey: "visibility-invalid",
      });
      for (const bad of ["private", "", null, 1, true, {}, ["public"]]) {
        const outcome = await harness.registry.register({ ...base, visibility: bad }, null);
        expect(outcome).toMatchObject({ ok: false, reasons: ["invalid_request"] });
        if (!outcome.ok) {
          expect(outcome.problems?.some((line) => line.includes("visibility"))).toBe(true);
        }
        expect(harness.store.listRecords()).toHaveLength(0);
        expect(harness.store.listVisibility?.() ?? []).toHaveLength(0);
      }
      const accepted = await harness.registry.register({ ...base, visibility: "public" }, null);
      expect(accepted.ok).toBe(true);
      if (accepted.ok) {
        expect(harness.store.listVisibility?.()[0]?.visibility).toBe("public");
      }
    },
  );

  uiaTest(
    "two registrations append two visibility metadata lines persisted beside the §9.1 records",
    async () => {
      const dir = mkdtempSync(path.join(tmpdir(), "tagw-visibility-store-"));
      try {
        const store = new FileAdmissionStore(dir);
        const harness = makeHarness({ store });
        const first = await registerResolved(harness, {
          idempotencyKey: "visibility-file-1",
          visibility: "public",
        });
        const second = await registerResolved(harness, {
          idempotencyKey: "visibility-file-2",
          visibility: "public",
        });
        expect(first.outcome.ok).toBe(true);
        expect(second.outcome.ok).toBe(true);
        if (!first.outcome.ok || !second.outcome.ok) return;
        const lines = readFileSync(store.visibilityPath, "utf8")
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as AcceptanceVisibility);
        expect(lines).toHaveLength(2);
        expect(lines[0]).toMatchObject({
          acceptance_id: first.outcome.record.acceptance_id,
          participant_id: RESOLVED_PARTICIPANT_ID,
          visibility: "public",
        });
        expect(lines[1]).toMatchObject({
          acceptance_id: second.outcome.record.acceptance_id,
          participant_id: RESOLVED_PARTICIPANT_ID,
          visibility: "public",
        });
        const records = readFileSync(store.recordsPath, "utf8")
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as Record<string, unknown>);
        expect(records).toHaveLength(2);
        for (const record of records) expect(Object.keys(record).sort()).toEqual(ACCEPTANCE_FIELDS);

        const reloaded = new FileAdmissionStore(dir);
        expect(reloaded.listVisibility?.()).toEqual(lines);
        expect(acceptanceViews(reloaded)).toHaveLength(2);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  uiaTest("idempotency distinguishes visibility without extending the signed statement", async () => {
    const harness = makeHarness();
    const challenge = issueChallenge(harness.registry);
    const request = makeResolvedRequest({
      nonce: challenge.nonce,
      idempotencyKey: "visibility-idempotent",
      visibility: "unlisted",
    });
    await registerResolvedAndReplay(harness.registry, request);
    expect(harness.store.listVisibility?.()).toHaveLength(1);

    const differentVisibility = { ...request, visibility: "public" as const };
    const conflict = await harness.registry.register(differentVisibility, null);
    expect(conflict).toMatchObject({ ok: false, reasons: ["idempotency_conflict"] });
    expect(harness.store.listRecords()).toHaveLength(1);
    expect(harness.store.listVisibility?.()).toHaveLength(1);
  });

  uiaTest("a visibility metadata append fault recovers atomically with the §9.1 record", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-visibility-fault-"));
    try {
      let failVisibility = true;
      const store = new FileAdmissionStore(dir, {
        onBeforeAppend: (boundary) => {
          if (boundary === "visibility" && failVisibility) {
            failVisibility = false;
            throw new Error("injected fault at visibility");
          }
        },
      });
      const harness = makeHarness({ store });
      const first = await registerResolved(harness, {
        idempotencyKey: "visibility-fault",
        visibility: "public",
      });
      expect(first.outcome).toMatchObject({ ok: false, reasons: ["internal_error"] });

      const recoveredStore = new FileAdmissionStore(dir);
      const recoveredViews = acceptanceViews(recoveredStore);
      expect(recoveredViews).toHaveLength(1);
      expect(Object.keys(recoveredStore.listRecords()[0] ?? {}).sort()).toEqual(ACCEPTANCE_FIELDS);
      const entries = recoveredStore.listVisibility?.() ?? [];
      expect(entries).toHaveLength(1);
      expect(entries[0]).toMatchObject({
        acceptance_id: recoveredViews[0]?.acceptance_id,
        participant_id: RESOLVED_PARTICIPANT_ID,
        visibility: "public",
      });
      expect(new FileAdmissionStore(dir).listVisibility?.()).toEqual(entries);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  uiaTest("a torn trailing visibility line is repaired before replay", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-visibility-torn-"));
    try {
      const store = new FileAdmissionStore(dir);
      const harness = makeHarness({ store });
      const first = await registerResolved(harness, {
        idempotencyKey: "visibility-torn",
        visibility: "public",
      });
      expect(first.outcome.ok).toBe(true);
      appendFileSync(store.visibilityPath, '{"visibility_id":"torn-partial"');
      const reloaded = new FileAdmissionStore(dir);
      const entries = reloaded.listVisibility?.() ?? [];
      expect(entries).toHaveLength(1);
      expect(entries[0]?.visibility).toBe("public");
      expect(acceptanceViews(reloaded)).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("participant opt-out (S4b, Issue #124)", () => {
  const pageQuery = { limit: 20, cursor: null } as const;
  const listing = (store: AdmissionStore) => buildParticipantDirectoryPage(store, pageQuery, GATEWAY_DOMAIN);
  const readLines = (filePath: string): string[] =>
    existsSync(filePath)
      ? readFileSync(filePath, "utf8")
          .split("\n")
          .filter((line) => line.length > 0)
      : [];

  async function registerTwoVersions(
    prefix: string,
    options: { readonly store?: AdmissionStore } = {},
  ): Promise<{
    readonly harness: Harness;
    readonly firstRecord: AdmissionAcceptanceRecord;
    readonly secondRecord: AdmissionAcceptanceRecord;
    readonly secondVersion: string;
    readonly secondDescriptor: Record<string, unknown>;
  }> {
    const secondVersion = "idv:resolved.example@2";
    let publication = publicationBytes(
      publicationEnvelope(resolvedParticipantRecord(), resolvedDescriptor()),
    );
    const harness = makeHarness({
      ...(options.store === undefined ? {} : { store: options.store }),
      fetchIdentityPublication: async (homeDomain: string): Promise<IdentityFetchResult> => {
        if (homeDomain !== RESOLVED_DOMAIN) return { ok: false, reason: "identity_fetch_failed" };
        return {
          ok: true,
          url: `https://${RESOLVED_DOMAIN}${IDENTITY_PUBLICATION_PATH}`,
          bytes: publication,
        };
      },
    });
    const first = await registerResolved(harness, {
      idempotencyKey: `${prefix}-v1`,
      visibility: "public",
    });
    expect(first.outcome.ok).toBe(true);
    if (!first.outcome.ok) throw new Error("first identity version was refused");
    const secondDescriptor = resolvedDescriptor({ id: secondVersion });
    harness.clock.value = BASE_TIME + IDENTITY_POSITIVE_CACHE_TTL_MS + 1_000;
    publication = publicationBytes(publicationEnvelope(resolvedParticipantRecord(), secondDescriptor));
    const second = await registerResolved(harness, {
      identity_version_id: secondVersion,
      descriptor: secondDescriptor,
      idempotencyKey: `${prefix}-v2`,
      visibility: "public",
    });
    expect(second.outcome.ok).toBe(true);
    if (!second.outcome.ok) throw new Error("second identity version was refused");
    return {
      harness,
      firstRecord: first.outcome.record,
      secondRecord: second.outcome.record,
      secondVersion,
      secondDescriptor,
    };
  }

  uiaTest("same subject_version_id opt-out appends unlisted metadata without a record or event", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-optout-same-"));
    try {
      const store = new FileAdmissionStore(dir);
      const harness = makeHarness({ store });
      const first = await registerResolved(harness, {
        idempotencyKey: "optout-same-public",
        visibility: "public",
      });
      expect(first.outcome.ok).toBe(true);
      if (!first.outcome.ok) return;
      expect(listing(store).totalAcceptances).toBe(1);
      const recordsBefore = store.listRecords();
      const eventsBefore = store.listEvents();
      expect(eventsBefore).toHaveLength(0);

      const optOut = await registerResolved(harness, {
        idempotencyKey: "optout-same-unlisted",
        visibility: "unlisted",
      });
      expect(optOut.outcome.ok).toBe(true);
      if (!optOut.outcome.ok) return;
      expect(optOut.outcome.record).toEqual(first.outcome.record);
      expect(Object.keys(optOut.outcome.record).sort()).toEqual(ACCEPTANCE_FIELDS);

      // Frozen §9.1 records and §9.3 lifecycle events are untouched.
      expect(store.listRecords()).toEqual(recordsBefore);
      expect(store.listEvents()).toEqual(eventsBefore);
      for (const record of store.listRecords()) {
        expect(Object.keys(record).sort()).toEqual(ACCEPTANCE_FIELDS);
      }
      expect(store.listProjections?.() ?? []).toHaveLength(1);

      const entries = store.listVisibility?.() ?? [];
      expect(entries).toHaveLength(2);
      expect(entries[0]).toMatchObject({
        acceptance_id: first.outcome.record.acceptance_id,
        participant_id: RESOLVED_PARTICIPANT_ID,
        visibility: "public",
      });
      expect(entries[1]).toMatchObject({
        acceptance_id: first.outcome.record.acceptance_id,
        participant_id: RESOLVED_PARTICIPANT_ID,
        visibility: "unlisted",
      });

      // Listing reflects the hide immediately after the commit.
      expect(listing(store).totalAcceptances).toBe(0);
      expect(listing(store).participants).toEqual([]);

      // Repeating the opt-out with fresh nonce/idempotency key appends nothing.
      const filesBeforeRepeat = {
        records: readLines(store.recordsPath),
        events: readLines(store.eventsPath),
        projections: readLines(store.projectionsPath),
        visibility: readLines(store.visibilityPath),
        transactions: readLines(store.transactionsPath),
      };
      harness.clock.value = BASE_TIME + 500;
      const repeat = await registerResolved(harness, {
        idempotencyKey: "optout-same-repeat",
        visibility: "unlisted",
      });
      expect(repeat.outcome.ok).toBe(true);
      if (repeat.outcome.ok) expect(repeat.outcome.record).toEqual(first.outcome.record);
      expect(readLines(store.recordsPath)).toEqual(filesBeforeRepeat.records);
      expect(readLines(store.eventsPath)).toEqual(filesBeforeRepeat.events);
      expect(readLines(store.projectionsPath)).toEqual(filesBeforeRepeat.projections);
      expect(readLines(store.visibilityPath)).toEqual(filesBeforeRepeat.visibility);
      expect(readLines(store.transactionsPath)).toEqual(filesBeforeRepeat.transactions);
      expect(listing(store).totalAcceptances).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  uiaTest(
    "participant-level hide covers prior identity versions and keeps §9.1 records and events unchanged",
    async () => {
      // A different identity version is a new resolved acceptance; the older
      // version is NOT superseded because supersession is by subject_version_id.
      const { harness, firstRecord, secondRecord, secondVersion, secondDescriptor } =
        await registerTwoVersions("optout-prior");

      expect(harness.store.listRecords()).toHaveLength(2);
      expect(harness.store.listEvents()).toHaveLength(0);
      expect(listing(harness.store).totalAcceptances).toBe(2);
      const recordsBefore = harness.store.listRecords();
      const eventsBefore = harness.store.listEvents();
      const projectionsBefore = harness.store.listProjections?.() ?? [];

      harness.clock.value += 1_000;
      const optOut = await registerResolved(harness, {
        identity_version_id: secondVersion,
        descriptor: secondDescriptor,
        idempotencyKey: "optout-prior-unlisted",
        visibility: "unlisted",
      });
      expect(optOut.outcome.ok).toBe(true);
      if (!optOut.outcome.ok) return;
      expect(optOut.outcome.record).toEqual(secondRecord);

      // §9.1 records, projections and §9.3 events are unchanged.
      expect(harness.store.listRecords()).toEqual(recordsBefore);
      expect(harness.store.listEvents()).toEqual(eventsBefore);
      expect(harness.store.listProjections?.() ?? []).toEqual(projectionsBefore);

      // Same version gets its own unlisted append; the prior version is covered
      // by the participant-level hide, using its participant_id index.
      const latest = latestVisibilityByAcceptance(harness.store.listVisibility?.() ?? []);
      expect(latest.get(firstRecord.acceptance_id)?.visibility).toBe("unlisted");
      expect(latest.get(secondRecord.acceptance_id)?.visibility).toBe("unlisted");
      const index = visibilityByParticipant(harness.store.listVisibility?.() ?? []);
      expect(index.get(RESOLVED_PARTICIPANT_ID)?.map((entry) => entry.visibility)).toEqual([
        "unlisted",
        "unlisted",
      ]);

      // The directory reflects the participant-level hide immediately.
      expect(listing(harness.store).totalAcceptances).toBe(0);

      // A repeat appends nothing and returns the same acceptance.
      const visibilityBeforeRepeat = harness.store.listVisibility?.() ?? [];
      harness.clock.value += 500;
      const repeat = await registerResolved(harness, {
        identity_version_id: secondVersion,
        descriptor: secondDescriptor,
        idempotencyKey: "optout-prior-repeat",
        visibility: "unlisted",
      });
      expect(repeat.outcome.ok).toBe(true);
      if (repeat.outcome.ok) expect(repeat.outcome.record).toEqual(secondRecord);
      expect(harness.store.listRecords()).toEqual(recordsBefore);
      expect(harness.store.listEvents()).toEqual(eventsBefore);
      expect(harness.store.listVisibility?.() ?? []).toEqual(visibilityBeforeRepeat);
    },
  );

  uiaTest("opting out one participant leaves other participants untouched", async () => {
    const otherDomain = "other.example";
    const otherParticipantId = `participant:${otherDomain}`;
    const otherVersionId = `idv:${otherDomain}@1`;
    const otherParticipant = participantRecord({ id: otherParticipantId, home_domain: otherDomain });
    const otherDescriptor = descriptorFor({ id: otherVersionId, participant_id: otherParticipantId });
    const publications = new Map<string, Uint8Array>([
      [
        RESOLVED_DOMAIN,
        publicationBytes(publicationEnvelope(resolvedParticipantRecord(), resolvedDescriptor())),
      ],
      [otherDomain, publicationBytes(publicationEnvelope(otherParticipant, otherDescriptor))],
    ]);
    const harness = makeHarness({
      fetchProfile: async (homeDomain) => {
        if (homeDomain !== RESOLVED_DOMAIN && homeDomain !== otherDomain) {
          return { ok: false, reason: "profile_fetch_failed" };
        }
        return {
          ok: true,
          url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
          bytes: PROFILE_BYTES,
        };
      },
      fetchIdentityPublication: async (homeDomain) => {
        const bytes = publications.get(homeDomain);
        if (bytes === undefined) return { ok: false, reason: "identity_fetch_failed" };
        return {
          ok: true,
          url: `https://${homeDomain}${IDENTITY_PUBLICATION_PATH}`,
          bytes,
        };
      },
    });

    const first = await registerResolved(harness, {
      idempotencyKey: "optout-other-a",
      visibility: "public",
    });
    expect(first.outcome.ok).toBe(true);
    if (!first.outcome.ok) return;
    const other = await registerResolved(harness, {
      participant_id: otherParticipantId,
      identity_version_id: otherVersionId,
      descriptor: otherDescriptor,
      idempotencyKey: "optout-other-b",
      visibility: "public",
    });
    expect(other.outcome.ok).toBe(true);
    if (!other.outcome.ok) return;
    expect(listing(harness.store).totalAcceptances).toBe(2);

    const optOut = await registerResolved(harness, {
      idempotencyKey: "optout-other-a-unlisted",
      visibility: "unlisted",
    });
    expect(optOut.outcome.ok).toBe(true);

    const page = listing(harness.store);
    expect(page.totalAcceptances).toBe(1);
    expect(page.participants.map((row) => row.acceptanceId)).toEqual([other.outcome.record.acceptance_id]);
    const latest = latestVisibilityByAcceptance(harness.store.listVisibility?.() ?? []);
    expect(latest.get(first.outcome.record.acceptance_id)?.visibility).toBe("unlisted");
    expect(latest.get(other.outcome.record.acceptance_id)?.visibility).toBe("public");
  });

  uiaTest("a fault while committing a multi-record hide recovers atomically", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-optout-fault-"));
    try {
      let failSecondVisibility = false;
      const store = new FileAdmissionStore(dir, {
        onBeforeAppend: (boundary) => {
          if (boundary === "visibility" && failSecondVisibility) {
            failSecondVisibility = false;
            throw new Error("injected fault at second visibility append");
          }
        },
      });
      const { harness, firstRecord, secondRecord, secondVersion, secondDescriptor } =
        await registerTwoVersions("optout-fault", { store });
      const recordsBefore = store.listRecords();

      // Fail the second visibility append after the transaction intent landed.
      failSecondVisibility = true;
      const failed = await registerResolved(harness, {
        identity_version_id: secondVersion,
        descriptor: secondDescriptor,
        idempotencyKey: "optout-fault-unlisted",
        visibility: "unlisted",
      });
      expect(failed.outcome).toMatchObject({ ok: false, reasons: ["internal_error"] });

      // Reloading replays the intent and completes both unlisted entries.
      const recovered = new FileAdmissionStore(dir);
      expect(recovered.listRecords()).toEqual(recordsBefore);
      expect(recovered.listEvents()).toHaveLength(0);
      const latest = latestVisibilityByAcceptance(recovered.listVisibility?.() ?? []);
      expect(latest.get(firstRecord.acceptance_id)?.visibility).toBe("unlisted");
      expect(latest.get(secondRecord.acceptance_id)?.visibility).toBe("unlisted");
      expect(listing(recovered).totalAcceptances).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("resolved acceptance visibility in discover_agents", () => {
  test("discover_agents exposes the resolved projection fields read-only", async () => {
    const record: AdmissionAcceptanceRecord = {
      acceptance_id: "acceptance:admission:resolved-visible",
      subject_version_id: RESOLVED_VERSION_ID,
      accepting_domain: GATEWAY_DOMAIN,
      context_scope: "probation",
      grounding_assessments: [],
      decision: "ACCEPTED",
      policy_rule_ref: ADMISSION_POLICY_RULE_REF,
      decided_by_principal: "gateway:admission-verifier",
      decided_at: BASE_TIME,
    };
    const digest = expectedPublicationDigest(resolvedParticipantRecord(), resolvedDescriptor());
    const store = new MemoryAdmissionStore();
    store.commit({
      record,
      projection: {
        acceptance_id: record.acceptance_id,
        identity_basis: ADMISSION_RESOLVED_BASIS,
        identity_publication_url: RESOLVED_PUBLICATION_URL,
        identity_publication_digest: digest,
        identity_resolved_at: BASE_TIME - 5,
      },
    });
    const server = createGatewayServer({ admissionStore: store });
    const client = new Client({ name: "test-client", version: "0.0.1" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const result = await client.callTool({
        name: "discover_agents",
        arguments: { query: "demo" },
      });
      const payload = JSON.parse(
        ((result.content as unknown as { text: string }[])[0] as { text: string }).text,
      ) as {
        limitations: string[];
        local_acceptances: {
          acceptances: AcceptanceView[];
        };
      };
      const exposed = payload.local_acceptances.acceptances[0] as AcceptanceView;
      expect(exposed.identity_basis).toBe(ADMISSION_RESOLVED_BASIS);
      expect(exposed.identity_publication_url).toBe(RESOLVED_PUBLICATION_URL);
      expect(exposed.identity_publication_digest).toBe(digest);
      expect(exposed.identity_resolved_at).toBe(BASE_TIME - 5);
      expect(Object.keys(exposed).sort()).toEqual(
        [
          ...ACCEPTANCE_FIELDS,
          "lifecycle_state",
          "identity_basis",
          "identity_publication_url",
          "identity_publication_digest",
          "identity_resolved_at",
        ].sort(),
      );
      expect(Object.keys(exposed).sort()).not.toContain("participant_record");
      expect(JSON.stringify(payload)).not.toContain("token");
      expect(JSON.stringify(payload)).not.toContain("credential");
      expect(JSON.stringify(payload)).not.toContain("signature");
      expect(JSON.stringify(payload)).not.toContain("public_key");
      expect(payload.limitations.some((line) => line.includes("identity_basis resolved"))).toBe(true);
    } finally {
      await client.close();
      await server.close();
    }
  });
});

describe("resolved registration error and recovery guarantees", () => {
  uiaTest(
    "an internal identity-resolution failure releases the nonce and leaks no exception text",
    async () => {
      let fail = true;
      const harness = makeHarness({
        fetchIdentityPublication: async (homeDomain) => {
          if (fail) throw new Error("secret /tmp/workspace token=sk-hidden-resolved");
          return identityFetchFor()(homeDomain);
        },
      });
      const challenge = issueChallenge(harness.registry);
      const request = makeResolvedRequest({
        nonce: challenge.nonce,
        idempotencyKey: "resolved-internal-retry",
      });
      const first = await harness.registry.register(request, null);
      expect(first).toMatchObject({ ok: false, reasons: ["internal_error"] });
      const serialized = JSON.stringify(first);
      expect(serialized).not.toContain("secret");
      expect(serialized).not.toContain("/tmp/workspace");
      expect(serialized).not.toContain("sk-hidden-resolved");
      expect(serialized).not.toContain("token");
      expect(harness.errors).toHaveLength(1);
      fail = false;
      const retry = await harness.registry.register(request, null);
      expect(retry.ok).toBe(true);
      expect(harness.store.listRecords()).toHaveLength(1);
    },
  );

  uiaTest("a projection append fault recovers atomically with the §9.1 record", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-resolved-projection-fault-"));
    try {
      let failProjection = true;
      const store = new FileAdmissionStore(dir, {
        onBeforeAppend: (boundary) => {
          if (boundary === "projection" && failProjection) {
            failProjection = false;
            throw new Error("injected fault at projection");
          }
        },
      });
      const harness = makeHarness({ store });
      const first = await registerResolved(harness, { idempotencyKey: "projection-fault" });
      expect(first.outcome).toMatchObject({ ok: false, reasons: ["internal_error"] });

      const recoveredStore = new FileAdmissionStore(dir);
      const reloaded = acceptanceViews(recoveredStore);
      expect(reloaded).toHaveLength(1);
      const view = reloaded[0] as AcceptanceView;
      expect(view.identity_basis).toBe(ADMISSION_RESOLVED_BASIS);
      expect(view.identity_publication_url).toBe(RESOLVED_PUBLICATION_URL);
      expect(view.identity_publication_digest).toBe(
        expectedPublicationDigest(resolvedParticipantRecord(), resolvedDescriptor()),
      );
      expect(view.identity_resolved_at).toBe(BASE_TIME);
      expect(Object.keys(recoveredStore.listRecords()[0] ?? {}).sort()).toEqual(ACCEPTANCE_FIELDS);
      expect(recoveredStore.listEvents()).toHaveLength(0);

      // Recovery is idempotent across another reload.
      expect(acceptanceViews(new FileAdmissionStore(dir))).toEqual(reloaded);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("identity resolution cache bounds and expiry", () => {
  function domainFixture(domain: string): {
    readonly participantId: string;
    readonly versionId: string;
    readonly descriptor: Record<string, unknown>;
    readonly bytes: Uint8Array;
  } {
    const participantId = `participant:${domain}`;
    const versionId = `idv:${domain}@1`;
    const participant = resolvedParticipantRecord({ id: participantId, home_domain: domain });
    const descriptor = resolvedDescriptor({ id: versionId, participant_id: participantId });
    return {
      participantId,
      versionId,
      descriptor,
      bytes: publicationBytes(publicationEnvelope(participant, descriptor)),
    };
  }

  async function registerDomain(
    harness: Harness,
    domain: string,
    idempotencyKey: string,
  ): Promise<RegistrationOutcome> {
    const fixture = domainFixture(domain);
    const challenge = issueChallenge(harness.registry);
    const request = makeResolvedRequest({
      participant_id: fixture.participantId,
      identity_version_id: fixture.versionId,
      descriptor: fixture.descriptor,
      nonce: challenge.nonce,
      idempotencyKey,
    });
    return harness.registry.register(request, null);
  }

  uiaTest(
    "positive identity cache is bounded, evicts FIFO and sweeps expired unrevisited entries",
    async () => {
      const publications = new Map<string, Uint8Array>();
      for (const domain of ["p1.example", "p2.example", "p3.example"]) {
        publications.set(domain, domainFixture(domain).bytes);
      }
      const harness = makeHarness({
        maxIdentityPositiveCacheEntries: 2,
        maxIdentityNegativeCacheEntries: 2,
        fetchProfile: async (homeDomain) => ({
          ok: true,
          url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
          bytes: PROFILE_BYTES,
        }),
        fetchIdentityPublication: async (homeDomain) => {
          const bytes = publications.get(homeDomain);
          if (bytes === undefined) return { ok: false, reason: "identity_fetch_failed" };
          return { ok: true, url: `https://${homeDomain}${IDENTITY_PUBLICATION_PATH}`, bytes };
        },
      });
      for (const [index, domain] of ["p1.example", "p2.example", "p3.example"].entries()) {
        const outcome = await registerDomain(harness, domain, `positive-bound-${String(index)}`);
        expect(outcome.ok, domain).toBe(true);
        const counts = harness.registry.identityCacheCounts();
        expect(counts.positive).toBeLessThanOrEqual(2);
        expect(counts.negative).toBe(0);
      }
      expect(harness.identityFetchCalls()).toBe(3);
      expect(harness.registry.identityCacheCounts()).toEqual({ positive: 2, negative: 0 });

      // p1 was evicted by p3 (FIFO); re-registering p1 fetches again and evicts p2.
      const p1Again = await registerDomain(harness, "p1.example", "positive-bound-p1-again");
      expect(p1Again.ok).toBe(true);
      expect(harness.identityFetchCalls()).toBe(4);
      // p3 is still retained and is served from cache without a fetch.
      const p3Cached = await registerDomain(harness, "p3.example", "positive-bound-p3-cached");
      expect(p3Cached.ok).toBe(true);
      expect(harness.identityFetchCalls()).toBe(4);
      expect(harness.registry.identityCacheCounts()).toEqual({ positive: 2, negative: 0 });

      // Expired entries are reclaimed even if their participants are never
      // queried again.
      harness.clock.value = BASE_TIME + IDENTITY_POSITIVE_CACHE_TTL_MS;
      expect(harness.registry.identityCacheCounts()).toEqual({ positive: 0, negative: 0 });
    },
  );

  uiaTest(
    "negative identity cache is bounded, evicts FIFO and sweeps expired unrevisited entries",
    async () => {
      const harness = makeHarness({
        maxIdentityPositiveCacheEntries: 2,
        maxIdentityNegativeCacheEntries: 2,
        fetchIdentityPublication: async () => ({ ok: false, reason: "profile_private_address" }),
      });
      for (const [index, domain] of ["n1.example", "n2.example", "n3.example"].entries()) {
        const outcome = await registerDomain(harness, domain, `negative-bound-${String(index)}`);
        expect(outcome, domain).toMatchObject({ ok: false, reasons: ["identity_fetch_failed"] });
        const counts = harness.registry.identityCacheCounts();
        expect(counts.positive).toBe(0);
        expect(counts.negative).toBeLessThanOrEqual(2);
      }
      expect(harness.identityFetchCalls()).toBe(3);
      expect(harness.registry.identityCacheCounts()).toEqual({ positive: 0, negative: 2 });

      // n1 was evicted by n3; another attempt refetches and evicts n2.
      const n1Again = await registerDomain(harness, "n1.example", "negative-bound-n1-again");
      expect(n1Again).toMatchObject({ ok: false, reasons: ["identity_fetch_failed"] });
      expect(harness.identityFetchCalls()).toBe(4);
      // n3 is still negative-cached: no new fetch is made.
      const n3Cached = await registerDomain(harness, "n3.example", "negative-bound-n3-cached");
      expect(n3Cached).toMatchObject({ ok: false, reasons: ["identity_fetch_failed"] });
      expect(harness.identityFetchCalls()).toBe(4);
      expect(harness.registry.identityCacheCounts()).toEqual({ positive: 0, negative: 2 });

      // Expired entries are reclaimed even if their domains are never queried again.
      harness.clock.value = BASE_TIME + IDENTITY_NEGATIVE_CACHE_TTL_MS;
      expect(harness.registry.identityCacheCounts()).toEqual({ positive: 0, negative: 0 });

      // A long stream of unique domains never grows either cache beyond its bound.
      const streamHarness = makeHarness({
        maxIdentityPositiveCacheEntries: 3,
        maxIdentityNegativeCacheEntries: 3,
        fetchIdentityPublication: async () => ({ ok: false, reason: "identity_fetch_failed" }),
      });
      for (let index = 0; index < 20; index += 1) {
        await registerDomain(streamHarness, `stream${String(index)}.example`, `stream-${String(index)}`);
        const counts = streamHarness.registry.identityCacheCounts();
        expect(counts.negative).toBeLessThanOrEqual(3);
        expect(counts.positive).toBe(0);
      }
      expect(streamHarness.registry.identityCacheCounts()).toEqual({ positive: 0, negative: 3 });
    },
  );

  uiaTest("the negative-cache TTL starts when the fetch completes, not when it begins", async () => {
    let calls = 0;
    const harness = makeHarness({
      fetchIdentityPublication: async (homeDomain) => {
        calls += 1;
        if (calls === 1) {
          // Simulate a 10 s fetch: the 60 s negative TTL must start after it.
          harness.clock.value = BASE_TIME + 10_000;
          return { ok: false, reason: "profile_timeout" };
        }
        return {
          ok: true,
          url: `https://${homeDomain}${IDENTITY_PUBLICATION_PATH}`,
          bytes: publicationBytes(),
        };
      },
    });
    const first = await registerResolved(harness, { idempotencyKey: "ttl-clock-1" });
    expect(first.outcome).toMatchObject({ ok: false, reasons: ["identity_fetch_failed"] });
    expect(calls).toBe(1);

    // BASE_TIME + 65_000 is past the old (start-based) expiry but still inside
    // the post-fetch expiry (BASE_TIME + 10_000 + 60_000).
    harness.clock.value = BASE_TIME + 65_000;
    const cached = await registerResolved(harness, { idempotencyKey: "ttl-clock-2" });
    expect(cached.outcome).toMatchObject({ ok: false, reasons: ["identity_fetch_failed"] });
    expect(calls).toBe(1);

    harness.clock.value = BASE_TIME + 70_000;
    const refreshed = await registerResolved(harness, { idempotencyKey: "ttl-clock-3" });
    expect(refreshed.outcome.ok).toBe(true);
    expect(calls).toBe(2);
  });
});

describe("admission request budget and verified-participant quota (Issue #161)", () => {
  function quotaConfig(
    perParticipantLimit: number,
    participantWindowSeconds = 3600,
    perSourceLimit = 30,
    perSourceWindowSeconds = 60,
  ): AdmissionQuotaConfig {
    return {
      version: ADMISSION_QUOTA_VERSION,
      perSource: { windowSeconds: perSourceWindowSeconds, limit: perSourceLimit },
      perParticipant: { windowSeconds: participantWindowSeconds, limit: perParticipantLimit },
    };
  }

  uiaTest(
    "verified participant quota allows the limit, then refuses with 429 + Retry-After, writes nothing, consumes the nonce and resets",
    async () => {
      const harness = makeHarness({ admissionQuotaConfig: quotaConfig(2) });
      const first = await registerResolved(harness, {
        idempotencyKey: "quota-1",
        visibility: "public",
      });
      expect(first.outcome.ok).toBe(true);
      const second = await registerResolved(harness, {
        idempotencyKey: "quota-2",
        visibility: "public",
      });
      expect(second.outcome.ok).toBe(true);
      expect(harness.fetchCalls()).toBe(2);

      const recordsBefore = harness.store.listRecords().map((record) => record.acceptance_id);
      const eventsBefore = harness.store.listEvents().map((event) => event.event_id);
      const projectionsBefore = (harness.store.listProjections?.() ?? []).map(
        (projection) => projection.acceptance_id,
      );
      const visibilityBefore = (harness.store.listVisibility?.() ?? []).map((entry) => entry.visibility_id);
      expect(recordsBefore).toHaveLength(2);
      expect(eventsBefore).toHaveLength(1);

      const third = await registerResolved(harness, {
        idempotencyKey: "quota-3",
        visibility: "public",
      });
      expect(third.outcome).toMatchObject({ ok: false, reasons: ["admission_quota_exceeded"] });
      if (!third.outcome.ok) {
        expect(third.outcome.reasons).toEqual(["admission_quota_exceeded"]);
        expect(third.outcome.retryAfterSeconds).toBeGreaterThan(0);
        expect(third.outcome.retryAfterSeconds).toBeLessThanOrEqual(3600);
        expect(third.outcome.problems).toBeUndefined();
      }
      expect(admissionRefusalHttpStatus("admission_quota_exceeded")).toBe(429);
      expect(admissionRefusalMessage("admission_quota_exceeded")).toBe(
        "The verified participant has reached its admission quota; retry after the quota window resets.",
      );
      // The refusal happens before the profile fetch and writes no acceptance,
      // lifecycle event, projection or visibility metadata.
      expect(harness.fetchCalls()).toBe(2);
      expect(harness.store.listRecords().map((record) => record.acceptance_id)).toEqual(recordsBefore);
      expect(harness.store.listEvents().map((event) => event.event_id)).toEqual(eventsBefore);
      expect((harness.store.listProjections?.() ?? []).map((projection) => projection.acceptance_id)).toEqual(
        projectionsBefore,
      );
      expect((harness.store.listVisibility?.() ?? []).map((entry) => entry.visibility_id)).toEqual(
        visibilityBefore,
      );

      // The reserved nonce was consumed as a completed refusal.
      const sameNonceFreshKey = makeResolvedRequest({
        nonce: third.request.nonce,
        idempotencyKey: "quota-3-after-refusal",
      });
      const nonceOutcome = await harness.registry.register(sameNonceFreshKey, null);
      expect(nonceOutcome).toMatchObject({ ok: false, reasons: ["nonce_replayed"] });

      // A later window allows the participant again.
      harness.clock.value = BASE_TIME + 3600_000;
      const afterReset = await registerResolved(harness, {
        idempotencyKey: "quota-4",
        visibility: "public",
      });
      expect(afterReset.outcome.ok).toBe(true);
      expect(harness.store.listRecords()).toHaveLength(3);
      expect(harness.store.listEvents()).toHaveLength(2);
    },
  );

  uiaTest(
    "verified participant quota keys by participant_id only: identity versions share it and other participants are separate",
    async () => {
      const version2 = "idv:resolved.example@2";
      const descriptorV2 = resolvedDescriptor({ id: version2 });
      const publicationV1 = publicationBytes();
      const publicationV2 = publicationBytes(publicationEnvelope(resolvedParticipantRecord(), descriptorV2));
      const otherDomain = "other.example";
      const otherParticipantId = `participant:${otherDomain}`;
      const otherVersionId = `idv:${otherDomain}@1`;
      const otherParticipant = participantRecord({
        id: otherParticipantId,
        home_domain: otherDomain,
      });
      const otherDescriptor = descriptorFor({
        id: otherVersionId,
        participant_id: otherParticipantId,
      });
      const otherPublication = publicationBytes(publicationEnvelope(otherParticipant, otherDescriptor));
      let currentResolvedBytes = publicationV1;
      let profileCalls = 0;
      const harness = makeHarness({
        admissionQuotaConfig: quotaConfig(1),
        fetchProfile: async (homeDomain) => {
          profileCalls += 1;
          return {
            ok: true,
            url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
            bytes: PROFILE_BYTES,
          };
        },
        fetchIdentityPublication: async (homeDomain) => {
          if (homeDomain === RESOLVED_DOMAIN) {
            return {
              ok: true,
              url: `https://${RESOLVED_DOMAIN}${IDENTITY_PUBLICATION_PATH}`,
              bytes: currentResolvedBytes,
            };
          }
          if (homeDomain === otherDomain) {
            return {
              ok: true,
              url: `https://${otherDomain}${IDENTITY_PUBLICATION_PATH}`,
              bytes: otherPublication,
            };
          }
          return { ok: false, reason: "identity_fetch_failed" };
        },
      });

      const first = await registerResolved(harness, {
        idempotencyKey: "share-version-1",
        visibility: "public",
      });
      expect(first.outcome.ok).toBe(true);
      expect(profileCalls).toBe(1);

      // Move past the 300 s positive cache without leaving the 3600 s quota window.
      harness.clock.value = BASE_TIME + IDENTITY_POSITIVE_CACHE_TTL_MS;
      currentResolvedBytes = publicationV2;
      const secondVersion = await registerResolved(harness, {
        identity_version_id: version2,
        descriptor: descriptorV2,
        idempotencyKey: "share-version-2",
        visibility: "public",
      });
      expect(secondVersion.outcome).toMatchObject({
        ok: false,
        reasons: ["admission_quota_exceeded"],
      });
      expect(profileCalls).toBe(1);

      // A different participant_id has its own bucket in the same registry/clock.
      const other = await registerResolved(harness, {
        participant_id: otherParticipantId,
        identity_version_id: otherVersionId,
        descriptor: otherDescriptor,
        idempotencyKey: "share-other-participant",
        visibility: "public",
      });
      expect(other.outcome.ok).toBe(true);
      expect(profileCalls).toBe(2);
      expect(harness.store.listRecords()).toHaveLength(2);
    },
  );

  uiaTest(
    "every verified attempt is charged, including post-proof profile fetch, hash and schema refusals",
    async () => {
      const noProfileRefDescriptor = resolvedDescriptor({ declared_protocols: ["mcp"] });
      const wrongHashProfile = profileBytesOf(
        '{"profile_version":"0.1.0","role":"gateway","capabilities":[],"interfaces":[],"constraints":{}}',
      );
      const invalidSchemaProfile = profileBytesOf(
        '{"profile_version":"0.2.0","role":"worker","capabilities":[],"interfaces":[],"constraints":{}}',
      );
      const scenarios: {
        readonly label: string;
        readonly reason: string;
        readonly fetchProfile?: (homeDomain: string) => Promise<ProfileFetchResult>;
        readonly fetchIdentityPublication?: AdmissionIdentityPublicationFetcher;
        readonly request?: Omit<ResolvedRequestOptions, "nonce">;
      }[] = [
        {
          label: "profile fetch failure",
          reason: "profile_fetch_failed",
          fetchProfile: async () => ({ ok: false, reason: "profile_fetch_failed" }),
        },
        {
          label: "profile hash mismatch",
          reason: "profile_hash_mismatch",
          fetchProfile: async (homeDomain) => ({
            ok: true,
            url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
            bytes: wrongHashProfile,
          }),
        },
        {
          label: "profile schema invalid",
          reason: "profile_schema_invalid",
          fetchProfile: async (homeDomain) => ({
            ok: true,
            url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
            bytes: invalidSchemaProfile,
          }),
        },
        {
          label: "missing profile reference",
          reason: "identity_profile_ref_missing",
          fetchIdentityPublication: identityFetchFor(
            publicationBytes(publicationEnvelope(resolvedParticipantRecord(), noProfileRefDescriptor)),
          ),
          request: { descriptor: noProfileRefDescriptor },
        },
      ];

      for (const scenario of scenarios) {
        const harness = makeHarness({
          admissionQuotaConfig: quotaConfig(1),
          ...(scenario.fetchProfile === undefined ? {} : { fetchProfile: scenario.fetchProfile }),
          ...(scenario.fetchIdentityPublication === undefined
            ? {}
            : { fetchIdentityPublication: scenario.fetchIdentityPublication }),
        });
        const first = await registerResolved(harness, {
          ...scenario.request,
          idempotencyKey: `${scenario.label}-1`,
        });
        expect(first.outcome, scenario.label).toMatchObject({
          ok: false,
          reasons: [scenario.reason],
        });
        expect(harness.store.listRecords(), scenario.label).toHaveLength(0);
        const second = await registerResolved(harness, {
          ...scenario.request,
          idempotencyKey: `${scenario.label}-2`,
        });
        expect(second.outcome, scenario.label).toMatchObject({
          ok: false,
          reasons: ["admission_quota_exceeded"],
        });
        expect(harness.store.listRecords(), scenario.label).toHaveLength(0);
        expect(harness.store.listEvents(), scenario.label).toHaveLength(0);
      }
    },
  );

  uiaTest(
    "forged victim names, invalid signatures, invalid bindings and missing keys never charge or reveal the victim bucket",
    async () => {
      // Wrong key: does not charge; victim can still register once; after the
      // bucket is full the forged attempt still gets signature_invalid (no oracle).
      const forged = makeHarness({ admissionQuotaConfig: quotaConfig(1) });
      const wrongKey = await registerResolved(forged, {
        signKey: OTHER_KEY,
        idempotencyKey: "forged-wrong-key",
      });
      expect(wrongKey.outcome).toMatchObject({ ok: false, reasons: ["signature_invalid"] });
      if (!wrongKey.outcome.ok) expect(wrongKey.outcome.retryAfterSeconds).toBeUndefined();
      expect(forged.fetchCalls()).toBe(0);
      const victim = await registerResolved(forged, { idempotencyKey: "victim-legit" });
      expect(victim.outcome.ok).toBe(true);
      const forgedAfterFull = await registerResolved(forged, {
        signKey: OTHER_KEY,
        idempotencyKey: "forged-after-full",
      });
      expect(forgedAfterFull.outcome).toMatchObject({
        ok: false,
        reasons: ["signature_invalid"],
      });
      if (!forgedAfterFull.outcome.ok) {
        expect(forgedAfterFull.outcome.retryAfterSeconds).toBeUndefined();
      }
      const overLimit = await registerResolved(forged, { idempotencyKey: "victim-over" });
      expect(overLimit.outcome).toMatchObject({
        ok: false,
        reasons: ["admission_quota_exceeded"],
      });

      // Invalid binding (publication does not bind to the claimed participant_id)
      // is refused before proof and does not charge; the victim can still register
      // after the negative cache expires inside the same quota window.
      let bindingBytes = publicationBytes(
        publicationEnvelope(
          resolvedParticipantRecord({
            id: "participant:attacker.example",
            home_domain: "attacker.example",
          }),
          resolvedDescriptor(),
        ),
      );
      const binding = makeHarness({
        admissionQuotaConfig: quotaConfig(1),
        fetchIdentityPublication: async (homeDomain) =>
          homeDomain === RESOLVED_DOMAIN
            ? {
                ok: true,
                url: `https://${RESOLVED_DOMAIN}${IDENTITY_PUBLICATION_PATH}`,
                bytes: bindingBytes,
              }
            : { ok: false, reason: "identity_fetch_failed" },
      });
      const mismatch = await registerResolved(binding, { idempotencyKey: "binding-forged" });
      expect(mismatch.outcome).toMatchObject({
        ok: false,
        reasons: ["identity_domain_mismatch"],
      });
      binding.clock.value = BASE_TIME + IDENTITY_NEGATIVE_CACHE_TTL_MS;
      bindingBytes = publicationBytes();
      const bindingVictim = await registerResolved(binding, {
        idempotencyKey: "binding-victim",
      });
      expect(bindingVictim.outcome.ok).toBe(true);

      // No usable verification key is also a pre-charge refusal; the victim can
      // still register after the positive cache expires inside the same window.
      const noCredentials = resolvedDescriptor({ public_credentials: [] });
      let keyBytes = publicationBytes(publicationEnvelope(resolvedParticipantRecord(), noCredentials));
      const noKeyHarness = makeHarness({
        admissionQuotaConfig: quotaConfig(1),
        fetchIdentityPublication: async (homeDomain) =>
          homeDomain === RESOLVED_DOMAIN
            ? {
                ok: true,
                url: `https://${RESOLVED_DOMAIN}${IDENTITY_PUBLICATION_PATH}`,
                bytes: keyBytes,
              }
            : { ok: false, reason: "identity_fetch_failed" },
      });
      const noKey = await registerResolved(noKeyHarness, {
        descriptor: noCredentials,
        skipSign: true,
        idempotencyKey: "forged-no-key",
      });
      expect(noKey.outcome).toMatchObject({ ok: false, reasons: ["no_verification_key"] });
      noKeyHarness.clock.value = BASE_TIME + IDENTITY_POSITIVE_CACHE_TTL_MS;
      keyBytes = publicationBytes();
      const keyVictim = await registerResolved(noKeyHarness, { idempotencyKey: "key-victim" });
      expect(keyVictim.outcome.ok).toBe(true);
    },
  );

  uiaTest("the v1 inline operator path is excluded from the per-participant quota", async () => {
    const harness = makeHarness({ admissionQuotaConfig: quotaConfig(1) });
    const first = await registerWithChallenge(harness, { idempotencyKey: "v1-quota-1" });
    const second = await registerWithChallenge(harness, { idempotencyKey: "v1-quota-2" });
    expect(first.outcome.ok).toBe(true);
    expect(second.outcome.ok).toBe(true);
    expect(harness.store.listRecords()).toHaveLength(2);
  });

  uiaTest(
    "idempotency returns a completed refusal without a second charge, even after the window resets; conflicting bytes keep idempotency_conflict",
    async () => {
      let profileCalls = 0;
      let failProfile = true;
      const harness = makeHarness({
        admissionQuotaConfig: quotaConfig(1),
        fetchProfile: async (homeDomain) => {
          profileCalls += 1;
          if (failProfile) return { ok: false, reason: "profile_fetch_failed" };
          return {
            ok: true,
            url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
            bytes: PROFILE_BYTES,
          };
        },
      });
      const first = await registerResolved(harness, { idempotencyKey: "quota-idem-refusal" });
      expect(first.outcome).toMatchObject({ ok: false, reasons: ["profile_fetch_failed"] });
      expect(profileCalls).toBe(1);

      // Same key and same bytes: completed outcome, no second charge or fetch.
      const replay = await harness.registry.register(first.request, null);
      expect(replay).toEqual(first.outcome);
      expect(profileCalls).toBe(1);

      // Still the completed outcome after the quota window resets.
      harness.clock.value = BASE_TIME + 3600_000;
      failProfile = false;
      const replayAfterReset = await harness.registry.register(first.request, null);
      expect(replayAfterReset).toEqual(first.outcome);
      expect(profileCalls).toBe(1);

      // A fresh key in the reset window is charged normally and succeeds.
      const fresh = await registerResolved(harness, { idempotencyKey: "quota-idem-fresh" });
      expect(fresh.outcome.ok).toBe(true);
      expect(profileCalls).toBe(2);

      // Same key with different bytes is idempotency_conflict before any charge.
      const conflict = await harness.registry.register({ ...fresh.request, visibility: "public" }, null);
      expect(conflict).toMatchObject({ ok: false, reasons: ["idempotency_conflict"] });
      expect(harness.store.listRecords()).toHaveLength(1);
      expect(profileCalls).toBe(2);

      // With budget to spare (limit 2), the conflicting request does not consume
      // a slot: the next fresh-key attempt is still allowed.
      const conflictHarness = makeHarness({ admissionQuotaConfig: quotaConfig(2) });
      const conflictFirst = await registerResolved(conflictHarness, {
        idempotencyKey: "quota-conflict-first",
        visibility: "public",
      });
      expect(conflictFirst.outcome.ok).toBe(true);
      const conflictSecond = await conflictHarness.registry.register(
        { ...conflictFirst.request, visibility: "unlisted" },
        null,
      );
      expect(conflictSecond).toMatchObject({ ok: false, reasons: ["idempotency_conflict"] });
      const afterConflict = await registerResolved(conflictHarness, {
        idempotencyKey: "quota-conflict-after",
        visibility: "public",
      });
      expect(afterConflict.outcome.ok).toBe(true);
      expect(conflictHarness.store.listRecords()).toHaveLength(2);
    },
  );

  uiaTest("concurrent verified requests for one participant cannot exceed the quota", async () => {
    const harness = makeHarness({ admissionQuotaConfig: quotaConfig(3) });
    const requests: ResolvedRegistrationRequest[] = [];
    for (let index = 0; index < 5; index += 1) {
      const challenge = issueChallenge(harness.registry);
      requests.push(
        makeResolvedRequest({
          nonce: challenge.nonce,
          idempotencyKey: `concurrent-quota-${String(index)}`,
          visibility: "public",
        }),
      );
    }
    const outcomes = await Promise.all(requests.map((request) => harness.registry.register(request, null)));
    const accepted = outcomes.filter((outcome) => outcome.ok);
    const refused = outcomes.filter((outcome) => !outcome.ok);
    expect(accepted).toHaveLength(3);
    expect(refused).toHaveLength(2);
    for (const outcome of refused) {
      expect(outcome).toMatchObject({ ok: false, reasons: ["admission_quota_exceeded"] });
    }
    expect(harness.store.listRecords()).toHaveLength(3);
    expect(harness.store.listEvents()).toHaveLength(2);
  });

  uiaTest(
    "HTTP verified-participant quota returns 429 admission_quota_exceeded with Retry-After, writes nothing, and resets",
    async () => {
      const dir = mkdtempSync(path.join(tmpdir(), "tagw-admission-quota-http-"));
      const clock = { value: BASE_TIME };
      let profileFetches = 0;
      const storeDir = path.join(dir, "admission");
      const handler = createHandler(
        {
          cbRepoRoot: "/pins/contract-builder",
          uiaRoot: UIA_ROOT_STRING ?? "/pins/uia",
          auditLedgerPath: path.join(dir, "audit.jsonl"),
          admissionStoreDir: storeDir,
          now: BASE_TIME,
          admissionQuotaConfig: quotaConfig(2, 3600, 100, 60),
        },
        {
          env: {},
          admissionNow: () => clock.value,
          profileFetch: async (homeDomain) => {
            profileFetches += 1;
            return {
              ok: true,
              url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
              bytes: PROFILE_BYTES,
            };
          },
          identityPublicationFetch: identityFetchFor(),
          logger: () => undefined,
        },
      );
      const register = async (request: ResolvedRegistrationRequest): Promise<Response> =>
        handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(request),
          }),
        );
      const challenge = async (): Promise<string> => {
        const response = await handler(new Request("http://localhost:8080/federation/challenge"));
        expect(response.status).toBe(200);
        return ((await response.json()) as { nonce: string }).nonce;
      };
      try {
        const firstRequest = makeResolvedRequest({
          nonce: await challenge(),
          idempotencyKey: "http-quota-1",
          visibility: "public",
        });
        const firstResponse = await register(firstRequest);
        expect(firstResponse.status).toBe(200);
        const firstRecord = (await firstResponse.json()) as { acceptance_id: string };
        expect(profileFetches).toBe(1);

        // Same key + same bytes replays the completed outcome without a second
        // charge (the second distinct verified attempt below must still fit limit 2).
        const replayResponse = await register(firstRequest);
        expect(replayResponse.status).toBe(200);
        expect(((await replayResponse.json()) as { acceptance_id: string }).acceptance_id).toBe(
          firstRecord.acceptance_id,
        );
        expect(profileFetches).toBe(1);

        const secondResponse = await register(
          makeResolvedRequest({
            nonce: await challenge(),
            idempotencyKey: "http-quota-2",
            visibility: "public",
          }),
        );
        expect(secondResponse.status).toBe(200);
        expect(profileFetches).toBe(2);

        const storeBefore = new FileAdmissionStore(storeDir);
        const recordsBefore = storeBefore.listRecords().map((record) => record.acceptance_id);
        const eventsBefore = storeBefore.listEvents().map((event) => event.event_id);
        const projectionsBefore = (storeBefore.listProjections?.() ?? []).map(
          (projection) => projection.acceptance_id,
        );
        const visibilityBefore = (storeBefore.listVisibility?.() ?? []).map((entry) => entry.visibility_id);
        const transactionsBefore = readFileSync(storeBefore.transactionsPath, "utf8");

        const refusedNonce = await challenge();
        const refused = await register(
          makeResolvedRequest({
            nonce: refusedNonce,
            idempotencyKey: "http-quota-3",
            visibility: "public",
          }),
        );
        expect(refused.status).toBe(429);
        expect(refused.headers.get("retry-after")).toBe("3600");
        expect(refused.headers.get("cache-control")).toBe("no-store");
        const refusedText = await refused.text();
        expect(JSON.parse(refusedText)).toEqual({
          error: {
            code: "admission_quota_exceeded",
            message: admissionRefusalMessage("admission_quota_exceeded"),
            reasons: ["admission_quota_exceeded"],
          },
        });
        expect(refusedText).not.toContain(refusedNonce);
        expect(profileFetches).toBe(2);

        const storeAfter = new FileAdmissionStore(storeDir);
        expect(storeAfter.listRecords().map((record) => record.acceptance_id)).toEqual(recordsBefore);
        expect(storeAfter.listEvents().map((event) => event.event_id)).toEqual(eventsBefore);
        expect((storeAfter.listProjections?.() ?? []).map((projection) => projection.acceptance_id)).toEqual(
          projectionsBefore,
        );
        expect((storeAfter.listVisibility?.() ?? []).map((entry) => entry.visibility_id)).toEqual(
          visibilityBefore,
        );
        expect(readFileSync(storeAfter.transactionsPath, "utf8")).toBe(transactionsBefore);

        // The quota refusal consumed the reserved nonce as a completed refusal.
        const replayNonce = await register(
          makeResolvedRequest({
            nonce: refusedNonce,
            idempotencyKey: "http-quota-after-refusal",
          }),
        );
        expect(replayNonce.status).toBe(409);
        expect(((await replayNonce.json()) as { error: { code: string } }).error.code).toBe("nonce_replayed");

        // A fresh challenge after Retry-After succeeds in the next window.
        clock.value = BASE_TIME + 3600_000;
        const freshResponse = await register(
          makeResolvedRequest({
            nonce: await challenge(),
            idempotencyKey: "http-quota-4",
            visibility: "public",
          }),
        );
        expect(freshResponse.status).toBe(200);
        expect(profileFetches).toBe(3);
        expect(new FileAdmissionStore(storeDir).listRecords()).toHaveLength(3);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  uiaTest("HTTP per-source refusal consumes no nonce and starts no identity or profile fetch", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-admission-quota-nonce-"));
    const clock = { value: BASE_TIME };
    const storeDir = path.join(dir, "admission");
    let profileFetches = 0;
    let identityFetches = 0;
    const handler = createHandler(
      {
        cbRepoRoot: "/pins/contract-builder",
        uiaRoot: UIA_ROOT_STRING ?? "/pins/uia",
        auditLedgerPath: path.join(dir, "audit.jsonl"),
        admissionStoreDir: storeDir,
        now: BASE_TIME,
        admissionQuotaConfig: quotaConfig(100, 3600, 2, 60),
      },
      {
        env: {},
        admissionNow: () => clock.value,
        profileFetch: async (homeDomain) => {
          profileFetches += 1;
          return {
            ok: true,
            url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
            bytes: PROFILE_BYTES,
          };
        },
        identityPublicationFetch: async (homeDomain) => {
          identityFetches += 1;
          return identityFetchFor()(homeDomain);
        },
        logger: () => undefined,
      },
    );
    try {
      const challenge = await handler(
        new Request("http://localhost:8080/federation/challenge", {
          headers: { "x-forwarded-for": "198.51.100.30" },
        }),
      );
      expect(challenge.status).toBe(200);
      const nonce = ((await challenge.json()) as { nonce: string }).nonce;

      const sourceB = { "x-forwarded-for": "198.51.100.31" };
      for (let index = 0; index < 2; index += 1) {
        const notJson = await handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: { ...sourceB, "content-type": "text/plain" },
            body: "x",
          }),
        );
        expect(notJson.status).toBe(415);
      }
      const request = makeResolvedRequest({
        nonce,
        idempotencyKey: "source-refusal-keeps-nonce",
      });
      const refused = await handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { ...sourceB, "content-type": "application/json" },
          body: JSON.stringify(request),
        }),
      );
      expect(refused.status).toBe(429);
      expect(((await refused.json()) as { error: { code: string } }).error.code).toBe("too_many_requests");
      expect(identityFetches).toBe(0);
      expect(profileFetches).toBe(0);

      // Same nonce from a source that still has budget registers: the
      // per-source refusal neither consumed it nor started any work.
      const accepted = await handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-forwarded-for": "198.51.100.32",
          },
          body: JSON.stringify(request),
        }),
      );
      expect(accepted.status).toBe(200);
      expect(profileFetches).toBe(1);
      expect(new FileAdmissionStore(storeDir).listRecords()).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  uiaTest(
    "HTTP v1 operator path is per-source limited but not charged to the participant quota",
    async () => {
      const dir = mkdtempSync(path.join(tmpdir(), "tagw-admission-quota-v1-"));
      const clock = { value: BASE_TIME };
      const storeDir = path.join(dir, "admission");
      let profileFetches = 0;
      const handler = createHandler(
        {
          cbRepoRoot: "/pins/contract-builder",
          uiaRoot: UIA_ROOT_STRING ?? "/pins/uia",
          auditLedgerPath: path.join(dir, "audit.jsonl"),
          admissionStoreDir: storeDir,
          now: BASE_TIME,
          admissionQuotaConfig: quotaConfig(1, 3600, 2, 60),
        },
        {
          env: { GATEWAY_ADMISSION_OPERATOR_TOKEN: OPERATOR_TOKEN },
          admissionNow: () => clock.value,
          profileFetch: async (homeDomain) => {
            profileFetches += 1;
            return {
              ok: true,
              url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
              bytes: PROFILE_BYTES,
            };
          },
          identityPublicationFetch: identityFetchFor(),
          logger: () => undefined,
        },
      );
      const challengeFor = async (source: string): Promise<string> => {
        const response = await handler(
          new Request("http://localhost:8080/federation/challenge", {
            headers: { "x-forwarded-for": source },
          }),
        );
        expect(response.status).toBe(200);
        return ((await response.json()) as { nonce: string }).nonce;
      };
      const post = (source: string, request: RegistrationRequest): Promise<Response> =>
        handler(
          new Request("http://localhost:8080/federation/register", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: OPERATOR_AUTH,
              "x-forwarded-for": source,
            },
            body: JSON.stringify(request),
          }),
        );
      try {
        const sourceA = "198.51.100.40";
        const sourceB = "198.51.100.41";
        const first = await post(
          sourceA,
          makeRequest({
            nonce: await challengeFor(sourceA),
            idempotencyKey: "http-v1-quota-1",
          }),
        );
        expect(first.status).toBe(200);
        const second = await post(
          sourceB,
          makeRequest({
            nonce: await challengeFor(sourceB),
            idempotencyKey: "http-v1-quota-2",
          }),
        );
        expect(second.status).toBe(200);
        expect(profileFetches).toBe(2);
        expect(new FileAdmissionStore(storeDir).listRecords()).toHaveLength(2);

        // Source A's two-slot budget is exhausted: the next v1 registration is
        // refused per source before the operator gate/body work.
        const sourceC = "198.51.100.42";
        const third = await post(
          sourceA,
          makeRequest({
            nonce: await challengeFor(sourceC),
            idempotencyKey: "http-v1-quota-3",
          }),
        );
        expect(third.status).toBe(429);
        expect(((await third.json()) as { error: { code: string } }).error.code).toBe("too_many_requests");
        expect(profileFetches).toBe(2);
        expect(new FileAdmissionStore(storeDir).listRecords()).toHaveLength(2);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  uiaTest("HTTP forged victim attempts are not charged and do not reveal the victim bucket", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "tagw-admission-quota-forged-"));
    const clock = { value: BASE_TIME };
    const storeDir = path.join(dir, "admission");
    let profileFetches = 0;
    const handler = createHandler(
      {
        cbRepoRoot: "/pins/contract-builder",
        uiaRoot: UIA_ROOT_STRING ?? "/pins/uia",
        auditLedgerPath: path.join(dir, "audit.jsonl"),
        admissionStoreDir: storeDir,
        now: BASE_TIME,
        admissionQuotaConfig: quotaConfig(1, 3600, 100, 60),
      },
      {
        env: {},
        admissionNow: () => clock.value,
        profileFetch: async (homeDomain) => {
          profileFetches += 1;
          return {
            ok: true,
            url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
            bytes: PROFILE_BYTES,
          };
        },
        identityPublicationFetch: identityFetchFor(),
        logger: () => undefined,
      },
    );
    const challenge = async (): Promise<string> => {
      const response = await handler(new Request("http://localhost:8080/federation/challenge"));
      expect(response.status).toBe(200);
      return ((await response.json()) as { nonce: string }).nonce;
    };
    const register = (request: ResolvedRegistrationRequest): Promise<Response> =>
      handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(request),
        }),
      );
    try {
      const forged = await register(
        makeResolvedRequest({
          nonce: await challenge(),
          idempotencyKey: "forged-http-1",
          signKey: OTHER_KEY,
        }),
      );
      expect(forged.status).toBe(422);
      expect(forged.headers.get("retry-after")).toBeNull();
      expect(((await forged.json()) as { error: { code: string } }).error.code).toBe("signature_invalid");
      expect(profileFetches).toBe(0);

      const legit = await register(
        makeResolvedRequest({
          nonce: await challenge(),
          idempotencyKey: "forged-http-legit",
        }),
      );
      expect(legit.status).toBe(200);
      expect(profileFetches).toBe(1);

      // The victim's bucket is now full, but the forged name still observes
      // only signature_invalid (no quota oracle).
      const forgedAfterFull = await register(
        makeResolvedRequest({
          nonce: await challenge(),
          idempotencyKey: "forged-http-2",
          signKey: OTHER_KEY,
        }),
      );
      expect(forgedAfterFull.status).toBe(422);
      expect(forgedAfterFull.headers.get("retry-after")).toBeNull();
      expect(((await forgedAfterFull.json()) as { error: { code: string } }).error.code).toBe(
        "signature_invalid",
      );

      const overLimit = await register(
        makeResolvedRequest({
          nonce: await challenge(),
          idempotencyKey: "forged-http-over",
        }),
      );
      expect(overLimit.status).toBe(429);
      expect(overLimit.headers.get("retry-after")).toBe("3600");
      expect(((await overLimit.json()) as { error: { code: string } }).error.code).toBe(
        "admission_quota_exceeded",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
