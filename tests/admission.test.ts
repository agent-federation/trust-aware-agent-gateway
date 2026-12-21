// Participant admission registry tests (Issue #87, Slice 1).
//
// Exercises the real pinned UIA library for structural validation, §7.1
// descriptor hashing, §9.1 acceptance records and §9.3 lifecycle transitions.
// No test reaches the network: profile fetch is injected; the fetch-safety
// matrix itself lives in tests/federationFetch.test.ts.

import { describe, expect, test } from "bun:test";
import { sign as cryptoSign, generateKeyPairSync, type KeyObject } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { defaultUiaRoot, loadUia, type UiaModule } from "../src/adapters/uiaAdapter.js";
import {
  type AcceptanceView,
  ADMISSION_CONTEXT_SCOPE,
  ADMISSION_POLICY_RULE_REF,
  type AdmissionAcceptanceRecord,
  type AdmissionLifecycleEvent,
  AdmissionRegistry,
  type AdmissionStore,
  acceptanceViews,
  FileAdmissionStore,
  isTerminalLifecycleState,
  lifecycleStateOf,
  MemoryAdmissionStore,
  NONCE_TTL_MS,
  parseRegistrationRequest,
  parseRevokeRequest,
  type RegistrationOutcome,
  type RegistrationRequest,
  registrationSigningPayload,
} from "../src/admission.js";
import { createHandler } from "../src/demoServer.js";
import { type ProfileFetchResult, profileBytesOf, profileHashOf } from "../src/federationFetch.js";
import { createGatewayServer } from "../src/mcpServer.js";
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
const PROFILE_BYTES = profileBytesOf(
  '{"profile_version":"0.1.0","role":"worker","capabilities":[],"interfaces":[],"constraints":{}}',
);
const PROFILE_HASH_REF = profileHashOf(PROFILE_BYTES);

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
  readonly fetchCalls: () => number;
}

function makeHarness(
  options: {
    readonly store?: AdmissionStore;
    readonly clock?: { value: number };
    readonly fetchProfile?: (homeDomain: string) => Promise<ProfileFetchResult>;
    readonly onInternalError?: (error: unknown) => void;
  } = {},
): Harness {
  const library = requireUia();
  const store = options.store ?? new MemoryAdmissionStore();
  const clock = options.clock ?? { value: BASE_TIME };
  const errors: unknown[] = [];
  let calls = 0;
  const fetchProfile =
    options.fetchProfile ??
    (async (homeDomain: string): Promise<ProfileFetchResult> => {
      calls += 1;
      if (homeDomain !== HOME_DOMAIN) return { ok: false, reason: "profile_fetch_failed" };
      return {
        ok: true,
        url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
        bytes: PROFILE_BYTES,
      };
    });
  const registry = new AdmissionRegistry({
    store,
    uia: library,
    now: () => clock.value,
    fetchProfile,
    onInternalError: options.onInternalError ?? ((error) => errors.push(error)),
  });
  return { registry, store, clock, errors, fetchCalls: () => calls };
}

async function registerWithChallenge(
  harness: Harness,
  options: Omit<RequestOptions, "nonce"> = {},
): Promise<{ request: RegistrationRequest; outcome: RegistrationOutcome }> {
  const challenge = harness.registry.issueChallenge();
  const request = makeRequest({ ...options, nonce: challenge.nonce });
  const outcome = await harness.registry.register(request);
  return { request, outcome };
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

  test("revoke parsing is strict", () => {
    expect(parseRevokeRequest({ acceptance_id: "a", reason: "why", evidence_refs: ["ref"] }).ok).toBe(true);
    expect(parseRevokeRequest({ acceptance_id: "a", reason: "" }).ok).toBe(false);
    expect(parseRevokeRequest({ acceptance_id: "a", reason: "why", extra: true }).ok).toBe(false);
  });

  test("challenge has the exact { nonce, expiresAt } shape and 120s TTL", () => {
    const harness = makeHarness();
    const first = harness.registry.issueChallenge();
    expect(Object.keys(first).sort()).toEqual(["expiresAt", "nonce"]);
    expect(first.expiresAt).toBe(BASE_TIME + NONCE_TTL_MS);
    expect(first.nonce.length).toBeGreaterThanOrEqual(32);
    const second = harness.registry.issueChallenge();
    expect(second.nonce).not.toBe(first.nonce);
    expect(NONCE_TTL_MS).toBe(120_000);
  });

  uiaTest("unknown and expired nonces are refused with distinct reasons", async () => {
    const harness = makeHarness();
    const unknown = await harness.registry.register(makeRequest({ nonce: "unknown-nonce" }));
    expect(unknown).toMatchObject({ ok: false, reasons: ["nonce_unknown"] });

    const challenge = harness.registry.issueChallenge();
    const request = makeRequest({ nonce: challenge.nonce });
    harness.clock.value = challenge.expiresAt;
    const expired = await harness.registry.register(request);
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
    const challenge = harness.registry.issueChallenge();
    const first = makeRequest({ nonce: challenge.nonce, idempotencyKey: "concurrent-a" });
    const second = makeRequest({ nonce: challenge.nonce, idempotencyKey: "concurrent-b" });
    const pendingFirst = harness.registry.register(first);
    const pendingSecond = harness.registry.register(second);
    await Promise.resolve();
    release?.();
    const [firstOutcome, secondOutcome] = await Promise.all([pendingFirst, pendingSecond]);
    const outcomes = [firstOutcome, secondOutcome];
    expect(outcomes.filter((outcome) => outcome.ok)).toHaveLength(1);
    expect(outcomes.some((outcome) => !outcome.ok && outcome.reasons.includes("nonce_replayed"))).toBe(true);
    expect(fetches).toBe(1);
    expect(harness.store.listRecords()).toHaveLength(1);

    const replay = await harness.registry.register(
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

  uiaTest("the profile document is treated as opaque bytes (no schema validation)", async () => {
    const opaqueBytes = profileBytesOf("not json at all — schema validation is out of scope");
    const opaqueRef = profileHashOf(opaqueBytes);
    const harness = makeHarness({
      fetchProfile: async () => ({
        ok: true,
        url: "https://participant.example/profile",
        bytes: opaqueBytes,
      }),
    });
    const { outcome } = await registerWithChallenge(harness, {
      profileHashRef: opaqueRef,
      descriptorOverrides: { declared_protocols: ["mcp", opaqueRef] },
    });
    expect(outcome.ok).toBe(true);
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

describe("admission idempotency", () => {
  uiaTest("same idempotencyKey + same request returns the same record without new work", async () => {
    const harness = makeHarness();
    const challenge = harness.registry.issueChallenge();
    const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "retry-key" });
    const first = await harness.registry.register(request);
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const second = await harness.registry.register(request);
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
    const challenge = harness.registry.issueChallenge();
    const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "shared-key" });
    const pendingFirst = harness.registry.register(request);
    const pendingSecond = harness.registry.register(request);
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
    const challenge = harness.registry.issueChallenge();
    const firstRequest = makeRequest({ nonce: challenge.nonce, idempotencyKey: "conflict-key" });
    const first = await harness.registry.register(firstRequest);
    expect(first.ok).toBe(true);
    const challenge2 = harness.registry.issueChallenge();
    const different = makeRequest({
      nonce: challenge2.nonce,
      idempotencyKey: "conflict-key",
      participantRecordOverrides: { home_domain: "other.example" },
    });
    const conflict = await harness.registry.register(different);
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
    const challenge = harness.registry.issueChallenge();
    const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "retry-after-error" });
    const first = await harness.registry.register(request);
    expect(first).toMatchObject({ ok: false, reasons: ["internal_error"] });
    expect(JSON.stringify(first)).not.toContain("secret");
    expect(JSON.stringify(first)).not.toContain("token");
    expect(harness.errors).toHaveLength(1);
    fail = false;
    const retry = await harness.registry.register(request);
    expect(retry.ok).toBe(true);
    expect(fetches).toBe(2);
    expect(harness.store.listRecords()).toHaveLength(1);
  });

  uiaTest("a completed refusal consumes the nonce and is idempotently replayed for its key", async () => {
    const harness = makeHarness({
      fetchProfile: async () => ({
        ok: true,
        url: "https://participant.example/profile",
        bytes: profileBytesOf("wrong profile"),
      }),
    });
    const challenge = harness.registry.issueChallenge();
    const request = makeRequest({ nonce: challenge.nonce, idempotencyKey: "refusal-key" });
    const first = await harness.registry.register(request);
    expect(first).toMatchObject({ ok: false, reasons: ["profile_hash_mismatch"] });
    const replaySameKey = await harness.registry.register(request);
    expect(replaySameKey).toEqual(first);
    const newKeySameNonce = await harness.registry.register(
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

    const challenge = harness.registry.issueChallenge();
    const signed = makeRequest({ nonce: challenge.nonce, idempotencyKey: "tamper-key" });
    const tampered = {
      ...signed,
      nonce: "different-nonce",
      identity_version_descriptor: {
        ...signed.identity_version_descriptor,
        version_label: "9.9.9",
      },
    };
    const tamperedOutcome = await harness.registry.register(tampered);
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
    const descriptorOutcome = await harness.registry.register(tamperedDescriptor);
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
        bytes: profileBytesOf("tampered profile bytes"),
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
    store.appendRecord(record);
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
        local_acceptances: (AcceptanceView & { participant_id?: string })[];
      };
      expect(payload.outcome).toBe("unavailable");
      expect(payload.local_acceptances).toHaveLength(1);
      expect(payload.local_acceptances[0]?.acceptance_id).toBe(record.acceptance_id);
      expect(payload.local_acceptances[0]?.lifecycle_state).toBe("ACTIVE");
      expect(Object.keys(payload.local_acceptances[0] ?? {}).sort()).toEqual(
        [...ACCEPTANCE_FIELDS, "lifecycle_state"].sort(),
      );
      expect(payload.local_acceptances[0]?.participant_id).toBeUndefined();
      expect(JSON.stringify(payload)).not.toContain("token");
      expect(JSON.stringify(payload)).not.toContain("credential");
      expect(JSON.stringify(payload)).not.toContain("signature");
      expect(JSON.stringify(payload)).not.toContain("public_key");
      expect(payload.limitations.some((line) => line.includes("ranking is not trust"))).toBe(true);
    } finally {
      await client.close();
      await server.close();
    }
  });
});

describe("admission HTTP endpoints", () => {
  function httpHarness(
    options: { readonly fetchProfile?: (homeDomain: string) => Promise<ProfileFetchResult> } = {},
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
        admissionNow: () => clock.value,
        profileFetch:
          options.fetchProfile ??
          (async (homeDomain: string) => ({
            ok: true,
            url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
            bytes: PROFILE_BYTES,
          })),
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
          headers: { "content-type": "text/plain" },
          body: "{}",
        }),
      );
      expect(wrongType.status).toBe(415);

      const badJson = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{not json",
        }),
      );
      expect(badJson.status).toBe(400);
      expect(((await badJson.json()) as { error: { code: string } }).error.code).toBe("invalid_json");

      const huge = await harness.handler(
        new Request("http://localhost:8080/federation/register", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "x".repeat(64 * 1024 + 1),
        }),
      );
      expect(huge.status).toBe(413);
    } finally {
      harness.cleanup();
    }
  });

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
          headers: { "content-type": "application/json" },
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
          headers: { "content-type": "application/json" },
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
          headers: { "content-type": "application/json" },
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
