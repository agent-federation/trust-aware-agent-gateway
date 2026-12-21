// Participant admission registry tests (Issue #87, Slice 1).
//
// Exercises the real pinned UIA library for structural validation, §7.1
// descriptor hashing, §9.1 acceptance records and §9.3 lifecycle transitions.
// No test reaches the network: profile fetch is injected; the fetch-safety
// matrix itself lives in tests/federationFetch.test.ts.

import { describe, expect, test } from "bun:test";
import { sign as cryptoSign, generateKeyPairSync, type KeyObject } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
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
  admissionRefusalHttpStatus,
  type FileAdmissionAppendBoundary,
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
import type { ProfileFetchResult } from "../src/federationFetch.js";
import { createGatewayServer } from "../src/mcpServer.js";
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
const OPERATOR_TOKEN = "test-operator-token";
const OPERATOR_AUTH = `Bearer ${OPERATOR_TOKEN}`;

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
    readonly maxOutstandingChallenges?: number;
    readonly maxAcceptanceRecords?: number;
    readonly operatorToken?: string;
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
    operatorToken: options.operatorToken ?? OPERATOR_TOKEN,
    onInternalError: options.onInternalError ?? ((error) => errors.push(error)),
    ...(options.maxOutstandingChallenges === undefined
      ? {}
      : { maxOutstandingChallenges: options.maxOutstandingChallenges }),
    ...(options.maxAcceptanceRecords === undefined
      ? {}
      : { maxAcceptanceRecords: options.maxAcceptanceRecords }),
  });
  return { registry, store, clock, errors, fetchCalls: () => calls };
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
    const first = issueChallenge(harness.registry);
    expect(Object.keys(first).sort()).toEqual(["expiresAt", "nonce"]);
    expect(first.expiresAt).toBe(BASE_TIME + NONCE_TTL_MS);
    expect(first.nonce.length).toBeGreaterThanOrEqual(32);
    const second = issueChallenge(harness.registry);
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
