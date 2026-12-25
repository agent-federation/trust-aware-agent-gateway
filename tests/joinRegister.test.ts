// Online `join register` tests (Issue #108, S2).
//
// The fake gateway is an in-process Bun HTTP server (and the real
// AdmissionRegistry resolved v2 path where a success/refusal is expected), so
// no test reaches the network. The participant key is generated at runtime
// into a temporary directory; no private key is committed.

import { describe, expect, test } from "bun:test";
import { createPrivateKey, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultUiaRoot, loadUia, type UiaModule } from "../src/adapters/uiaAdapter.js";
import {
  ADMISSION_REFUSAL_REASONS,
  type AdmissionAcceptanceRecord,
  type AdmissionRefusal,
  type AdmissionRefusalReason,
  AdmissionRegistry,
  admissionRefusalHttpStatus,
  admissionRefusalMessage,
  MemoryAdmissionStore,
  type ResolvedRegistrationRequest,
  resolvedRegistrationSigningPayload,
} from "../src/admission.js";
import { parseIdentityPublication } from "../src/identityPublication.js";
import {
  buildJoinInit,
  generateEd25519KeyPair,
  JOIN_IDENTITY_FILE_NAME,
  JOIN_PROFILE_FILE_NAME,
} from "../src/joinInit.js";
import {
  JOIN_REGISTER_MAX_RESPONSE_BYTES,
  type JoinRegisterFetch,
  normalizeJoinGatewayUrl,
  prepareJoinRegistration,
  registerJoin,
} from "../src/joinRegister.js";
import { profileBytesOf } from "../src/participantProfile.js";

const REPO = path.resolve(import.meta.dir, "..");
const UIA_PATH = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO);
const UIA_TEXT = typeof UIA_PATH === "string" ? UIA_PATH : null;
const HAS_UIA = UIA_TEXT !== null && (await Bun.file(path.join(UIA_TEXT, "src", "index.ts")).exists());
const uia: UiaModule | null = HAS_UIA ? await loadUia(REPO, { uiaRoot: UIA_TEXT }) : null;
const gatewayTest = test.skipIf(!HAS_UIA);

const FIXED_NOW = 1_800_000_000_000;
const JOIN_DOMAIN = "join.example";
const PARTICIPANT = `participant:${JOIN_DOMAIN}`;
const VERSION = `idv:${JOIN_DOMAIN}@1`;
const PROFILE_INPUT = profileBytesOf(
  JSON.stringify({
    profile_version: "0.1.0",
    role: "worker",
    capabilities: [],
    interfaces: [],
    constraints: {},
  }),
);
const PROFILE_FIXTURE_PATH = path.join(REPO, "fixtures", "profile", "it-start.json");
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
const PRIVATE_KEY_PEM_MARKER = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");

function requireUia(): UiaModule {
  if (uia === null) throw new Error("UIA checkout unavailable");
  return uia;
}

function buildLocal(overrides: Partial<Parameters<typeof buildJoinInit>[0]> = {}) {
  const keypair = generateEd25519KeyPair();
  const result = buildJoinInit(
    {
      homeDomain: JOIN_DOMAIN,
      profileBytes: PROFILE_INPUT,
      key: keypair.privateKeyPem,
      now: FIXED_NOW,
      ...overrides,
    },
    requireUia(),
  );
  if (!result.ok) throw new Error(`join init failed: ${result.reason}`);
  if (result.privateKeyPem === undefined) throw new Error("test key was not a private key");
  return { built: result, keypair };
}

function parseRequired(bytes: Uint8Array) {
  const parsed = parseIdentityPublication(bytes, requireUia());
  if (!parsed.ok) throw new Error(`identity publication refused: ${parsed.reason}`);
  return parsed;
}

function makeTempDir(): string {
  return mkdtempSync(path.join(tmpdir(), "tagw-join-register-test-"));
}

interface CliResult {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

async function runCli(args: string[], extraEnv: Record<string, string> = {}): Promise<CliResult> {
  const env: Record<string, string> = {
    ...(process.env as Record<string, string>),
    ...(UIA_TEXT === null ? {} : { GATEWAY_UIA_ROOT: UIA_TEXT }),
    ...extraEnv,
  };
  const proc = Bun.spawn([process.execPath, path.join(REPO, "scripts", "join.ts"), ...args], {
    cwd: REPO,
    env,
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, status] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { status, stdout, stderr };
}

function parseCliError(stderr: string): { code: string; message: string } {
  const parsed = JSON.parse(stderr) as { error?: { code?: unknown; message?: unknown } };
  if (typeof parsed.error?.code !== "string" || typeof parsed.error?.message !== "string") {
    throw new Error("CLI stderr is not the static error JSON");
  }
  return { code: parsed.error.code, message: parsed.error.message };
}

async function initJoinFixture(dir: string, outName = "out", keyName = "key.pem") {
  const outDir = path.join(dir, outName);
  const keyPath = path.join(dir, keyName);
  const init = await runCli([
    "init",
    "--domain",
    JOIN_DOMAIN,
    "--out",
    outDir,
    "--profile",
    PROFILE_FIXTURE_PATH,
    "--generate-key",
    keyPath,
  ]);
  expect(init.status).toBe(0);
  return { outDir, keyPath, init };
}

function jsonResponse(status: number, value: unknown): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json" },
  });
}

interface CapturedRequest {
  readonly method: string;
  readonly path: string;
  readonly headers: Record<string, string>;
  readonly rawBody: string;
  readonly body: unknown;
}

async function captureRequest(request: Request): Promise<CapturedRequest> {
  const url = new URL(request.url);
  const headers: Record<string, string> = {};
  for (const [name, value] of request.headers.entries()) headers[name.toLowerCase()] = value;
  const rawBody = request.method === "POST" ? await request.text() : "";
  let body: unknown = null;
  if (rawBody.length > 0) {
    try {
      body = JSON.parse(rawBody);
    } catch {
      body = null;
    }
  }
  return { method: request.method, path: url.pathname, headers, rawBody, body };
}

interface FakeRegistryGateway {
  readonly origin: string;
  readonly registry: AdmissionRegistry;
  readonly requests: CapturedRequest[];
  failNextRegisterWith500(): void;
  stop(): void;
}

interface FakeGatewayOptions {
  readonly homeDomain: string;
  readonly identityBytes: Uint8Array;
  readonly profileBytes: Uint8Array;
  readonly now: () => number;
  readonly operatorToken?: string;
}

function startRegistryGateway(options: FakeGatewayOptions): FakeRegistryGateway {
  const registry = new AdmissionRegistry({
    store: new MemoryAdmissionStore(),
    uia: requireUia(),
    now: options.now,
    ...(options.operatorToken === undefined ? {} : { operatorToken: options.operatorToken }),
    fetchProfile: async (homeDomain: string) => {
      if (homeDomain !== options.homeDomain) return { ok: false, reason: "profile_fetch_failed" };
      return {
        ok: true,
        url: `https://${homeDomain}/.well-known/agent-federation/profile.json`,
        bytes: options.profileBytes,
      };
    },
    fetchIdentityPublication: async (homeDomain: string) => {
      if (homeDomain !== options.homeDomain) return { ok: false, reason: "identity_fetch_failed" };
      return {
        ok: true,
        url: `https://${homeDomain}/.well-known/agent-federation/identity.json`,
        bytes: options.identityBytes,
      };
    },
  });
  const requests: CapturedRequest[] = [];
  let failNextRegister = false;
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const captured = await captureRequest(request);
      requests.push(captured);

      if (captured.path === "/federation/challenge") {
        if (captured.method !== "GET") {
          return jsonResponse(405, { error: { code: "invalid_request", message: "GET only." } });
        }
        const issued = registry.issueChallenge();
        if (!issued.ok) return refusalResponse(issued);
        return jsonResponse(200, { nonce: issued.nonce, expiresAt: issued.expiresAt });
      }
      if (captured.path === "/federation/register") {
        if (captured.method !== "POST") {
          return jsonResponse(405, { error: { code: "invalid_request", message: "POST only." } });
        }
        const mediaType = (request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
        if (mediaType !== "application/json") {
          return jsonResponse(415, { error: { code: "invalid_request", message: "Send application/json." } });
        }
        if (failNextRegister) {
          failNextRegister = false;
          return new Response("", { status: 500 });
        }
        const outcome = await registry.register(captured.body, request.headers.get("authorization"));
        if (!outcome.ok) return refusalResponse(outcome);
        return jsonResponse(200, outcome.record);
      }
      return jsonResponse(404, { error: { code: "invalid_request", message: "Unknown path." } });
    },
  });
  function refusalResponse(outcome: AdmissionRefusal): Response {
    const reasons = outcome.reasons.filter((reason) =>
      (ADMISSION_REFUSAL_REASONS as readonly string[]).includes(reason),
    );
    const primary = reasons[0] ?? "internal_error";
    return jsonResponse(admissionRefusalHttpStatus(primary), {
      error: {
        code: primary,
        message: admissionRefusalMessage(primary),
        reasons: reasons.length > 0 ? reasons : ["internal_error"],
      },
    });
  }
  return {
    origin: `http://127.0.0.1:${String(server.port)}`,
    registry,
    requests,
    failNextRegisterWith500: () => {
      failNextRegister = true;
    },
    stop: () => {
      server.stop(true);
    },
  };
}

interface ScriptedGateway {
  readonly origin: string;
  readonly requests: CapturedRequest[];
  stop(): void;
}

function startScriptedGateway(
  handler: (request: Request, captured: CapturedRequest) => Response | Promise<Response>,
): ScriptedGateway {
  const requests: CapturedRequest[] = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const captured = await captureRequest(request);
      requests.push(captured);
      return handler(request, captured);
    },
  });
  return {
    origin: `http://127.0.0.1:${String(server.port)}`,
    requests,
    stop: () => {
      server.stop(true);
    },
  };
}

function requestBody(captured: CapturedRequest | undefined): ResolvedRegistrationRequest {
  if (captured === undefined || captured.body === null || typeof captured.body !== "object") {
    throw new Error("missing captured registration body");
  }
  return captured.body as ResolvedRegistrationRequest;
}

describe("join register local preparation and gateway validation", () => {
  gatewayTest("prepares a valid local registration and matches the S1 descriptor hash", () => {
    const { built, keypair } = buildLocal();
    const prepared = prepareJoinRegistration(
      {
        homeDomain: JOIN_DOMAIN,
        identityBytes: built.identityBytes,
        profileBytes: built.canonicalProfileBytes,
        key: keypair.privateKeyPem,
        now: FIXED_NOW,
      },
      requireUia(),
    );
    expect(prepared.ok).toBe(true);
    if (!prepared.ok) return;
    expect(prepared.value.homeDomain).toBe(JOIN_DOMAIN);
    expect(prepared.value.participantId).toBe(PARTICIPANT);
    expect(prepared.value.identityVersionId).toBe(VERSION);
    expect(prepared.value.descriptorHash).toBe(built.descriptorHash);
    expect(prepared.value.descriptorHash).toBe(requireUia().descriptorHash(prepared.value.descriptor));
    expect(prepared.value.profileHashRef).toBe(built.profileUrn);
    expect(prepared.value.publicKeyCanonical).toBe(keypair.publicKeyCanonical);
    expect(prepared.value.privateKeyPem).toContain(PRIVATE_KEY_PEM_MARKER);
  });

  gatewayTest("refuses malformed local identity/profile/key inputs without calling the gateway", async () => {
    const { built, keypair } = buildLocal();
    const otherKeypair = generateEd25519KeyPair();
    const requireNoFetch: JoinRegisterFetch = (() => {
      throw new Error("network must not be used for local refusals");
    }) as unknown as JoinRegisterFetch;
    const base = {
      gatewayUrl: "http://127.0.0.1:1",
      homeDomain: JOIN_DOMAIN,
      identityBytes: built.identityBytes,
      profileBytes: built.canonicalProfileBytes,
      key: keypair.privateKeyPem,
      uia: requireUia(),
      fetchImpl: requireNoFetch,
      now: () => FIXED_NOW,
    };
    const cases: Array<[string, Parameters<typeof registerJoin>[0], AdmissionRefusalReason]> = [
      ["malformed domain", { ...base, homeDomain: "not a domain" }, "identity_url_invalid"],
      ["domain binding mismatch", { ...base, homeDomain: "other.example" }, "identity_domain_mismatch"],
      [
        "malformed identity",
        { ...base, identityBytes: new TextEncoder().encode("{}") },
        "identity_publication_invalid",
      ],
      [
        "profile hash mismatch",
        {
          ...base,
          profileBytes: profileBytesOf(
            JSON.stringify({
              profile_version: "0.1.0",
              role: "orchestrator",
              capabilities: [],
              interfaces: [],
              constraints: {},
            }),
          ),
        },
        "profile_hash_mismatch",
      ],
      [
        "malformed profile",
        { ...base, profileBytes: new TextEncoder().encode("{not json") },
        "profile_invalid_json",
      ],
      ["public key cannot sign", { ...base, key: keypair.publicKeyCanonical }, "no_verification_key"],
      [
        "key does not match descriptor credential",
        { ...base, key: otherKeypair.privateKeyPem },
        "no_verification_key",
      ],
      ["blank idempotency key", { ...base, idempotencyKey: "   " }, "invalid_request"],
      ["overlong idempotency key", { ...base, idempotencyKey: "x".repeat(129) }, "invalid_request"],
    ];
    for (const [label, options, reason] of cases) {
      const outcome = await registerJoin(options);
      expect(outcome.ok, label).toBe(false);
      if (outcome.ok) continue;
      expect(outcome.reason, label).toBe(reason);
      expect(outcome.message.length, label).toBeGreaterThan(0);
    }
  });

  test("accepts only a bare http(s) gateway origin and forms the two fixed URLs", () => {
    expect(normalizeJoinGatewayUrl("https://gateway.zae.life")).toEqual({
      ok: true,
      value: {
        origin: "https://gateway.zae.life",
        challengeUrl: "https://gateway.zae.life/federation/challenge",
        registerUrl: "https://gateway.zae.life/federation/register",
      },
    });
    expect(normalizeJoinGatewayUrl("http://127.0.0.1:8080/")).toEqual({
      ok: true,
      value: {
        origin: "http://127.0.0.1:8080",
        challengeUrl: "http://127.0.0.1:8080/federation/challenge",
        registerUrl: "http://127.0.0.1:8080/federation/register",
      },
    });
    for (const bad of [
      "not a url",
      "ftp://gateway.example",
      "https://user:pass@gateway.example",
      "https://gateway.example/base",
      "https://gateway.example/?x=1",
      "https://gateway.example/#frag",
    ]) {
      const result = normalizeJoinGatewayUrl(bad);
      expect(result.ok, bad).toBe(false);
      if (!result.ok) expect(result.reason).toBe("invalid_request");
    }
  });
});

describe("join register against a fake gateway (resolved v2)", () => {
  gatewayTest(
    "registers the S1 output and signs the exact statement accepted by AdmissionRegistry",
    async () => {
      const { built, keypair } = buildLocal();
      const gateway = startRegistryGateway({
        homeDomain: built.homeDomain,
        identityBytes: built.identityBytes,
        profileBytes: built.canonicalProfileBytes,
        now: () => FIXED_NOW,
      });
      try {
        const outcome = await registerJoin({
          gatewayUrl: gateway.origin,
          homeDomain: built.homeDomain,
          identityBytes: built.identityBytes,
          profileBytes: built.canonicalProfileBytes,
          key: keypair.privateKeyPem,
          uia: requireUia(),
          now: () => FIXED_NOW,
        });
        expect(outcome.ok).toBe(true);
        if (!outcome.ok) return;
        expect(outcome.gateway).toBe(gateway.origin);
        expect(outcome.homeDomain).toBe(JOIN_DOMAIN);
        expect(outcome.participantId).toBe(PARTICIPANT);
        expect(outcome.identityVersionId).toBe(VERSION);
        expect(outcome.descriptorHash).toBe(built.descriptorHash);
        expect(outcome.record.decision).toBe("ACCEPTED");
        expect(outcome.record.subject_version_id).toBe(VERSION);
        expect(Object.keys(outcome.record).sort()).toEqual(ACCEPTANCE_FIELDS);

        // Exactly the two documented endpoints, no operator token/header, no
        // inline v1 fields, and the exact five-field v2 body.
        expect(gateway.requests.map((request) => `${request.method} ${request.path}`)).toEqual([
          "GET /federation/challenge",
          "POST /federation/register",
        ]);
        for (const request of gateway.requests) {
          expect(request.headers.authorization).toBeUndefined();
        }
        const post = gateway.requests[1];
        const body = requestBody(post);
        expect(Object.keys(body).sort()).toEqual([
          "idempotencyKey",
          "identity_version_id",
          "nonce",
          "participant_id",
          "signature",
        ]);
        expect(body.participant_id).toBe(PARTICIPANT);
        expect(body.identity_version_id).toBe(VERSION);
        expect(post?.rawBody).not.toContain("participant_record");
        expect(post?.rawBody).not.toContain("identity_version_descriptor");
        expect(post?.rawBody).not.toContain("profileHashRef");
        expect(post?.rawBody).not.toContain(PRIVATE_KEY_PEM_MARKER);

        // Independent parity check: descriptor hash and signature verify over the
        // same canonical payload the gateway verifier uses.
        const parsed = parseIdentityPublication(built.identityBytes, requireUia());
        expect(parsed.ok).toBe(true);
        if (!parsed.ok) return;
        expect(body.nonce.length).toBeGreaterThan(0);
        expect(outcome.descriptorHash).toBe(requireUia().descriptorHash(parsed.descriptor));
        const payload = resolvedRegistrationSigningPayload({ ...body, signature: "" }, parsed.descriptorHash);
        const privateKey = createPrivateKey(keypair.privateKeyPem);
        const publicKey = createPublicKey(privateKey);
        const signatureBytes = Buffer.from(body.signature, "base64url");
        expect(signatureBytes.length).toBe(64);
        expect(cryptoVerify(null, Buffer.from(payload), publicKey, signatureBytes)).toBe(true);

        // The existing verifier stored exactly one resolved acceptance.
        const views = gateway.registry.listAcceptances();
        expect(views).toHaveLength(1);
        expect(views[0]?.identity_basis).toBe("resolved");
        expect(views[0]?.acceptance_id).toBe(outcome.record.acceptance_id);
        expect(views[0]?.subject_version_id).toBe(VERSION);
      } finally {
        gateway.stop();
      }
    },
  );

  gatewayTest("retries a lost/500 register response with the same nonce, key and signature", async () => {
    const { built, keypair } = buildLocal();
    const gateway = startRegistryGateway({
      homeDomain: built.homeDomain,
      identityBytes: built.identityBytes,
      profileBytes: built.canonicalProfileBytes,
      now: () => FIXED_NOW,
    });
    try {
      gateway.failNextRegisterWith500();
      const outcome = await registerJoin({
        gatewayUrl: gateway.origin,
        homeDomain: built.homeDomain,
        identityBytes: built.identityBytes,
        profileBytes: built.canonicalProfileBytes,
        key: keypair.privateKeyPem,
        uia: requireUia(),
        now: () => FIXED_NOW,
        sleep: async () => undefined,
      });
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;

      const posts = gateway.requests.filter((request) => request.path === "/federation/register");
      expect(posts).toHaveLength(2);
      expect(posts[0]?.rawBody).toBe(posts[1]?.rawBody);
      const first = requestBody(posts[0]);
      const second = requestBody(posts[1]);
      expect(second.nonce).toBe(first.nonce);
      expect(second.idempotencyKey).toBe(first.idempotencyKey);
      expect(second.signature).toBe(first.signature);
      // The gateway committed once; the retry returned the same record.
      expect(gateway.registry.listAcceptances()).toHaveLength(1);
      expect(gateway.registry.listAcceptances()[0]?.acceptance_id).toBe(outcome.record.acceptance_id);
    } finally {
      gateway.stop();
    }
  });

  gatewayTest(
    "retries after a dropped transport response and returns the already-committed record",
    async () => {
      const { built, keypair } = buildLocal();
      const gateway = startRegistryGateway({
        homeDomain: built.homeDomain,
        identityBytes: built.identityBytes,
        profileBytes: built.canonicalProfileBytes,
        now: () => FIXED_NOW,
      });
      try {
        let dropFirstRegisterResponse = true;
        const fetchImpl: JoinRegisterFetch = async (input, init) => {
          const response = await fetch(input, init);
          if (dropFirstRegisterResponse && String(input).endsWith("/federation/register")) {
            dropFirstRegisterResponse = false;
            throw new TypeError("simulated dropped response");
          }
          return response;
        };
        const outcome = await registerJoin({
          gatewayUrl: gateway.origin,
          homeDomain: built.homeDomain,
          identityBytes: built.identityBytes,
          profileBytes: built.canonicalProfileBytes,
          key: keypair.privateKeyPem,
          uia: requireUia(),
          fetchImpl,
          now: () => FIXED_NOW,
          sleep: async () => undefined,
        });
        expect(outcome.ok).toBe(true);
        if (!outcome.ok) return;
        const posts = gateway.requests.filter((request) => request.path === "/federation/register");
        expect(posts).toHaveLength(2);
        expect(posts[0]?.rawBody).toBe(posts[1]?.rawBody);
        expect(gateway.registry.listAcceptances()).toHaveLength(1);
        expect(gateway.registry.listAcceptances()[0]?.acceptance_id).toBe(outcome.record.acceptance_id);
      } finally {
        gateway.stop();
      }
    },
  );

  gatewayTest(
    "maps gateway refusals to the existing static vocabulary without echoing server text",
    async () => {
      const { built, keypair } = buildLocal();
      const refusalReasons = [
        "nonce_unknown",
        "nonce_expired",
        "nonce_replayed",
        "signature_invalid",
        "idempotency_conflict",
        "challenge_capacity_exhausted",
        "registration_disabled",
        "profile_hash_mismatch",
      ] as const;
      for (const reason of refusalReasons) {
        let challengeIssued = false;
        const gateway = startScriptedGateway((request, captured) => {
          if (request.url.endsWith("/federation/challenge")) {
            challengeIssued = true;
            return jsonResponse(200, { nonce: "A".repeat(43), expiresAt: FIXED_NOW + 120_000 });
          }
          expect(captured.path).toBe("/federation/register");
          return jsonResponse(admissionRefusalHttpStatus(reason), {
            error: {
              code: reason,
              message: `adversarial /private/path/${reason} token=secret`,
              reasons: [reason],
            },
          });
        });
        try {
          const outcome = await registerJoin({
            gatewayUrl: gateway.origin,
            homeDomain: built.homeDomain,
            identityBytes: built.identityBytes,
            profileBytes: built.canonicalProfileBytes,
            key: keypair.privateKeyPem,
            uia: requireUia(),
            now: () => FIXED_NOW,
            sleep: async () => undefined,
          });
          expect(outcome.ok, reason).toBe(false);
          if (outcome.ok) continue;
          expect(outcome.reason, reason).toBe(reason);
          expect(outcome.message, reason).toBe(admissionRefusalMessage(reason));
          expect(outcome.message, reason).not.toContain("adversarial");
          expect(outcome.message, reason).not.toContain("/private/path");
          expect(outcome.message, reason).not.toContain("secret");
          expect(gateway.requests).toHaveLength(2);
          expect(challengeIssued).toBe(true);
        } finally {
          gateway.stop();
        }
      }
    },
  );

  gatewayTest(
    "refuses malformed challenge, nonce, register responses and unknown gateway errors statically",
    async () => {
      const { built, keypair } = buildLocal();
      const scenarios: Array<{
        readonly label: string;
        readonly handler: (request: Request) => Response;
        readonly reason: AdmissionRefusalReason;
        readonly expectedRequests: number;
      }> = [
        {
          label: "malformed challenge JSON",
          handler: () =>
            new Response("{not json", { status: 200, headers: { "content-type": "application/json" } }),
          reason: "invalid_request",
          expectedRequests: 1,
        },
        {
          label: "challenge redirect is not followed",
          handler: () =>
            new Response("", {
              status: 302,
              headers: { location: "http://127.0.0.1:1/federation/challenge" },
            }),
          reason: "invalid_request",
          expectedRequests: 1,
        },
        {
          label: "challenge with wrong nonce shape",
          handler: () => jsonResponse(200, { nonce: "", expiresAt: FIXED_NOW + 120_000 }),
          reason: "invalid_request",
          expectedRequests: 1,
        },
        {
          label: "expired challenge",
          handler: () => jsonResponse(200, { nonce: "A".repeat(43), expiresAt: FIXED_NOW }),
          reason: "nonce_expired",
          expectedRequests: 2,
        },
        {
          label: "challenge capacity refusal",
          handler: () =>
            jsonResponse(503, {
              error: {
                code: "challenge_capacity_exhausted",
                message: "server detail must not be echoed",
                reasons: ["challenge_capacity_exhausted"],
              },
            }),
          reason: "challenge_capacity_exhausted",
          expectedRequests: 1,
        },
        {
          label: "malformed register success response",
          handler: (request) =>
            request.url.endsWith("/federation/challenge")
              ? jsonResponse(200, { nonce: "A".repeat(43), expiresAt: FIXED_NOW + 120_000 })
              : jsonResponse(200, { decision: "ACCEPTED" }),
          reason: "invalid_request",
          expectedRequests: 2,
        },
        {
          label: "register response with extra field",
          handler: (request) =>
            request.url.endsWith("/federation/challenge")
              ? jsonResponse(200, { nonce: "A".repeat(43), expiresAt: FIXED_NOW + 120_000 })
              : jsonResponse(200, {
                  acceptance_id: "acceptance:admission:x",
                  subject_version_id: VERSION,
                  accepting_domain: "domain:demo.gateway",
                  context_scope: "probation",
                  grounding_assessments: [],
                  decision: "ACCEPTED",
                  policy_rule_ref: "federation:admission:probation:v0.1",
                  decided_by_principal: "gateway:admission-verifier",
                  decided_at: FIXED_NOW,
                  extra: true,
                }),
          reason: "invalid_request",
          expectedRequests: 2,
        },
        {
          label: "register response for another subject",
          handler: (request) =>
            request.url.endsWith("/federation/challenge")
              ? jsonResponse(200, { nonce: "A".repeat(43), expiresAt: FIXED_NOW + 120_000 })
              : jsonResponse(200, {
                  acceptance_id: "acceptance:admission:x",
                  subject_version_id: "idv:other.example@1",
                  accepting_domain: "domain:demo.gateway",
                  context_scope: "probation",
                  grounding_assessments: [],
                  decision: "ACCEPTED",
                  policy_rule_ref: "federation:admission:probation:v0.1",
                  decided_by_principal: "gateway:admission-verifier",
                  decided_at: FIXED_NOW,
                }),
          reason: "invalid_request",
          expectedRequests: 2,
        },
        {
          label: "register non-JSON response",
          handler: (request) =>
            request.url.endsWith("/federation/challenge")
              ? jsonResponse(200, { nonce: "A".repeat(43), expiresAt: FIXED_NOW + 120_000 })
              : new Response("OK", { status: 200, headers: { "content-type": "text/plain" } }),
          reason: "invalid_request",
          expectedRequests: 2,
        },
        {
          label: "register unknown error code",
          handler: (request) =>
            request.url.endsWith("/federation/challenge")
              ? jsonResponse(200, { nonce: "A".repeat(43), expiresAt: FIXED_NOW + 120_000 })
              : jsonResponse(400, {
                  error: {
                    code: "not_a_documented_reason",
                    message: "must not echo",
                    reasons: ["not_a_documented_reason"],
                  },
                }),
          reason: "invalid_request",
          expectedRequests: 2,
        },
        {
          label: "register response too large",
          handler: (request) =>
            request.url.endsWith("/federation/challenge")
              ? jsonResponse(200, { nonce: "A".repeat(43), expiresAt: FIXED_NOW + 120_000 })
              : new Response("x".repeat(JOIN_REGISTER_MAX_RESPONSE_BYTES + 1), {
                  status: 200,
                  headers: { "content-type": "application/json" },
                }),
          reason: "invalid_request",
          expectedRequests: 2,
        },
      ];
      for (const scenario of scenarios) {
        const gateway = startScriptedGateway((request) => scenario.handler(request));
        try {
          const outcome = await registerJoin({
            gatewayUrl: gateway.origin,
            homeDomain: built.homeDomain,
            identityBytes: built.identityBytes,
            profileBytes: built.canonicalProfileBytes,
            key: keypair.privateKeyPem,
            uia: requireUia(),
            now: () => FIXED_NOW,
            sleep: async () => undefined,
          });
          expect(outcome.ok, scenario.label).toBe(false);
          if (outcome.ok) continue;
          expect(outcome.reason, scenario.label).toBe(scenario.reason);
          expect(outcome.message, scenario.label).not.toContain("must not echo");
          expect(outcome.message, scenario.label).not.toContain("server detail");
          expect(gateway.requests.length, scenario.label).toBe(scenario.expectedRequests);
        } finally {
          gateway.stop();
        }
      }
    },
  );
});

describe("join register CLI", () => {
  const cliTest = test.skipIf(!HAS_UIA);

  cliTest(
    "join init output + local key registers against a fake gateway without an operator token",
    async () => {
      const dir = makeTempDir();
      const recordPath = path.join(dir, "acceptance.json");
      try {
        const { outDir, keyPath, init } = await initJoinFixture(dir, "well-known", "participant-ed25519.pem");
        const initSummary = JSON.parse(init.stdout) as { descriptor_hash: string; participant_id: string };
        const identityBytes = new Uint8Array(readFileSync(path.join(outDir, JOIN_IDENTITY_FILE_NAME)));
        const profileBytes = new Uint8Array(readFileSync(path.join(outDir, JOIN_PROFILE_FILE_NAME)));
        const gateway = startRegistryGateway({
          homeDomain: JOIN_DOMAIN,
          identityBytes,
          profileBytes,
          now: Date.now,
        });
        try {
          const operatorToken = "operator-env-secret-must-not-be-used";
          const result = await runCli(
            [
              "register",
              "--domain",
              JOIN_DOMAIN,
              "--dir",
              outDir,
              "--key",
              keyPath,
              "--gateway",
              gateway.origin,
              "--record-out",
              recordPath,
            ],
            { GATEWAY_ADMISSION_OPERATOR_TOKEN: operatorToken },
          );
          expect(result.status, result.stderr).toBe(0);
          expect(result.stderr).toBe("");
          const summary = JSON.parse(result.stdout) as {
            ok: boolean;
            gateway: string;
            domain: string;
            participant_id: string;
            identity_version_id: string;
            descriptor_hash: string;
            record: AdmissionAcceptanceRecord;
            record_file?: string;
          };
          expect(summary.ok).toBe(true);
          expect(summary.gateway).toBe(gateway.origin);
          expect(summary.domain).toBe(JOIN_DOMAIN);
          expect(summary.participant_id).toBe(PARTICIPANT);
          expect(summary.identity_version_id).toBe(VERSION);
          expect(summary.descriptor_hash).toBe(initSummary.descriptor_hash);
          expect(summary.descriptor_hash).toBe(
            requireUia().descriptorHash(parseRequired(identityBytes).descriptor),
          );
          expect(Object.keys(summary.record).sort()).toEqual(ACCEPTANCE_FIELDS);
          expect(summary.record.decision).toBe("ACCEPTED");
          expect(summary.record.subject_version_id).toBe(VERSION);
          expect(summary.record.grounding_assessments).toEqual([]);
          expect(summary.record_file).toBe(recordPath);
          expect(JSON.parse(readFileSync(recordPath, "utf8"))).toEqual(summary.record);

          // No operator token, only the two endpoints, exact five-field v2 body.
          expect(gateway.requests.map((request) => `${request.method} ${request.path}`)).toEqual([
            "GET /federation/challenge",
            "POST /federation/register",
          ]);
          for (const request of gateway.requests) {
            expect(request.headers.authorization).toBeUndefined();
          }
          expect(result.stdout).not.toContain(operatorToken);
          expect(result.stderr).not.toContain(operatorToken);
          const post = gateway.requests[1];
          const body = requestBody(post);
          expect(Object.keys(body).sort()).toEqual([
            "idempotencyKey",
            "identity_version_id",
            "nonce",
            "participant_id",
            "signature",
          ]);
          expect(post?.rawBody).not.toContain("participant_record");
          expect(post?.rawBody).not.toContain("identity_version_descriptor");
          expect(post?.rawBody).not.toContain("profileHashRef");

          const views = gateway.registry.listAcceptances();
          expect(views).toHaveLength(1);
          expect(views[0]?.identity_basis).toBe("resolved");
          expect(views[0]?.acceptance_id).toBe(summary.record.acceptance_id);

          // No-secret/no-log leakage: the private key, PEM marker, signature and
          // nonce never appear in CLI output or the acceptance record file.
          const keyText = readFileSync(keyPath, "utf8");
          for (const secret of [
            keyText.trim(),
            PRIVATE_KEY_PEM_MARKER,
            body.signature,
            body.nonce,
            body.idempotencyKey,
          ]) {
            expect(result.stdout).not.toContain(secret);
            expect(result.stderr).not.toContain(secret);
            expect(readFileSync(recordPath, "utf8")).not.toContain(secret);
          }
        } finally {
          gateway.stop();
        }
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  cliTest("retries an idempotent 500 and refuses a reused idempotency key with a new nonce", async () => {
    const dir = makeTempDir();
    try {
      const { outDir, keyPath } = await initJoinFixture(dir);
      const identityBytes = new Uint8Array(readFileSync(path.join(outDir, JOIN_IDENTITY_FILE_NAME)));
      const profileBytes = new Uint8Array(readFileSync(path.join(outDir, JOIN_PROFILE_FILE_NAME)));
      const gateway = startRegistryGateway({
        homeDomain: JOIN_DOMAIN,
        identityBytes,
        profileBytes,
        now: Date.now,
      });
      try {
        gateway.failNextRegisterWith500();
        const first = await runCli([
          "register",
          "--domain",
          JOIN_DOMAIN,
          "--dir",
          outDir,
          "--key",
          keyPath,
          "--gateway",
          gateway.origin,
          "--idempotency-key",
          "cli-fixed-retry-key",
        ]);
        expect(first.status, first.stderr).toBe(0);
        const posts = gateway.requests.filter((request) => request.path === "/federation/register");
        expect(posts).toHaveLength(2);
        expect(posts[0]?.rawBody).toBe(posts[1]?.rawBody);
        expect(gateway.registry.listAcceptances()).toHaveLength(1);

        // A second invocation fetches a new nonce, so reusing the same
        // idempotency key is a different request -> idempotency_conflict.
        const second = await runCli([
          "register",
          "--domain",
          JOIN_DOMAIN,
          "--dir",
          outDir,
          "--key",
          keyPath,
          "--gateway",
          gateway.origin,
          "--idempotency-key",
          "cli-fixed-retry-key",
        ]);
        expect(second.status).toBe(1);
        expect(second.stdout).toBe("");
        expect(parseCliError(second.stderr)).toEqual({
          code: "idempotency_conflict",
          message: admissionRefusalMessage("idempotency_conflict"),
        });
        expect(gateway.registry.listAcceptances()).toHaveLength(1);
      } finally {
        gateway.stop();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  cliTest("emits static refusal JSON with no path, key, signature or stack trace", async () => {
    const dir = makeTempDir();
    try {
      const { outDir, keyPath } = await initJoinFixture(dir);
      const keyText = readFileSync(keyPath, "utf8");

      const gateway = startScriptedGateway((request) => {
        if (request.url.endsWith("/federation/challenge")) {
          return jsonResponse(200, { nonce: "A".repeat(43), expiresAt: Date.now() + 120_000 });
        }
        return jsonResponse(422, {
          error: {
            code: "signature_invalid",
            message: `bad signature at ${keyPath} ${keyText} /private/path`,
            reasons: ["signature_invalid"],
          },
        });
      });
      try {
        const result = await runCli([
          "register",
          "--domain",
          JOIN_DOMAIN,
          "--dir",
          outDir,
          "--key",
          keyPath,
          "--gateway",
          gateway.origin,
        ]);
        expect(result.status).toBe(1);
        expect(result.stdout).toBe("");
        expect(parseCliError(result.stderr)).toEqual({
          code: "signature_invalid",
          message: admissionRefusalMessage("signature_invalid"),
        });
        for (const forbidden of [dir, outDir, keyPath, "PRIVATE KEY", "private/path", "at ", keyText]) {
          expect(result.stderr).not.toContain(forbidden);
        }
        const post = gateway.requests.find((request) => request.path === "/federation/register");
        const signature = requestBody(post).signature;
        expect(result.stderr).not.toContain(signature);
      } finally {
        gateway.stop();
      }

      // A malformed challenge response is a static refusal too.
      const badChallengeGateway = startScriptedGateway(
        () => new Response("{not json", { status: 200, headers: { "content-type": "application/json" } }),
      );
      try {
        const badChallenge = await runCli([
          "register",
          "--domain",
          JOIN_DOMAIN,
          "--dir",
          outDir,
          "--key",
          keyPath,
          "--gateway",
          badChallengeGateway.origin,
        ]);
        expect(badChallenge.status).toBe(64);
        expect(parseCliError(badChallenge.stderr)).toEqual({
          code: "invalid_request",
          message: "The gateway challenge response is invalid.",
        });
        expect(badChallengeGateway.requests).toHaveLength(1);
        expect(badChallenge.stderr).not.toContain(dir);
        expect(badChallenge.stderr).not.toContain("PRIVATE KEY");
      } finally {
        badChallengeGateway.stop();
      }

      // Local refusals are equally static and do not contact a gateway.
      const missing = await runCli([
        "register",
        "--domain",
        JOIN_DOMAIN,
        "--dir",
        path.join(dir, "missing-dir"),
        "--key",
        keyPath,
        "--gateway",
        "http://127.0.0.1:1",
      ]);
      expect(missing.status).toBe(64);
      expect(parseCliError(missing.stderr).code).toBe("invalid_request");
      expect(missing.stderr).not.toContain(dir);
      expect(missing.stderr).not.toContain("stack");

      const missingArgs = await runCli(["register", "--domain", JOIN_DOMAIN]);
      expect(missingArgs.status).toBe(64);
      expect(parseCliError(missingArgs.stderr).code).toBe("invalid_request");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  cliTest("rejects record-out collisions with input files before network I/O", async () => {
    const dir = makeTempDir();
    try {
      const { outDir, keyPath } = await initJoinFixture(dir);
      const keyBefore = readFileSync(keyPath, "utf8");
      const identityBefore = readFileSync(path.join(outDir, JOIN_IDENTITY_FILE_NAME));
      const identityLink = path.join(dir, "identity-link.json");
      symlinkSync(path.join(outDir, JOIN_IDENTITY_FILE_NAME), identityLink);

      for (const recordOut of [keyPath, path.join(outDir, JOIN_IDENTITY_FILE_NAME), identityLink]) {
        const result = await runCli([
          "register",
          "--domain",
          JOIN_DOMAIN,
          "--dir",
          outDir,
          "--key",
          keyPath,
          "--gateway",
          "http://127.0.0.1:1",
          "--record-out",
          recordOut,
        ]);
        expect(result.status).toBe(64);
        expect(parseCliError(result.stderr)).toEqual({
          code: "invalid_request",
          message: "The record file must not be one of the input files.",
        });
      }
      expect(readFileSync(keyPath, "utf8")).toBe(keyBefore);
      expect(
        Buffer.from(readFileSync(path.join(outDir, JOIN_IDENTITY_FILE_NAME))).equals(identityBefore),
      ).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  cliTest("a public key or a mismatched key is refused statically before network I/O", async () => {
    const dir = makeTempDir();
    const otherKeyPath = path.join(dir, "other.pem");
    try {
      const { outDir, init } = await initJoinFixture(dir);
      const publicOnlyPath = path.join(dir, "public.txt");
      const summary = JSON.parse(init.stdout) as { public_key_canonical: string };
      writeFileSync(publicOnlyPath, summary.public_key_canonical);
      const otherInit = await runCli([
        "init",
        "--domain",
        JOIN_DOMAIN,
        "--out",
        path.join(dir, "other-out"),
        "--profile",
        PROFILE_FIXTURE_PATH,
        "--generate-key",
        otherKeyPath,
      ]);
      expect(otherInit.status).toBe(0);

      const publicOnly = await runCli([
        "register",
        "--domain",
        JOIN_DOMAIN,
        "--dir",
        outDir,
        "--key",
        publicOnlyPath,
        "--gateway",
        "http://127.0.0.1:1",
      ]);
      expect(publicOnly.status).toBe(1);
      expect(parseCliError(publicOnly.stderr).code).toBe("no_verification_key");

      const mismatch = await runCli([
        "register",
        "--domain",
        JOIN_DOMAIN,
        "--dir",
        outDir,
        "--key",
        otherKeyPath,
        "--gateway",
        "http://127.0.0.1:1",
      ]);
      expect(mismatch.status).toBe(1);
      expect(parseCliError(mismatch.stderr).code).toBe("no_verification_key");
      expect(mismatch.stderr).not.toContain(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("the register library and CLI never use operator-token or logging leakage", () => {
    const librarySource = readFileSync(path.join(REPO, "src", "joinRegister.ts"), "utf8");
    const cliSource = readFileSync(path.join(REPO, "scripts", "join.ts"), "utf8");
    const forbiddenLibrary = [
      /OPERATOR_TOKEN/,
      /GATEWAY_ADMISSION/,
      /\bAuthorization\b/i,
      /\bBearer\b/,
      /\bconsole\./,
      /\bprocess\.stderr\b/,
      /\bprocess\.stdout\b/,
    ];
    for (const pattern of forbiddenLibrary) {
      expect(librarySource).not.toMatch(pattern);
    }
    const forbiddenCli = [/OPERATOR_TOKEN/, /GATEWAY_ADMISSION/, /\bAuthorization\b/i, /\bBearer\b/];
    for (const pattern of forbiddenCli) {
      expect(cliSource).not.toMatch(pattern);
    }
    expect(librarySource).toContain("JOIN_REGISTER_CHALLENGE_PATH");
    expect(librarySource).toContain("JOIN_REGISTER_PATH");
    // Only the two fixed federation endpoint literals are constructed.
    expect(librarySource.match(/["'`]\/federation\/[a-z]+["'`]/g)).toEqual([
      '"/federation/challenge"',
      '"/federation/register"',
    ]);
  });
});
