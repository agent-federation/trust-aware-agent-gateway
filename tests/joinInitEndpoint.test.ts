// Hosted join init builder tests (Issue #148, slice 3 of #144).
//
// The real pinned UIA library builds valid identity/profile documents behind
// the real route; no test reaches the network. Transport tests share the
// temp-backed harness in tests/support/demoServer.ts instead of copying
// createHandler setup.

import { afterAll, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { defaultUiaRoot, loadUia, type UiaModule } from "../src/adapters/uiaAdapter.js";
import { AdmissionRegistry, type AdmissionStore, MemoryAdmissionStore } from "../src/admission.js";
import { checkIdentityBinding, parseIdentityPublication } from "../src/identityPublication.js";
import {
  buildJoinInit,
  JOIN_CREDENTIAL_NOT_BEFORE_GRACE_MS,
  JOIN_INIT_REFUSAL_TEXT,
} from "../src/joinInit.js";
import {
  JOIN_INIT_MAX_BODY_BYTES,
  JOIN_INIT_PATH,
  type JoinInitResponse,
  parseJoinInitBody,
  parseJoinInitRequest,
} from "../src/joinInitEndpoint.js";
import { createJoinRateLimiter } from "../src/joinRateLimit.js";
import { signJoinRegistrationStatement } from "../src/joinRegister.js";
import { parseJoinRequestBody } from "../src/joinRequestBody.js";
import { canonicalProfileFromBytes, profileBytesOf } from "../src/participantProfile.js";
import { createTestDemoServer } from "./support/demoServer.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const UIA_ROOT_STRING = typeof UIA_ROOT === "string" ? UIA_ROOT : null;
const HAS_UIA = UIA_ROOT_STRING !== null && existsSync(path.join(UIA_ROOT_STRING, "src", "index.ts"));
const uia: UiaModule | null = HAS_UIA ? await loadUia(REPO_ROOT, { uiaRoot: UIA_ROOT_STRING }) : null;
const uiaTest = test.skipIf(!HAS_UIA);

const NOW = 1_800_000_000_000;
const DOMAIN = "agent.example.com";
const PROFILE_OBJECT = {
  role: "worker",
  profile_version: "0.1.0",
  interfaces: [],
  constraints: {},
  capabilities: [],
};
const PROFILE_SOURCE_BYTES = profileBytesOf(JSON.stringify(PROFILE_OBJECT));
const PROFILE_CANONICAL = canonicalProfileFromBytes(PROFILE_SOURCE_BYTES);
if (!PROFILE_CANONICAL.ok) throw new Error("profile fixture is invalid");
const PROFILE_CANONICAL_JSON = new TextDecoder().decode(PROFILE_CANONICAL.canonicalBytes);
const PROFILE_SHA256 = PROFILE_CANONICAL.sha256;

const KEY_PAIR = generateKeyPairSync("ed25519");
const PRIVATE_PEM = KEY_PAIR.privateKey.export({ format: "pem", type: "pkcs8" }) as string;
const PUBLIC_PEM = KEY_PAIR.publicKey.export({ format: "pem", type: "spki" }) as string;
const PUBLIC_DER = KEY_PAIR.publicKey.export({ format: "der", type: "spki" }) as Buffer;
const PUBLIC_RAW = Buffer.from(PUBLIC_DER.subarray(PUBLIC_DER.length - 32)).toString("base64url");
const PUBLIC_JWK = JSON.stringify(KEY_PAIR.publicKey.export({ format: "jwk" }));
const PRIVATE_JWK = KEY_PAIR.privateKey.export({ format: "jwk" }) as { readonly d: string };
const PRIVATE_JWK_JSON = JSON.stringify(PRIVATE_JWK);
const GENERATE_KEY_JSON = JSON.stringify({
  keyId: "test",
  publicKeyRaw: PUBLIC_RAW,
  privateRaw: PRIVATE_JWK.d,
});

const RESPONSE_KEYS = [
  "ok",
  "domain",
  "participant_id",
  "identity_version_id",
  "identity_json",
  "profile_json",
  "profile_sha256",
  "profile_ref",
  "descriptor_hash",
] as const;
const ERROR_KEYS = ["error"] as const;

function requireUia(): UiaModule {
  if (uia === null) throw new Error("UIA checkout unavailable");
  return uia;
}

function basePayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    domain: DOMAIN,
    public_key: PUBLIC_RAW,
    profile: PROFILE_OBJECT,
    ...overrides,
  };
}

function joinRequest(pathname: string, payload: unknown, headers: Record<string, string> = {}): Request {
  return new Request(`http://localhost:8080${pathname}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: typeof payload === "string" ? payload : JSON.stringify(payload),
  });
}

const shared = createTestDemoServer(
  { uiaRoot: UIA_ROOT_STRING ?? "/pins/uia" },
  {
    logger: () => undefined,
    admissionNow: () => NOW,
    joinRateLimiter: createJoinRateLimiter({ capacity: 100_000 }),
  },
);
afterAll(shared.cleanUp);

async function postInit(payload: unknown, headers: Record<string, string> = {}): Promise<Response> {
  return shared.handler(joinRequest(JOIN_INIT_PATH, payload, headers));
}

async function responseBody(response: Response): Promise<JoinInitResponse> {
  return (await response.json()) as JoinInitResponse;
}

function expectNoPrivateKeyFields(value: unknown, label: string): void {
  const seen = new Set<object>();
  const visit = (node: unknown, at: string): void => {
    if (node === null || typeof node !== "object") return;
    if (seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      for (let index = 0; index < node.length; index += 1) {
        visit(node[index], `${at}[${String(index)}]`);
      }
      return;
    }
    for (const [key, child] of Object.entries(node as Record<string, unknown>)) {
      expect(key.toLowerCase().includes("private"), `${label} key ${at}.${key}`).toBe(false);
      visit(child, `${at}.${key}`);
    }
  };
  visit(value, "$");
}

describe("join init: request boundary", () => {
  test("shared body parser rejects invalid bytes, BOM, duplicate keys, lone surrogates and malformed JSON", () => {
    expect(JOIN_INIT_MAX_BODY_BYTES).toBe(64 * 1024);
    const cases: readonly Uint8Array[] = [
      new Uint8Array([0xff, 0xfe]),
      new TextEncoder().encode('\uFEFF{"domain":"agent.example.com"}'),
      new TextEncoder().encode('{"domain":"a","domain":"b"}'),
      new TextEncoder().encode('{"domain":"\\ud800"}'),
    ];
    for (const bytes of cases) {
      const parsed = parseJoinRequestBody(bytes);
      expect(parsed.ok).toBe(false);
      if (!parsed.ok) expect(parsed.error).toBe("invalid_json");
      const wrapped = parseJoinInitBody(bytes);
      expect(wrapped.ok).toBe(false);
    }
    const malformed = parseJoinInitBody(new TextEncoder().encode('{"domain":'));
    expect(malformed).toEqual({
      ok: false,
      error: "invalid_json",
      message: "Request body is not strict, duplicate-free JSON.",
    });
  });

  test("rejects non-objects, unknown fields and wrong types without echoing values", () => {
    const marker = "SECRET-INIT-REQUEST-VALUE-7719";
    const badRequests: readonly unknown[] = [
      null,
      [],
      {},
      { domain: 1, public_key: PUBLIC_RAW, profile: PROFILE_OBJECT },
      { domain: DOMAIN, public_key: PUBLIC_RAW },
      { domain: DOMAIN, public_key: PUBLIC_RAW, profile: "object-expected" },
      { domain: DOMAIN, public_key: PUBLIC_RAW, profile: [] },
      { domain: DOMAIN, public_key: PUBLIC_RAW, profile: PROFILE_OBJECT, unknown: marker },
      { domain: DOMAIN, public_key: PUBLIC_RAW, profile: PROFILE_OBJECT, privateKeyPem: marker },
    ];
    for (const raw of badRequests) {
      const parsed = parseJoinInitRequest(raw);
      expect(parsed.ok, JSON.stringify(raw)).toBe(false);
      if (!parsed.ok) {
        expect(parsed.error).toBe("invalid_request");
        expect(parsed.message).not.toContain(marker);
      }
    }
  });

  test("malformed outer JSON is 400 invalid_json with no body echo", async () => {
    const marker = "SECRET-INIT-BODY-6621";
    const response = await postInit(`{"domain":"${marker}"`);
    expect(response.status).toBe(400);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const text = await response.text();
    expect(text).not.toContain(marker);
    expect(JSON.parse(text)).toEqual({
      error: { code: "invalid_json", message: "Request body is not strict, duplicate-free JSON." },
    });
  });
});

describe("join init: canonical response and exact texts", () => {
  uiaTest("builds the exact canonical identity/profile texts from public inputs", async () => {
    const response = await postInit(basePayload({ domain: "Agent.Example.COM" }));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(response.headers.get("cache-control")).toBe("no-store");
    const text = await response.text();
    expect(text).not.toContain("privateKeyPem");
    expect(text).not.toContain("privateRaw");
    expect(text).not.toContain("PRIVATE KEY");
    const body = JSON.parse(text) as JoinInitResponse;
    expect(Object.keys(body).sort()).toEqual([...RESPONSE_KEYS].sort());
    expectNoPrivateKeyFields(body, "success");
    expect(body.ok).toBe(true);
    expect(body.domain).toBe(DOMAIN);
    expect(body.participant_id).toBe(`participant:${DOMAIN}`);
    expect(body.identity_version_id).toBe(`idv:${DOMAIN}@1`);

    expect(body.profile_json).toBe(PROFILE_CANONICAL_JSON);
    expect(Buffer.from(body.profile_json, "utf8").equals(Buffer.from(PROFILE_CANONICAL.canonicalBytes))).toBe(
      true,
    );
    expect(body.profile_sha256).toBe(PROFILE_SHA256);
    expect(body.profile_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(createHash("sha256").update(Buffer.from(body.profile_json, "utf8")).digest("hex")).toBe(
      body.profile_sha256,
    );
    expect(body.profile_ref).toEqual({
      media_type: "application/json",
      canonicalization: "RFC8785-JCS",
      hash: { algorithm: "sha256", value: body.profile_sha256 },
    });

    const expected = buildJoinInit(
      {
        homeDomain: DOMAIN,
        profileBytes: PROFILE_SOURCE_BYTES,
        key: PUBLIC_RAW,
        now: NOW,
      },
      requireUia(),
    );
    if (!expected.ok) throw new Error(`expected build failed: ${expected.reason}`);
    expect(body.identity_json).toBe(new TextDecoder().decode(expected.identityBytes));
    expect(body.descriptor_hash).toBe(expected.descriptorHash);

    const identityBytes = new TextEncoder().encode(body.identity_json);
    const parsed = parseIdentityPublication(identityBytes, requireUia());
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.descriptorHash).toBe(body.descriptor_hash);
    expect(
      checkIdentityBinding({
        homeDomain: DOMAIN,
        participantId: body.participant_id,
        identityVersionId: body.identity_version_id,
        participant: parsed.participant,
        descriptor: parsed.descriptor,
      }),
    ).toEqual({ ok: true });

    const identityDoc = JSON.parse(body.identity_json) as {
      participant_record: { registered_at: number; home_domain: string };
      identity_version_descriptor: {
        published_at: number;
        public_credentials: { public_key_canonical: string; not_before: number }[];
      };
    };
    expect(identityDoc.participant_record.home_domain).toBe(DOMAIN);
    expect(identityDoc.participant_record.registered_at).toBe(NOW);
    expect(identityDoc.identity_version_descriptor.published_at).toBe(NOW);
    expect(identityDoc.identity_version_descriptor.public_credentials[0]).toMatchObject({
      public_key_canonical: PUBLIC_RAW,
      not_before: NOW - JOIN_CREDENTIAL_NOT_BEFORE_GRACE_MS,
    });
  });

  uiaTest(
    "returned texts pass POST /join/validate lint and the admission parsers, and register",
    async () => {
      const built = await responseBody(await postInit(basePayload()));
      const validateResponse = await shared.handler(
        joinRequest("/join/validate", {
          mode: "lint",
          domain: DOMAIN,
          identity_json: built.identity_json,
          profile_json: built.profile_json,
          public_key: PUBLIC_RAW,
        }),
      );
      expect(validateResponse.status).toBe(200);
      expect(await validateResponse.json()).toEqual({
        mode: "lint",
        valid: true,
        findings: [],
        skipped: ["signature"],
      });

      const identityBytes = new TextEncoder().encode(built.identity_json);
      const profileBytes = new TextEncoder().encode(built.profile_json);
      const parsed = parseIdentityPublication(identityBytes, requireUia());
      expect(parsed.ok).toBe(true);
      if (!parsed.ok) return;
      expect(parsed.descriptorHash).toBe(built.descriptor_hash);
      expect(
        checkIdentityBinding({
          homeDomain: DOMAIN,
          participantId: built.participant_id,
          identityVersionId: built.identity_version_id,
          participant: parsed.participant,
          descriptor: parsed.descriptor,
        }),
      ).toEqual({ ok: true });
      const canonicalProfile = canonicalProfileFromBytes(profileBytes);
      expect(canonicalProfile.ok).toBe(true);
      if (!canonicalProfile.ok) return;
      expect(canonicalProfile.sha256).toBe(built.profile_sha256);
      expect(Buffer.from(canonicalProfile.canonicalBytes).equals(Buffer.from(profileBytes))).toBe(true);

      const registry = new AdmissionRegistry({
        store: new MemoryAdmissionStore(),
        uia: requireUia(),
        now: () => NOW,
        fetchProfile: async (homeDomain: string) =>
          homeDomain === DOMAIN
            ? {
                ok: true,
                url: `https://${DOMAIN}/.well-known/agent-federation/profile.json`,
                bytes: profileBytes,
              }
            : { ok: false, reason: "profile_fetch_failed" },
        fetchIdentityPublication: async (homeDomain: string) =>
          homeDomain === DOMAIN
            ? {
                ok: true,
                url: `https://${DOMAIN}/.well-known/agent-federation/identity.json`,
                bytes: identityBytes,
              }
            : { ok: false, reason: "identity_fetch_failed" },
      });
      const challenge = registry.issueChallenge();
      expect(challenge.ok).toBe(true);
      if (!challenge.ok) return;
      const fields = {
        participant_id: built.participant_id,
        identity_version_id: built.identity_version_id,
        nonce: challenge.nonce,
        idempotencyKey: "hosted-init-parity",
      };
      const signature = signJoinRegistrationStatement(PRIVATE_PEM, fields, built.descriptor_hash);
      const outcome = await registry.register({ ...fields, signature }, null);
      expect(outcome.ok).toBe(true);
      if (outcome.ok) expect(outcome.record.subject_version_id).toBe(built.identity_version_id);
    },
  );

  uiaTest("server time sets timestamps and repeated calls may differ only where time is bound", async () => {
    let now = NOW;
    const { handler, cleanUp } = createTestDemoServer(
      { uiaRoot: UIA_ROOT_STRING ?? "/pins/uia" },
      {
        logger: () => undefined,
        admissionNow: () => now,
        joinRateLimiter: createJoinRateLimiter({ capacity: 100_000 }),
      },
    );
    try {
      const first = await responseBody(await handler(joinRequest(JOIN_INIT_PATH, basePayload())));
      now = NOW + 5_000;
      const second = await responseBody(await handler(joinRequest(JOIN_INIT_PATH, basePayload())));
      expect(second.profile_json).toBe(first.profile_json);
      expect(second.profile_sha256).toBe(first.profile_sha256);
      expect(second.identity_json).not.toBe(first.identity_json);
      expect(second.descriptor_hash).not.toBe(first.descriptor_hash);
      const firstDoc = JSON.parse(first.identity_json) as {
        participant_record: { registered_at: number };
        identity_version_descriptor: {
          published_at: number;
          public_credentials: { not_before: number }[];
        };
      };
      const secondDoc = JSON.parse(second.identity_json) as typeof firstDoc;
      expect(firstDoc.participant_record.registered_at).toBe(NOW);
      expect(firstDoc.identity_version_descriptor.published_at).toBe(NOW);
      expect(secondDoc.participant_record.registered_at).toBe(NOW + 5_000);
      expect(secondDoc.identity_version_descriptor.published_at).toBe(NOW + 5_000);
      expect(secondDoc.identity_version_descriptor.public_credentials[0]?.not_before).toBe(
        NOW + 5_000 - JOIN_CREDENTIAL_NOT_BEFORE_GRACE_MS,
      );
    } finally {
      cleanUp();
    }
  });
});

describe("join init: accepted public key encodings and private refusals", () => {
  uiaTest("accepts raw 43-char base64url, SPKI PEM and public JWK OKP as the same key", async () => {
    const reference = await responseBody(await postInit(basePayload()));
    const forms: readonly (readonly [string, string])[] = [
      ["raw base64url", PUBLIC_RAW],
      ["SPKI PEM", `  ${PUBLIC_PEM}\n`],
      ["JWK OKP", PUBLIC_JWK],
    ];
    for (const [label, publicKey] of forms) {
      const response = await postInit(basePayload({ public_key: publicKey }));
      expect(response.status, label).toBe(200);
      const body = await responseBody(response);
      expect(body.identity_json, label).toBe(reference.identity_json);
      expect(body.descriptor_hash, label).toBe(reference.descriptor_hash);
      expect(body.profile_json, label).toBe(reference.profile_json);
    }
  });

  uiaTest("refuses multibase and non-canonical raw key encodings with a static refusal", async () => {
    const paddedBase64 = Buffer.from(PUBLIC_RAW, "base64url").toString("base64");
    for (const publicKey of [`u${PUBLIC_RAW}`, paddedBase64, PUBLIC_RAW.replace(/.$/, "B")]) {
      const response = await postInit(basePayload({ public_key: publicKey }));
      expect(response.status).toBe(422);
      expect(response.headers.get("cache-control")).toBe("no-store");
      const text = await response.text();
      expect(text).not.toContain(publicKey);
      expect(JSON.parse(text)).toEqual({
        error: { code: "no_verification_key", message: JOIN_INIT_REFUSAL_TEXT.no_verification_key },
      });
    }
  });

  uiaTest(
    "refuses PKCS#8 PEM, generate-key JSON with privateRaw and private JWK without echoing",
    async () => {
      const privateForms: readonly (readonly [string, string, readonly string[]])[] = [
        ["PKCS#8 PEM", PRIVATE_PEM, [PRIVATE_PEM.slice(0, 32), "PRIVATE KEY"]],
        ["generate-key JSON", GENERATE_KEY_JSON, [PRIVATE_JWK.d, "privateRaw", "privateKeyPem"]],
        ["private JWK", PRIVATE_JWK_JSON, [PRIVATE_JWK.d, "privateRaw", "privateKeyPem"]],
      ];
      for (const [label, publicKey, secrets] of privateForms) {
        const response = await postInit(basePayload({ public_key: publicKey }));
        expect(response.status, label).toBe(422);
        expect(response.headers.get("cache-control")).toBe("no-store");
        const text = await response.text();
        for (const secret of secrets) {
          expect(text, `${label} echoed ${secret.slice(0, 16)}`).not.toContain(secret);
        }
        const body = JSON.parse(text) as { error: { code: string; message: string } };
        expect(Object.keys(body), label).toEqual([...ERROR_KEYS]);
        expect(body).toEqual({
          error: { code: "no_verification_key", message: JOIN_INIT_REFUSAL_TEXT.no_verification_key },
        });
        expectNoPrivateKeyFields(body, label);
      }
    },
  );
});

describe("join init: semantic refusals", () => {
  uiaTest("maps domain and profile failures to static existing refusal codes", async () => {
    const invalidDomain = await postInit(basePayload({ domain: "https://agent.example.com/path" }));
    expect(invalidDomain.status).toBe(400);
    expect(await invalidDomain.json()).toEqual({
      error: {
        code: "identity_url_invalid",
        message: JOIN_INIT_REFUSAL_TEXT.identity_url_invalid,
      },
    });

    const invalidProfile = await postInit(basePayload({ profile: { ...PROFILE_OBJECT, role: "admin" } }));
    expect(invalidProfile.status).toBe(422);
    expect(await invalidProfile.json()).toEqual({
      error: { code: "profile_schema_invalid", message: JOIN_INIT_REFUSAL_TEXT.profile_schema_invalid },
    });

    const oversizedProfile = await postInit(
      basePayload({ profile: { ...PROFILE_OBJECT, description: "x".repeat(17_000) } }),
    );
    expect(oversizedProfile.status).toBe(422);
    expect(await oversizedProfile.json()).toEqual({
      error: {
        code: "profile_body_too_large",
        message: JOIN_INIT_REFUSAL_TEXT.profile_body_too_large,
      },
    });
  });
});

describe("join init: transport, bounds, rate limiting and isolation", () => {
  test("only POST is accepted and other methods never build documents", async () => {
    for (const method of ["GET", "PUT", "PATCH", "DELETE"]) {
      const response = await shared.handler(
        new Request(`http://localhost:8080${JOIN_INIT_PATH}`, { method }),
      );
      expect(response.status, method).toBe(405);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(await response.json()).toEqual({
        error: { code: "method_not_allowed", message: "POST only." },
      });
    }
  });

  test("non-JSON content type is 415 with a static JSON error", async () => {
    const response = await postInit(basePayload(), { "content-type": "text/plain" });
    expect(response.status).toBe(415);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({
      error: { code: "unsupported_media_type", message: "Send application/json." },
    });
  });

  test("a body over 64 KiB is refused with 413 and no-store", async () => {
    const response = await postInit(
      `{"domain":"${DOMAIN}","public_key":"${PUBLIC_RAW}","profile":{"description":"${"x".repeat(JOIN_INIT_MAX_BODY_BYTES)}"}}`,
    );
    expect(response.status).toBe(413);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({
      error: {
        code: "request_too_large",
        message: `Request body exceeds ${String(JOIN_INIT_MAX_BODY_BYTES)} bytes.`,
      },
    });
  });

  test("429 + Retry-After is static JSON and shares one limiter with /join/validate", async () => {
    const { handler, cleanUp } = createTestDemoServer(
      { uiaRoot: UIA_ROOT_STRING ?? "/pins/uia" },
      {
        logger: () => undefined,
        admissionNow: () => NOW,
        joinRateLimiter: createJoinRateLimiter({
          capacity: 2,
          windowMs: 60_000,
          now: () => 5_000,
        }),
      },
    );
    try {
      const source = "198.51.100.7";
      for (let index = 0; index < 2; index += 1) {
        const counted = await handler(
          joinRequest(JOIN_INIT_PATH, basePayload(), {
            "content-type": "text/plain",
            "x-forwarded-for": source,
          }),
        );
        expect(counted.status).toBe(415);
      }
      const refused = await handler(
        joinRequest(JOIN_INIT_PATH, basePayload(), { "x-forwarded-for": source }),
      );
      expect(refused.status).toBe(429);
      expect(refused.headers.get("retry-after")).toBe("60");
      expect(refused.headers.get("cache-control")).toBe("no-store");
      const refusedText = await refused.text();
      expect(refusedText).not.toContain(source);
      expect(refusedText).not.toContain(PUBLIC_RAW);
      expect(JSON.parse(refusedText)).toEqual({
        error: {
          code: "too_many_requests",
          message: "Too many join init requests from this source; retry later.",
        },
      });

      const sharedRefusal = await handler(
        joinRequest("/join/validate", { mode: "lint" }, { "x-forwarded-for": source }),
      );
      expect(sharedRefusal.status).toBe(429);
      expect(await sharedRefusal.json()).toEqual({
        error: {
          code: "too_many_requests",
          message: "Too many join validation requests from this source; retry later.",
        },
      });

      const otherSource = await handler(
        joinRequest(JOIN_INIT_PATH, basePayload(), { "x-forwarded-for": "198.51.100.8" }),
      );
      expect(otherSource.status).toBe(200);
    } finally {
      cleanUp();
    }
  });

  uiaTest("valid init touches no store, fetch, evaluation, persistence or publication path", async () => {
    const calls = { store: 0, profileFetch: 0, identityFetch: 0, evaluate: 0, persist: 0 };
    const throwingStore: AdmissionStore = {
      commit: () => {
        calls.store += 1;
        throw new Error("admission store touched");
      },
      listRecords: () => {
        calls.store += 1;
        throw new Error("admission store touched");
      },
      listEvents: () => {
        calls.store += 1;
        throw new Error("admission store touched");
      },
      listProjections: () => {
        calls.store += 1;
        throw new Error("admission store touched");
      },
      listVisibility: () => {
        calls.store += 1;
        throw new Error("admission store touched");
      },
    };
    const { handler, cleanUp } = createTestDemoServer(
      { uiaRoot: UIA_ROOT_STRING ?? "/pins/uia" },
      {
        logger: () => undefined,
        admissionNow: () => NOW,
        admissionStore: throwingStore,
        joinRateLimiter: createJoinRateLimiter({ capacity: 100_000 }),
        profileFetch: async () => {
          calls.profileFetch += 1;
          throw new Error("profile fetch attempted");
        },
        identityPublicationFetch: async () => {
          calls.identityFetch += 1;
          throw new Error("identity fetch attempted");
        },
        evaluate: async () => {
          calls.evaluate += 1;
          throw new Error("evaluation attempted");
        },
        persist: () => {
          calls.persist += 1;
          throw new Error("persistence attempted");
        },
      },
    );
    try {
      const response = await handler(joinRequest(JOIN_INIT_PATH, basePayload()));
      expect(response.status).toBe(200);
      const body = await responseBody(response);
      expect(body.ok).toBe(true);
      expect(calls).toEqual({
        store: 0,
        profileFetch: 0,
        identityFetch: 0,
        evaluate: 0,
        persist: 0,
      });
    } finally {
      cleanUp();
    }
  });

  test("request bodies and private key material never reach the log sink", async () => {
    const entries: Record<string, unknown>[] = [];
    const { handler, cleanUp } = createTestDemoServer(
      { uiaRoot: UIA_ROOT_STRING ?? "/pins/uia" },
      {
        logger: (entry) => {
          entries.push(entry);
        },
        admissionNow: () => NOW,
        joinRateLimiter: createJoinRateLimiter({ capacity: 100_000 }),
      },
    );
    try {
      const marker = "SECRET-INIT-LOG-MARKER-441";
      const badJson = await handler(joinRequest(JOIN_INIT_PATH, `{"domain":"${marker}"`));
      expect(badJson.status).toBe(400);
      const badShape = await handler(
        joinRequest(JOIN_INIT_PATH, basePayload({ domain: marker, unknown: marker })),
      );
      expect(badShape.status).toBe(400);
      for (const privateForm of [PRIVATE_PEM, GENERATE_KEY_JSON, PRIVATE_JWK_JSON]) {
        const refusal = await handler(joinRequest(JOIN_INIT_PATH, basePayload({ public_key: privateForm })));
        expect(refusal.status).toBe(422);
        const text = await refusal.text();
        expect(text).not.toContain("PRIVATE KEY");
        expect(text).not.toContain(PRIVATE_JWK.d);
      }
      expect(entries.length).toBeGreaterThan(0);
      const logged = JSON.stringify(entries);
      expect(logged).not.toContain(marker);
      expect(logged).not.toContain(PUBLIC_RAW);
      expect(logged).not.toContain("PRIVATE KEY");
      expect(logged).not.toContain(PRIVATE_JWK.d);
    } finally {
      cleanUp();
    }
  });
});

describe("join init: documentation names the endpoint, encodings and custody rule", () => {
  test("llms.txt, docs/JOIN-ENTRYPOINT.md, README and the join recipe agree", () => {
    const llms = readFileSync(path.join(REPO_ROOT, "llms.txt"), "utf8");
    expect(llms).toContain("POST https://gateway.zae.life/join/init");
    expect(llms).toContain("43-char base64url");
    expect(llms).toContain("SPKI PEM");
    expect(llms).toContain("JWK OKP");
    expect(llms).toContain("multibase");
    expect(llms.toLowerCase()).toContain("no private key, ever");
    expect(llms).toContain("no private key");

    const doc = readFileSync(path.join(REPO_ROOT, "docs", "JOIN-ENTRYPOINT.md"), "utf8");
    expect(doc).toContain("POST /join/init");
    expect(doc).toContain("src/joinInitEndpoint.ts");
    expect(doc).toContain("43-character");
    expect(doc).toContain("unpadded base64url");
    expect(doc).toContain("SPKI PEM");
    expect(doc).toContain("JWK OKP");
    expect(doc.toLowerCase()).toContain("no private key, ever");

    const recipe = readFileSync(path.join(REPO_ROOT, "docs", "join-recipe.md"), "utf8");
    expect(recipe).toContain("POST https://gateway.zae.life/join/init");
    expect(recipe).toContain("43-char unpadded base64url");
    expect(recipe).toContain("SPKI PEM");
    expect(recipe).toContain("JWK OKP");
    expect(recipe.toLowerCase()).toContain("no private key, ever");

    const readme = readFileSync(path.join(REPO_ROOT, "README.md"), "utf8");
    expect(readme).toContain("| `POST /join/init` |");
    expect(readme).toContain("src/joinInitEndpoint.ts");
  });
});
