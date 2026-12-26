// Hosted join dry-run validator tests (Issue #147, slice 2).
//
// The real pinned UIA library builds a valid identity/profile fixture and
// drives the HTTP route; no test reaches the network. Route tests share the
// temp-backed harness in tests/support/demoServer.ts instead of copying
// createHandler setup.

import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { defaultUiaRoot, loadUia, type UiaModule } from "../src/adapters/uiaAdapter.js";
import { ADMISSION_REFUSAL_REASONS, type AdmissionStore } from "../src/admission.js";
import { buildJoinInit, generateEd25519KeyPair, type JoinInitSuccess } from "../src/joinInit.js";
import {
  createJoinRateLimiter,
  defaultJoinSourceKey,
  forwardedJoinSourceKey,
  JOIN_RATE_LIMIT_CAPACITY,
  JOIN_RATE_LIMIT_MAX_SOURCES,
  JOIN_RATE_LIMIT_SOURCE_MAX_LENGTH,
  JOIN_RATE_LIMIT_WINDOW_MS,
  joinSourceKeyFrom,
} from "../src/joinRateLimit.js";
import { signJoinRegistrationStatement } from "../src/joinRegister.js";
import {
  JOIN_VALIDATE_CHECKS,
  JOIN_VALIDATE_FINDING_CODES,
  JOIN_VALIDATE_MAX_BODY_BYTES,
  type JoinValidateFinding,
  type JoinValidateResult,
  type JoinValidateUia,
  parseJoinValidateBody,
  parseJoinValidateRequest,
  validateJoinDocuments,
} from "../src/joinValidate.js";
import { profileBytesOf } from "../src/participantProfile.js";
import { createTestDemoServer } from "./support/demoServer.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const UIA_ROOT_STRING = typeof UIA_ROOT === "string" ? UIA_ROOT : null;
const HAS_UIA = UIA_ROOT_STRING !== null && existsSync(path.join(UIA_ROOT_STRING, "src", "index.ts"));
const uia: UiaModule | null = HAS_UIA ? await loadUia(REPO_ROOT, { uiaRoot: UIA_ROOT_STRING }) : null;
const uiaTest = test.skipIf(!HAS_UIA);

const NOW = 1_800_000_000_000;
const DOMAIN = "agent.example.com";
const PROFILE_INPUT = profileBytesOf(
  JSON.stringify({
    profile_version: "0.1.0",
    role: "worker",
    capabilities: [],
    interfaces: [],
    constraints: {},
  }),
);

function requireUia(): UiaModule {
  if (uia === null) throw new Error("UIA checkout unavailable");
  return uia;
}

interface Fixture {
  readonly keypair: ReturnType<typeof generateEd25519KeyPair>;
  readonly built: JoinInitSuccess;
  readonly identityJson: string;
  readonly profileJson: string;
  readonly identityDoc: Record<string, unknown>;
  readonly profileDoc: Record<string, unknown>;
  readonly statement: Record<string, unknown>;
  readonly descriptorHash: string;
}

function makeFixture(): Fixture {
  const keypair = generateEd25519KeyPair();
  const built = buildJoinInit(
    {
      homeDomain: DOMAIN,
      profileBytes: PROFILE_INPUT,
      key: keypair.privateKeyPem,
      now: NOW,
    },
    requireUia(),
  );
  if (!built.ok) throw new Error(`join init failed: ${built.reason}`);
  const identityJson = new TextDecoder().decode(built.identityBytes);
  const profileJson = new TextDecoder().decode(built.canonicalProfileBytes);
  const identityDoc = JSON.parse(identityJson) as Record<string, unknown>;
  const profileDoc = JSON.parse(profileJson) as Record<string, unknown>;
  const fields = {
    participant_id: built.participantId,
    identity_version_id: built.identityVersionId,
    nonce: "nonce-join-validate",
    idempotencyKey: "idem-join-validate",
  };
  const signature = signJoinRegistrationStatement(keypair.privateKeyPem, fields, built.descriptorHash);
  return {
    keypair,
    built,
    identityJson,
    profileJson,
    identityDoc,
    profileDoc,
    statement: { ...fields, signature },
    descriptorHash: built.descriptorHash,
  };
}

const fixture = HAS_UIA ? makeFixture() : null;
function requireFixture(): Fixture {
  if (fixture === null) throw new Error("UIA checkout unavailable");
  return fixture;
}

function mutateIdentity(
  mutate: (doc: {
    format: string;
    participant_record: Record<string, unknown>;
    identity_version_descriptor: Record<string, unknown>;
  }) => void,
): string {
  const f = requireFixture();
  const clone = JSON.parse(f.identityJson) as {
    format: string;
    participant_record: Record<string, unknown>;
    identity_version_descriptor: Record<string, unknown>;
  };
  mutate(clone);
  return JSON.stringify(clone);
}

function lintPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const f = requireFixture();
  return {
    mode: "lint",
    domain: DOMAIN,
    identity_json: f.identityJson,
    profile_json: f.profileJson,
    public_key: f.built.publicKeyCanonical,
    ...overrides,
  };
}

function registrationPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const f = requireFixture();
  return {
    mode: "registration",
    domain: DOMAIN,
    identity_json: f.identityJson,
    profile_json: f.profileJson,
    statement: f.statement,
    ...overrides,
  };
}

function signedStatement(overrides: Record<string, string> = {}): Record<string, unknown> {
  const f = requireFixture();
  const fields = {
    participant_id: f.built.participantId,
    identity_version_id: f.built.identityVersionId,
    nonce: "nonce-join-validate",
    idempotencyKey: "idem-join-validate",
    ...overrides,
  };
  const signature = signJoinRegistrationStatement(f.keypair.privateKeyPem, fields, f.descriptorHash);
  return { ...fields, signature };
}

function validateRequest(payload: unknown, headers: Record<string, string> = {}): Request {
  return new Request("http://localhost:8080/join/validate", {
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

async function postJson(payload: unknown, headers: Record<string, string> = {}) {
  return shared.handler(validateRequest(payload, headers));
}

async function resultOf(payload: unknown): Promise<JoinValidateResult> {
  const response = await postJson(payload);
  expect(response.status).toBe(200);
  expect(response.headers.get("cache-control")).toBe("no-store");
  return (await response.json()) as JoinValidateResult;
}

function findingOf(result: JoinValidateResult, check: string): JoinValidateFinding {
  const found = result.findings.find((finding) => finding.check === check);
  if (found === undefined) {
    throw new Error(`no finding for ${check}: ${JSON.stringify(result.findings)}`);
  }
  return found;
}

describe("join validate: closed vocabularies", () => {
  test("checks, codes and rate-limit constants are unique and documented bounds", () => {
    expect(new Set(JOIN_VALIDATE_CHECKS).size).toBe(JOIN_VALIDATE_CHECKS.length);
    expect(new Set(JOIN_VALIDATE_FINDING_CODES).size).toBe(JOIN_VALIDATE_FINDING_CODES.length);
    for (const code of JOIN_VALIDATE_FINDING_CODES) {
      expect(ADMISSION_REFUSAL_REASONS).toContain(code);
    }
    expect(JOIN_VALIDATE_MAX_BODY_BYTES).toBe(64 * 1024);
    expect(JOIN_RATE_LIMIT_CAPACITY).toBe(30);
    expect(JOIN_RATE_LIMIT_WINDOW_MS).toBe(60_000);
    expect(JOIN_RATE_LIMIT_MAX_SOURCES).toBe(1024);
  });
});

describe("join validate: valid document sets", () => {
  uiaTest("lint with public_key is valid and reports only signature skipped", async () => {
    const result = await resultOf(lintPayload());
    expect(result).toEqual({ mode: "lint", valid: true, findings: [], skipped: ["signature"] });
  });

  uiaTest("lint without public_key reports public_key and signature skipped", async () => {
    const payload = lintPayload();
    delete payload.public_key;
    const result = await resultOf(payload);
    expect(result).toEqual({
      mode: "lint",
      valid: true,
      findings: [],
      skipped: ["public_key", "signature"],
    });
  });

  uiaTest("registration with a valid signature is valid", async () => {
    const result = await resultOf(registrationPayload());
    expect(result).toEqual({
      mode: "registration",
      valid: true,
      findings: [],
      skipped: ["public_key"],
    });
  });

  uiaTest("legacy profile URN is honoured during its window", async () => {
    const f = requireFixture();
    const identityJson = mutateIdentity((doc) => {
      delete doc.identity_version_descriptor.profile_ref;
      doc.identity_version_descriptor.declared_protocols = [f.built.profileUrn];
    });
    const result = await resultOf(lintPayload({ identity_json: identityJson }));
    expect(result.valid).toBe(true);
    expect(result.findings).toEqual([]);
  });

  uiaTest("valid dry-run touches no store, fetches nothing and registers nothing", async () => {
    const calls = { store: 0, profileFetch: 0, identityFetch: 0 };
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
          throw new Error("evaluation attempted");
        },
        persist: () => {
          throw new Error("persistence attempted");
        },
      },
    );
    try {
      const lint = await handler(validateRequest(lintPayload()));
      expect(lint.status).toBe(200);
      expect(((await lint.json()) as JoinValidateResult).valid).toBe(true);
      const registration = await handler(validateRequest(registrationPayload()));
      expect(registration.status).toBe(200);
      expect(((await registration.json()) as JoinValidateResult).valid).toBe(true);
      expect(calls).toEqual({ store: 0, profileFetch: 0, identityFetch: 0 });
    } finally {
      cleanUp();
    }
  });
});

describe("join validate: each check fails for its own reason", () => {
  uiaTest("identity_json rejects BOM and duplicate members strictly", async () => {
    const f = requireFixture();
    for (const identityJson of [
      `\uFEFF${f.identityJson}`,
      f.identityJson.replace('"format":', '"format":"agent-federation/identity-publication/v0","format":'),
    ]) {
      const result = await resultOf(lintPayload({ identity_json: identityJson }));
      expect(result.valid).toBe(false);
      expect(findingOf(result, "identity_json")).toMatchObject({
        check: "identity_json",
        code: "identity_publication_invalid",
      });
    }
  });

  uiaTest("participant_record fails UIA validation on its own", async () => {
    const identityJson = mutateIdentity((doc) => {
      doc.participant_record.kind = "NOT_A_PARTICIPANT_KIND";
    });
    const result = await resultOf(lintPayload({ identity_json: identityJson }));
    expect(result.valid).toBe(false);
    expect(findingOf(result, "participant_record")).toMatchObject({
      code: "participant_record_invalid",
      path: "participant_record",
    });
  });

  uiaTest("identity_descriptor fails UIA validation on its own", async () => {
    const identityJson = mutateIdentity((doc) => {
      doc.identity_version_descriptor.version_scheme = "NOT_A_SCHEME";
    });
    const result = await resultOf(lintPayload({ identity_json: identityJson }));
    expect(result.valid).toBe(false);
    expect(findingOf(result, "identity_descriptor")).toMatchObject({
      code: "identity_descriptor_invalid",
      path: "identity_version_descriptor",
    });
  });

  uiaTest("publication_url rejects a malformed domain on its own", async () => {
    const result = await resultOf(lintPayload({ domain: "127.0.0.1" }));
    expect(result.valid).toBe(false);
    expect(findingOf(result, "publication_url")).toMatchObject({
      code: "identity_url_invalid",
      path: "domain",
    });
  });

  uiaTest("binding rejects participant/home_domain disagreement", async () => {
    const identityJson = mutateIdentity((doc) => {
      doc.participant_record.home_domain = "other.example";
    });
    const result = await resultOf(lintPayload({ identity_json: identityJson }));
    expect(result.valid).toBe(false);
    expect(findingOf(result, "binding")).toMatchObject({
      code: "identity_domain_mismatch",
      path: "participant_record",
    });
  });

  uiaTest("binding rejects identity_version_id disagreement with a valid signature", async () => {
    const statement = signedStatement({ identity_version_id: "idv:agent.example.com@2" });
    const result = await resultOf(registrationPayload({ statement }));
    expect(result.valid).toBe(false);
    expect(findingOf(result, "binding")).toMatchObject({
      code: "identity_version_mismatch",
      path: "identity_version_descriptor.id",
    });
    expect(result.findings.some((finding) => finding.check === "signature")).toBe(false);
  });

  uiaTest("profile_ref rejects a missing reference on its own", async () => {
    const identityJson = mutateIdentity((doc) => {
      delete doc.identity_version_descriptor.profile_ref;
    });
    const result = await resultOf(lintPayload({ identity_json: identityJson }));
    expect(result.valid).toBe(false);
    expect(findingOf(result, "profile_ref")).toMatchObject({
      code: "identity_profile_ref_missing",
      path: "identity_version_descriptor.profile_ref",
    });
  });

  uiaTest(
    "profile_ref and the legacy URN are mutually exclusive, duplicate legacy URNs are ambiguous",
    async () => {
      const f = requireFixture();
      const bothForms = mutateIdentity((doc) => {
        doc.identity_version_descriptor.declared_protocols = [f.built.profileUrn];
      });
      const bothResult = await resultOf(lintPayload({ identity_json: bothForms }));
      expect(bothResult.valid).toBe(false);
      expect(findingOf(bothResult, "identity_descriptor").code).toBe("identity_descriptor_invalid");

      const duplicateLegacy = mutateIdentity((doc) => {
        delete doc.identity_version_descriptor.profile_ref;
        doc.identity_version_descriptor.declared_protocols = [f.built.profileUrn, f.built.profileUrn];
      });
      const duplicateResult = await resultOf(lintPayload({ identity_json: duplicateLegacy }));
      expect(duplicateResult.valid).toBe(false);
      expect(findingOf(duplicateResult, "profile_ref")).toMatchObject({
        check: "profile_ref",
        code: "identity_profile_ref_ambiguous",
        path: "identity_version_descriptor.profile_ref",
      });

      const malformedLegacy = mutateIdentity((doc) => {
        delete doc.identity_version_descriptor.profile_ref;
        doc.identity_version_descriptor.declared_protocols = ["urn:agent-federation:profile:sha256:not-hex"];
      });
      const malformedResult = await resultOf(lintPayload({ identity_json: malformedLegacy }));
      expect(malformedResult.valid).toBe(false);
      expect(findingOf(malformedResult, "profile_ref")).toMatchObject({
        check: "profile_ref",
        code: "profile_ref_invalid",
        path: "identity_version_descriptor.profile_ref",
      });
    },
  );

  uiaTest("profile_json rejects invalid schema and encoding on its own", async () => {
    const f = requireFixture();
    const schemaInvalid = JSON.stringify({ ...f.profileDoc, role: "invalid-role" });
    const schemaResult = await resultOf(lintPayload({ profile_json: schemaInvalid }));
    expect(findingOf(schemaResult, "profile_json")).toMatchObject({
      code: "profile_schema_invalid",
      path: "$",
    });
    const bomResult = await resultOf(lintPayload({ profile_json: `\uFEFF${f.profileJson}` }));
    expect(findingOf(bomResult, "profile_json")).toMatchObject({
      code: "profile_invalid_encoding",
    });
    const duplicate = f.profileJson.replace('"role":"worker"', '"role":"worker","role":"worker"');
    const duplicateResult = await resultOf(lintPayload({ profile_json: duplicate }));
    expect(findingOf(duplicateResult, "profile_json")).toMatchObject({
      code: "profile_invalid_json",
    });
    const oversizeResult = await resultOf(lintPayload({ profile_json: " ".repeat(16_385) }));
    expect(findingOf(oversizeResult, "profile_json")).toMatchObject({
      code: "profile_body_too_large",
    });
  });

  uiaTest("profile_hash rejects a profile that no longer matches profile_ref", async () => {
    const f = requireFixture();
    const changed = JSON.stringify({ ...f.profileDoc, name: "changed profile" });
    const result = await resultOf(lintPayload({ profile_json: changed }));
    expect(result.valid).toBe(false);
    expect(findingOf(result, "profile_hash")).toEqual({
      check: "profile_hash",
      code: "profile_hash_mismatch",
      path: "identity_version_descriptor.profile_ref.hash.value",
      message: "The profile hash does not match profile_ref.",
    });
  });

  uiaTest("descriptor_hash is recomputed server-side through the pinned UIA function", async () => {
    const f = requireFixture();
    const base = requireUia();
    let calls = 0;
    const stub: JoinValidateUia = {
      validateParticipantRecord: (value) => base.validateParticipantRecord(value),
      validateIdentityVersionDescriptor: (value) => base.validateIdentityVersionDescriptor(value),
      descriptorHash: (descriptor) => {
        calls += 1;
        return calls === 1 ? base.descriptorHash(descriptor) : "not-a-descriptor-hash";
      },
    };
    const result = validateJoinDocuments(
      {
        mode: "lint",
        domain: DOMAIN,
        identityJson: f.identityJson,
        profileJson: f.profileJson,
        publicKey: f.built.publicKeyCanonical,
      },
      stub,
      { now: NOW },
    );
    expect(calls).toBe(2);
    expect(result.valid).toBe(false);
    expect(findingOf(result, "descriptor_hash")).toMatchObject({
      check: "descriptor_hash",
      code: "identity_descriptor_invalid",
      path: "identity_version_descriptor",
    });
    expect(findingOf(result, "descriptor_hash").message).not.toContain("not-a-descriptor-hash");
  });

  uiaTest("public_key rejects a different key and private key material", async () => {
    const f = requireFixture();
    const other = generateEd25519KeyPair();
    const mismatch = await resultOf(lintPayload({ public_key: other.publicKeyCanonical }));
    expect(mismatch.valid).toBe(false);
    expect(findingOf(mismatch, "public_key")).toMatchObject({
      code: "no_verification_key",
      path: "public_key",
    });
    const response = await postJson(lintPayload({ public_key: f.keypair.privateKeyPem }));
    expect(response.status).toBe(200);
    const text = await response.text();
    const payload = JSON.parse(text) as JoinValidateResult;
    expect(payload.valid).toBe(false);
    expect(findingOf(payload, "public_key").code).toBe("no_verification_key");
    expect(text).not.toContain("PRIVATE KEY");
  });

  uiaTest("statement rejects malformed shapes including a caller descriptor_hash", async () => {
    for (const statement of [{}, { ...requireFixture().statement, descriptor_hash: "forged" }]) {
      const result = await resultOf(registrationPayload({ statement }));
      expect(result.valid).toBe(false);
      expect(findingOf(result, "statement")).toMatchObject({
        check: "statement",
        code: "invalid_request",
        path: "statement",
      });
    }
  });

  uiaTest("signature rejects a tampered statement and a tampered descriptor", async () => {
    const f = requireFixture();
    const tampered = await resultOf(
      registrationPayload({ statement: { ...f.statement, nonce: "tampered-nonce" } }),
    );
    expect(tampered.valid).toBe(false);
    expect(findingOf(tampered, "signature")).toEqual({
      check: "signature",
      code: "signature_invalid",
      path: "statement.signature",
      message: "The registration statement signature is invalid.",
    });
    expect(tampered.findings).toHaveLength(1);

    const changedDescriptor = mutateIdentity((doc) => {
      doc.identity_version_descriptor.published_at = Number(doc.identity_version_descriptor.published_at) + 1;
    });
    const rehashed = await resultOf(registrationPayload({ identity_json: changedDescriptor }));
    expect(rehashed.valid).toBe(false);
    expect(findingOf(rehashed, "signature").code).toBe("signature_invalid");
    expect(rehashed.findings.some((finding) => finding.check === "descriptor_hash")).toBe(false);
  });
});

describe("join validate: request transport and bounds", () => {
  test("only POST is accepted and other methods never validate", async () => {
    const response = await shared.handler(
      new Request("http://localhost:8080/join/validate", { method: "GET" }),
    );
    expect(response.status).toBe(405);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const payload = (await response.json()) as { error: { code: string } };
    expect(payload.error.code).toBe("method_not_allowed");
  });

  test("non-JSON content type is 415 with a static JSON error", async () => {
    const response = await shared.handler(
      new Request("http://localhost:8080/join/validate", {
        method: "POST",
        headers: { "content-type": "text/plain" },
        body: "{}",
      }),
    );
    expect(response.status).toBe(415);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({
      error: { code: "unsupported_media_type", message: "Send application/json." },
    });
  });

  test("a body over 64 KiB is refused with 413 and no-store", async () => {
    const response = await shared.handler(
      validateRequest(
        `{"mode":"lint","domain":"a.example","identity_json":"${"x".repeat(JOIN_VALIDATE_MAX_BODY_BYTES)}"}`,
      ),
    );
    expect(response.status).toBe(413);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const payload = (await response.json()) as { error: { code: string } };
    expect(payload.error.code).toBe("request_too_large");
  });

  test("strict body boundary rejects invalid bytes, BOM, duplicate keys and lone surrogates", () => {
    const cases: readonly Uint8Array[] = [
      new Uint8Array([0xff, 0xfe]),
      new TextEncoder().encode('\uFEFF{"mode":"lint"}'),
      new TextEncoder().encode('{"mode":"lint","mode":"registration"}'),
      new TextEncoder().encode('{"mode":"lint","domain":"\\ud800"}'),
    ];
    for (const bytes of cases) {
      const parsed = parseJoinValidateBody(bytes);
      expect(parsed.ok).toBe(false);
      if (!parsed.ok) expect(parsed.error).toBe("invalid_json");
    }
  });

  test("request shape rejects unknown, missing and misplaced fields without echoing values", () => {
    const marker = "SECRET-REQUEST-VALUE-9271";
    const badRequests: readonly unknown[] = [
      null,
      [],
      {},
      { mode: "other" },
      { mode: "lint", domain: 1, identity_json: "", profile_json: "" },
      { mode: "lint", domain: DOMAIN, profile_json: "" },
      { mode: "lint", domain: DOMAIN, identity_json: "", profile_json: "", unknown: marker },
      {
        mode: "lint",
        domain: DOMAIN,
        identity_json: "",
        profile_json: "",
        statement: {},
      },
      { mode: "registration", domain: DOMAIN, identity_json: "", profile_json: "" },
    ];
    for (const raw of badRequests) {
      const parsed = parseJoinValidateRequest(raw);
      expect(parsed.ok, JSON.stringify(raw)).toBe(false);
      if (!parsed.ok) {
        expect(parsed.error).toBe("invalid_request");
        expect(parsed.message).not.toContain(marker);
      }
    }
  });

  test("malformed outer JSON is 400 invalid_json with no body echo", async () => {
    const response = await shared.handler(
      validateRequest('{"mode":"lint","identity_json":"SECRET-BODY-MARKER"'),
    );
    expect(response.status).toBe(400);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const text = await response.text();
    expect(text).not.toContain("SECRET-BODY-MARKER");
    expect(JSON.parse(text)).toEqual({
      error: { code: "invalid_json", message: "Request body is not strict, duplicate-free JSON." },
    });
  });
});

describe("join validate: rate limiting and log hygiene", () => {
  test("the limiter has bounded per-source buckets and deterministic Retry-After", () => {
    let now = 10_000;
    const limiter = createJoinRateLimiter({
      capacity: 2,
      windowMs: 5_000,
      maxSources: 3,
      now: () => now,
    });
    expect(limiter.take("198.51.100.1")).toMatchObject({ allowed: true, remaining: 1 });
    expect(limiter.take("198.51.100.1")).toMatchObject({ allowed: true, remaining: 0 });
    const denied = limiter.take("198.51.100.1");
    expect(denied).toMatchObject({ allowed: false, limit: 2, retryAfterSeconds: 5 });
    expect(limiter.take("198.51.100.2").allowed).toBe(true);
    now = 15_000;
    expect(limiter.take("198.51.100.1")).toMatchObject({ allowed: true, remaining: 1 });

    for (const source of ["a", "b", "c", "d", "e"]) limiter.take(source);
    expect(limiter.size).toBe(3);
  });

  test("source key prefers the trusted proxy address, falls back to peer, then one unknown bucket", () => {
    const forwarded = new Request("http://localhost/", {
      headers: { "x-forwarded-for": " 203.0.113.9 , 10.0.0.2" },
    });
    expect(forwardedJoinSourceKey(forwarded)).toBe("203.0.113.9");
    expect(joinSourceKeyFrom(forwarded, "10.0.0.5")).toBe("203.0.113.9");
    expect(defaultJoinSourceKey(forwarded)).toBe("203.0.113.9");
    const direct = new Request("http://localhost/");
    expect(forwardedJoinSourceKey(direct)).toBeNull();
    expect(joinSourceKeyFrom(direct, "198.51.100.4")).toBe("198.51.100.4");
    expect(joinSourceKeyFrom(direct, "  ")).toBe("unknown");
    expect(defaultJoinSourceKey(direct)).toBe("unknown");
    const blankHeader = new Request("http://localhost/", {
      headers: { "x-forwarded-for": "   " },
    });
    expect(forwardedJoinSourceKey(blankHeader)).toBeNull();
    expect(joinSourceKeyFrom(blankHeader, "198.51.100.4")).toBe("198.51.100.4");
    const oversized = new Request("http://localhost/", {
      headers: { "x-forwarded-for": "z".repeat(500) },
    });
    expect(joinSourceKeyFrom(oversized, "198.51.100.4")).toHaveLength(JOIN_RATE_LIMIT_SOURCE_MAX_LENGTH);
  });

  test("an active rate-limited bucket is not evicted ahead of an inactive one (LRU)", () => {
    const limiter = createJoinRateLimiter({
      capacity: 1,
      windowMs: 60_000,
      maxSources: 2,
      now: () => 1_000,
    });
    expect(limiter.take("a").allowed).toBe(true);
    expect(limiter.take("b").allowed).toBe(true);
    expect(limiter.take("a").allowed).toBe(false);
    expect(limiter.take("c").allowed).toBe(true);
    expect(limiter.take("a").allowed).toBe(false);
    expect(limiter.size).toBe(2);
  });

  test("route returns 429 + Retry-After as static JSON and keeps other sources separate", async () => {
    const { handler, cleanUp } = createTestDemoServer(
      {},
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
      const headers = { "x-forwarded-for": "198.51.100.7" };
      for (let index = 0; index < 2; index += 1) {
        const allowed = await handler(
          new Request("http://localhost:8080/join/validate", {
            method: "POST",
            headers: { ...headers, "content-type": "text/plain" },
            body: "ignored",
          }),
        );
        expect(allowed.status).toBe(415);
      }
      const refused = await handler(validateRequest({ mode: "lint" }, headers));
      expect(refused.status).toBe(429);
      expect(refused.headers.get("retry-after")).toBe("60");
      expect(refused.headers.get("cache-control")).toBe("no-store");
      const text = await refused.text();
      expect(text).not.toContain("198.51.100.7");
      expect(JSON.parse(text)).toEqual({
        error: {
          code: "too_many_requests",
          message: "Too many join validation requests from this source; retry later.",
        },
      });
      const otherSource = await handler(
        new Request("http://localhost:8080/join/validate", {
          method: "POST",
          headers: {
            "x-forwarded-for": "198.51.100.8",
            "content-type": "application/json",
          },
          body: "{not-json",
        }),
      );
      expect(otherSource.status).toBe(400);
    } finally {
      cleanUp();
    }
  });

  test("request bodies and key material never reach the log sink", async () => {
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
      const secretBody = '{"mode":"lint","identity_json":"SECRET-LOG-MARKER-441"}';
      const badJson = await handler(validateRequest(`${secretBody} trailing`));
      expect(badJson.status).toBe(400);
      const badShape = await handler(
        validateRequest({
          mode: "lint",
          domain: DOMAIN,
          identity_json: "SECRET-LOG-MARKER-441",
          profile_json: "{}",
          unknown: "SECRET-LOG-MARKER-441",
        }),
      );
      expect(badShape.status).toBe(400);
      expect(entries.length).toBeGreaterThan(0);
      expect(JSON.stringify(entries)).not.toContain("SECRET-LOG-MARKER-441");

      if (HAS_UIA) {
        const f = requireFixture();
        const privateKey = f.keypair.privateKeyPem;
        entries.length = 0;
        const response = await handler(validateRequest(lintPayload({ public_key: privateKey })));
        expect(response.status).toBe(200);
        const responseText = await response.text();
        expect(responseText).not.toContain("PRIVATE KEY");
        expect(responseText).not.toContain(privateKey.slice(0, 24));
        expect(JSON.stringify(entries)).not.toContain(privateKey.slice(0, 24));
      }
    } finally {
      cleanUp();
    }
  });
});

describe("join validate: documentation names the endpoint", () => {
  test("llms.txt carries the two example calls and docs/README name the route", () => {
    const llms = readFileSync(path.join(REPO_ROOT, "llms.txt"), "utf8");
    expect(llms).toContain("POST https://gateway.zae.life/join/validate");
    const examples = llms.match(/curl[^\n]*-X POST https:\/\/gateway\.zae\.life\/join\/validate/g);
    expect(examples?.length ?? 0).toBeGreaterThanOrEqual(2);
    expect(llms).toContain('mode:"lint"');
    expect(llms).toContain('mode:"registration"');

    const doc = readFileSync(path.join(REPO_ROOT, "docs", "JOIN-ENTRYPOINT.md"), "utf8");
    expect(doc).toContain("POST /join/validate");
    expect(doc).toContain("src/joinValidate.ts");
    expect(doc).toContain("direct-exposure deployment must not trust");
    expect(llms).toContain("direct exposure must not trust arbitrary XFF");

    const readme = readFileSync(path.join(REPO_ROOT, "README.md"), "utf8");
    expect(readme).toContain("| `POST /join/validate` |");
    expect(readme).toContain("trusted proxy `X-Forwarded-For`");
  });
});
