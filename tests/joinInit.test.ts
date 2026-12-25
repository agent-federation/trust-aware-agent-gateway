// Offline `join init` generator tests (Issue #103, S1).
//
// The golden-file test pins the exact `identity.json` and RFC 8785 JCS
// `profile.json` bytes. Every generated publication is also parsed back through
// the gateway's own strict identity-publication validator and binding rule, and
// one test registers the generated files through the resolved v2 admission path
// with the pinned UIA library — proving the generator and verifier agree, not
// that a second implementation happens to match itself.
//
// No committed fixture contains private key material: the golden identity uses
// a fixed public key only, and key-generation/parsing tests create ephemeral
// pairs at runtime.

import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, sign as cryptoSign, generateKeyPairSync } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultUiaRoot, loadUia, type UiaModule } from "../src/adapters/uiaAdapter.js";
import {
  ADMISSION_REFUSAL_REASONS,
  AdmissionRegistry,
  MemoryAdmissionStore,
  resolvedRegistrationSigningPayload,
} from "../src/admission.js";
import {
  checkIdentityBinding,
  IDENTITY_PUBLICATION_FORMAT,
  parseIdentityPublication,
} from "../src/identityPublication.js";
import {
  buildJoinInit,
  generateEd25519KeyPair,
  isJoinInitRefusalReason,
  JOIN_CREDENTIAL_NOT_BEFORE_GRACE_MS,
  JOIN_DEFAULT_PARTICIPANT_KIND,
  JOIN_DEFAULT_VERSION_LABEL,
  JOIN_DEFAULT_VERSION_SCHEME,
  JOIN_IDENTITY_FILE_NAME,
  JOIN_INIT_REFUSAL_REASONS,
  JOIN_INIT_REFUSAL_TEXT,
  JOIN_PROFILE_FILE_NAME,
  type JoinInitRefusalReason,
  joinInitRefusal,
  parseEd25519KeyMaterial,
} from "../src/joinInit.js";
import {
  canonicalProfileFromBytes,
  PROFILE_MAX_BYTES,
  profileBytesOf,
  validateProfileDocument,
} from "../src/participantProfile.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const UIA_ROOT_STRING = typeof UIA_ROOT === "string" ? UIA_ROOT : null;
const UIA_AVAILABLE =
  UIA_ROOT_STRING !== null && (await Bun.file(path.join(UIA_ROOT_STRING, "src", "index.ts")).exists());
const uia: UiaModule | null = UIA_AVAILABLE ? await loadUia(REPO_ROOT, { uiaRoot: UIA_ROOT_STRING }) : null;
const uiaTest = test.skipIf(!UIA_AVAILABLE);

const BASE_TIME = 1_800_000_000_000;
const HOME_DOMAIN = "agent.example.com";
const PARTICIPANT_ID = `participant:${HOME_DOMAIN}`;
const VERSION_ID = `idv:${HOME_DOMAIN}@1`;
const FIXED_PUBLIC_KEY = Buffer.alloc(32, 7).toString("base64url");
const PROFILE_PATH = path.join(REPO_ROOT, "fixtures", "profile", "it-start.json");
const PROFILE_INPUT = new Uint8Array(readFileSync(PROFILE_PATH));
const PROFILE_SHA256 = "deb2775006dfd8f62117750d049353a3c3c7d741e727feedcd44ca12dd0f78d1";
const GOLDEN_DIR = path.join(REPO_ROOT, "fixtures", "join-init");
const PRIVATE_KEY_PEM_HEADER = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");
const PRIVATE_KEY_PEM_FOOTER = ["-----END", "PRIVATE", "KEY-----"].join(" ");

function requireUia(): UiaModule {
  if (uia === null) throw new Error("UIA checkout unavailable");
  return uia;
}

function buildValid(overrides: Partial<Parameters<typeof buildJoinInit>[0]> = {}) {
  return buildJoinInit(
    {
      homeDomain: HOME_DOMAIN,
      profileBytes: PROFILE_INPUT,
      key: FIXED_PUBLIC_KEY,
      now: BASE_TIME,
      ...overrides,
    },
    requireUia(),
  );
}

function requireSuccess(result: ReturnType<typeof buildJoinInit>) {
  if (!result.ok) throw new Error(`expected success, got ${result.reason}: ${result.message}`);
  return result;
}

function parseRequired(bytes: Uint8Array) {
  const parsed = parseIdentityPublication(bytes, requireUia());
  if (!parsed.ok) throw new Error(`identity publication refused: ${parsed.reason}`);
  return parsed;
}

function runCli(args: string[]) {
  const env: Record<string, string | undefined> = {
    ...process.env,
    ...(UIA_ROOT_STRING === null ? {} : { GATEWAY_UIA_ROOT: UIA_ROOT_STRING }),
  };
  return spawnSync(process.execPath, [path.join(REPO_ROOT, "scripts", "join.ts"), ...args], {
    cwd: REPO_ROOT,
    env,
    encoding: "utf8",
    timeout: 30_000,
  });
}

function makeTempDir(): string {
  return mkdtempSync(path.join(tmpdir(), "tagw-join-init-test-"));
}

function parseCliError(stderr: string): { code: string; message: string } {
  const parsed = JSON.parse(stderr) as { error?: { code?: unknown; message?: unknown } };
  if (typeof parsed.error?.code !== "string" || typeof parsed.error?.message !== "string") {
    throw new Error("CLI stderr is not the static error JSON");
  }
  return { code: parsed.error.code, message: parsed.error.message };
}

describe("join init refusal vocabulary", () => {
  test("reuses only existing admission reason codes and has fixed static text", () => {
    expect(JOIN_INIT_REFUSAL_REASONS.length).toBeGreaterThan(0);
    for (const reason of JOIN_INIT_REFUSAL_REASONS) {
      expect(ADMISSION_REFUSAL_REASONS).toContain(reason);
      expect(isJoinInitRefusalReason(reason)).toBe(true);
      const text = JOIN_INIT_REFUSAL_TEXT[reason];
      expect(text.length).toBeGreaterThan(0);
      expect(text).not.toContain("\n");
    }
    expect(isJoinInitRefusalReason("not_a_reason")).toBe(false);
    expect(joinInitRefusal("identity_url_invalid")).toEqual({
      ok: false,
      reason: "identity_url_invalid",
      message: "The domain is not a valid bare home_domain hostname.",
    });
  });
});

describe("join init domain and profile validation", () => {
  uiaTest("normalizes a bare DNS home_domain case-insensitively", () => {
    const result = requireSuccess(buildValid({ homeDomain: "Agent.Example.COM" }));
    expect(result.homeDomain).toBe("agent.example.com");
    expect(result.participantId).toBe("participant:agent.example.com");
    expect(result.identityVersionId).toBe("idv:agent.example.com@1");
    const parsed = parseRequired(result.identityBytes);
    expect(parsed.participant.home_domain).toBe("agent.example.com");
  });

  uiaTest("refuses malformed domains with one stable refusal", () => {
    for (const homeDomain of [
      "",
      " ",
      "https://agent.example.com",
      "agent.example.com/path",
      "agent.example.com:443",
      "user@agent.example.com",
      "agent.example.com.",
      "agent..example.com",
      "localhost",
      "127.0.0.1",
      "agent example.com",
    ]) {
      expect(buildValid({ homeDomain }), homeDomain).toEqual({
        ok: false,
        reason: "identity_url_invalid",
        message: "The domain is not a valid bare home_domain hostname.",
      });
    }
  });

  uiaTest("refuses malformed profiles with the existing profile reason codes", () => {
    const minimal = {
      profile_version: "0.1.0",
      role: "worker",
      capabilities: [],
      interfaces: [],
      constraints: {},
    };
    const tooDeep: unknown = (() => {
      let nested: unknown = 1;
      for (let index = 0; index < 9; index += 1) nested = [nested];
      return { ...minimal, description: nested };
    })();
    const cases: readonly {
      readonly label: string;
      readonly bytes: Uint8Array;
      readonly reason: JoinInitRefusalReason;
    }[] = [
      {
        label: "malformed JSON",
        bytes: profileBytesOf('{"profile_version":'),
        reason: "profile_invalid_json",
      },
      {
        label: "duplicate member",
        bytes: profileBytesOf(
          '{"profile_version":"0.1.0","profile_version":"0.1.0","role":"worker","capabilities":[],"interfaces":[],"constraints":{}}',
        ),
        reason: "profile_invalid_json",
      },
      {
        label: "duplicate member via escape",
        bytes: profileBytesOf(
          '{"profile_version":"0.1.0","\\u0070rofile_version":"0.1.0","role":"worker","capabilities":[],"interfaces":[],"constraints":{}}',
        ),
        reason: "profile_invalid_json",
      },
      {
        label: "BOM",
        bytes: new Uint8Array([0xef, 0xbb, 0xbf, ...profileBytesOf(JSON.stringify(minimal))]),
        reason: "profile_invalid_encoding",
      },
      {
        label: "invalid UTF-8",
        bytes: new Uint8Array([0xff, 0xfe, 0x7b, 0x7d]),
        reason: "profile_invalid_encoding",
      },
      {
        label: "oversized",
        bytes: new Uint8Array(PROFILE_MAX_BYTES + 1).fill(0x20),
        reason: "profile_body_too_large",
      },
      {
        label: "too deep",
        bytes: profileBytesOf(JSON.stringify(tooDeep)),
        reason: "profile_too_deep",
      },
      {
        label: "unknown field",
        bytes: profileBytesOf(JSON.stringify({ ...minimal, unexpected: true })),
        reason: "profile_schema_invalid",
      },
      {
        label: "forbidden participant_id",
        bytes: profileBytesOf(
          JSON.stringify({ ...minimal, participant_id: "participant:agent.example.com" }),
        ),
        reason: "profile_schema_invalid",
      },
      {
        label: "wrong role",
        bytes: profileBytesOf(JSON.stringify({ ...minimal, role: "admin" })),
        reason: "profile_schema_invalid",
      },
    ];
    for (const item of cases) {
      const result = buildValid({ profileBytes: item.bytes });
      expect(result, item.label).toEqual({
        ok: false,
        reason: item.reason,
        message: JOIN_INIT_REFUSAL_TEXT[item.reason],
      });
    }
  });
});

describe("join init golden files", () => {
  uiaTest("generates the exact golden identity.json and canonical profile.json", () => {
    const result = requireSuccess(
      buildValid({
        homeDomain: HOME_DOMAIN,
        profileBytes: PROFILE_INPUT,
        key: FIXED_PUBLIC_KEY,
        now: BASE_TIME,
      }),
    );
    const goldenIdentity = readFileSync(path.join(GOLDEN_DIR, JOIN_IDENTITY_FILE_NAME));
    const goldenProfile = readFileSync(path.join(GOLDEN_DIR, JOIN_PROFILE_FILE_NAME));

    expect(result.canonicalProfileBytes.byteLength).toBe(goldenProfile.byteLength);
    expect(Buffer.from(result.canonicalProfileBytes).equals(goldenProfile)).toBe(true);
    expect(result.identityBytes.byteLength).toBe(goldenIdentity.byteLength);
    expect(Buffer.from(result.identityBytes).equals(goldenIdentity)).toBe(true);
    expect(result.descriptorHash).toBe(
      "urn:hash:sha256:0581b526893384ca36f4b971632f31cff21741d738baf4a3f2184d047c258b2e",
    );
    expect(result.profileSha256).toBe(PROFILE_SHA256);
    expect(result.profileUrn).toBe(`urn:agent-federation:profile:sha256:${PROFILE_SHA256}`);
    expect(result.profileRef).toEqual({
      media_type: "application/json",
      canonicalization: "RFC8785-JCS",
      hash: { algorithm: "sha256", value: PROFILE_SHA256 },
    });
  });

  uiaTest("golden files validate against the pinned UIA validator, binding rule and profile schema", () => {
    const identityBytes = new Uint8Array(readFileSync(path.join(GOLDEN_DIR, JOIN_IDENTITY_FILE_NAME)));
    const profileBytes = new Uint8Array(readFileSync(path.join(GOLDEN_DIR, JOIN_PROFILE_FILE_NAME)));
    const parsed = parseRequired(identityBytes);

    expect(parsed.format).toBe(IDENTITY_PUBLICATION_FORMAT);
    expect(requireUia().validateParticipantRecord(parsed.participant).ok).toBe(true);
    expect(requireUia().validateIdentityVersionDescriptor(parsed.descriptor).ok).toBe(true);
    expect(
      checkIdentityBinding({
        homeDomain: HOME_DOMAIN,
        participantId: PARTICIPANT_ID,
        identityVersionId: VERSION_ID,
        participant: parsed.participant,
        descriptor: parsed.descriptor,
      }),
    ).toEqual({ ok: true });

    const participant = parsed.participant as Record<string, unknown>;
    expect(participant.id).toBe(PARTICIPANT_ID);
    expect(participant.home_domain).toBe(HOME_DOMAIN);
    expect(participant.registered_at).toBe(BASE_TIME);
    expect(participant.kind).toBe(JOIN_DEFAULT_PARTICIPANT_KIND);

    const descriptor = parsed.descriptor as Record<string, unknown>;
    expect(descriptor.id).toBe(VERSION_ID);
    expect(descriptor.participant_id).toBe(PARTICIPANT_ID);
    expect(descriptor.version_label).toBe(JOIN_DEFAULT_VERSION_LABEL);
    expect(descriptor.version_scheme).toBe(JOIN_DEFAULT_VERSION_SCHEME);
    expect(descriptor.declared_protocols).toEqual([]);
    expect(descriptor.lineage).toEqual([]);
    expect(descriptor.published_at).toBe(BASE_TIME);
    const profileRef = descriptor.profile_ref as {
      readonly media_type: string;
      readonly canonicalization: string;
      readonly hash: { readonly algorithm: string; readonly value: string };
    };
    expect(profileRef).toEqual({
      media_type: "application/json",
      canonicalization: "RFC8785-JCS",
      hash: { algorithm: "sha256", value: PROFILE_SHA256 },
    });

    const credentials = descriptor.public_credentials as Record<string, unknown>[];
    expect(credentials).toHaveLength(1);
    expect(credentials[0]).toEqual({
      algorithm_family: "ed25519",
      credential_id: `cred:${HOME_DOMAIN}:ed25519:1`,
      issuer_domain: `domain:${HOME_DOMAIN}`,
      not_before: BASE_TIME - JOIN_CREDENTIAL_NOT_BEFORE_GRACE_MS,
      public_key_canonical: FIXED_PUBLIC_KEY,
      usage: ["AUTHENTICATION"],
    });

    // The descriptor hash is the pinned UIA library's §7.1/§7.3 Projection v2.
    expect(parsed.descriptorHash).toBe(requireUia().descriptorHash(parsed.descriptor));
    const rawIdentityDigest = createHash("sha256").update(identityBytes).digest("hex");
    expect(parsed.publicationDigest).toBe(`urn:hash:sha256:${rawIdentityDigest}`);

    // profile.json is the RFC 8785 JCS form; its raw bytes hash to profile_ref.
    const canonicalProfile = canonicalProfileFromBytes(profileBytes);
    expect(canonicalProfile.ok).toBe(true);
    if (!canonicalProfile.ok) return;
    expect(Buffer.from(canonicalProfile.canonicalBytes).equals(Buffer.from(profileBytes))).toBe(true);
    expect(canonicalProfile.sha256).toBe(profileRef.hash.value);
    expect(createHash("sha256").update(profileBytes).digest("hex")).toBe(profileRef.hash.value);
    expect(canonicalProfile.document).toBeDefined();
    expect(validateProfileDocument(canonicalProfile.document)).toEqual([]);
    expect(profileBytes.byteLength).toBeLessThanOrEqual(PROFILE_MAX_BYTES);

    // The identity document carries the public credential only, never a key secret.
    const text = new TextDecoder().decode(identityBytes);
    expect(text).not.toContain("PRIVATE KEY");
    expect(text).not.toContain("privateRaw");
    expect(text).not.toContain("privateKey");
  });
});

describe("join init ed25519 key material", () => {
  test("generates a PKCS#8 PEM private key and matching raw base64url public key", () => {
    const first = generateEd25519KeyPair();
    const second = generateEd25519KeyPair();
    expect(first.privateKeyPem.startsWith(`${PRIVATE_KEY_PEM_HEADER}\n`)).toBe(true);
    expect(first.privateKeyPem.trimEnd().endsWith(PRIVATE_KEY_PEM_FOOTER)).toBe(true);
    expect(first.publicKeyCanonical).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(first.privateKeyPem).not.toBe(second.privateKeyPem);
    expect(first.publicKeyCanonical).not.toBe(second.publicKeyCanonical);

    const parsed = parseEd25519KeyMaterial(first.privateKeyPem);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.publicKeyCanonical).toBe(first.publicKeyCanonical);
    expect(parsed.value.privateKeyPem?.startsWith(`${PRIVATE_KEY_PEM_HEADER}\n`)).toBe(true);
  });

  test("accepts private PEM, public SPKI PEM, raw base64url/hex and generate-key JSON", () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const publicDer = publicKey.export({ format: "der", type: "spki" }) as Buffer;
    const publicRaw = Buffer.from(publicDer.subarray(publicDer.length - 32));
    const publicBase64Url = publicRaw.toString("base64url");
    const publicSpkiPem = publicKey.export({ format: "pem", type: "spki" }) as string;
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }) as string;
    const jwk = privateKey.export({ format: "jwk" }) as { readonly d: string; readonly x: string };

    for (const [label, input] of [
      ["private PKCS#8 PEM", privatePem],
      ["public SPKI PEM", publicSpkiPem],
      ["raw base64url public", publicBase64Url],
      ["raw base64url public with padding", `${publicBase64Url}=`],
      ["raw standard base64 public", publicRaw.toString("base64")],
      ["raw 64-hex public", publicRaw.toString("hex")],
      ["raw 64-hex uppercase public", publicRaw.toString("hex").toUpperCase()],
      [
        "generate-key JSON private",
        JSON.stringify({ keyId: "k", publicKeyRaw: publicBase64Url, privateRaw: jwk.d }),
      ],
      ["generate-key JSON public", JSON.stringify({ keyId: "k", publicKeyRaw: publicBase64Url })],
      ["generate-key JSON private only", JSON.stringify({ keyId: "k", privateRaw: jwk.d })],
    ] as const) {
      const parsed = parseEd25519KeyMaterial(input);
      expect(parsed.ok, label).toBe(true);
      if (!parsed.ok) continue;
      expect(parsed.value.publicKeyCanonical, label).toBe(publicBase64Url);
    }

    const privateParsed = parseEd25519KeyMaterial(privatePem);
    expect(privateParsed.ok).toBe(true);
    if (privateParsed.ok) expect(privateParsed.value.privateKeyPem).toBeDefined();
    const publicParsed = parseEd25519KeyMaterial(publicSpkiPem);
    expect(publicParsed.ok).toBe(true);
    if (publicParsed.ok) expect(publicParsed.value.privateKeyPem).toBeUndefined();
  });

  test("refuses malformed, wrong-algorithm, mismatched and ambiguous key inputs", () => {
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ecPem = privateKey.export({ format: "pem", type: "pkcs8" }) as string;
    const goodPair = generateEd25519KeyPair();
    const wrongPublic = Buffer.alloc(32, 9).toString("base64url");
    const badInputs = [
      "",
      "   ",
      "not-a-key",
      "A".repeat(42),
      "A".repeat(44),
      "g".repeat(64),
      "0".repeat(63),
      `${PRIVATE_KEY_PEM_HEADER}\nnot-base64\n${PRIVATE_KEY_PEM_FOOTER}`,
      ecPem,
      "{not json",
      "{}",
      JSON.stringify({ privateRaw: "short" }),
      JSON.stringify({ privateRaw: "A".repeat(42) }),
      JSON.stringify({
        privateRaw: (privateKey.export({ format: "jwk" }) as { d: string }).d,
        publicKeyRaw: wrongPublic,
      }),
      JSON.stringify({
        privateRaw: (privateKey.export({ format: "jwk" }) as { d: string }).d,
        publicKeyRaw: Buffer.alloc(32, 1).toString("base64url"),
      }),
    ];
    for (const input of badInputs) {
      expect(parseEd25519KeyMaterial(input), input.slice(0, 60)).toEqual({
        ok: false,
        reason: "no_verification_key",
        message: "No usable ed25519 key was provided.",
      });
    }
    expect(parseEd25519KeyMaterial(JSON.stringify({ publicKeyRaw: "short" })).ok).toBe(false);
    expect(parseEd25519KeyMaterial(new Uint8Array([0xff, 0xfe])).ok).toBe(false);
    expect(parseEd25519KeyMaterial(goodPair.privateKeyPem).ok).toBe(true);
  });
});

describe("join init generated files are accepted by resolved v2 admission", () => {
  uiaTest(
    "a generated publication registers through AdmissionRegistry without an operator token",
    async () => {
      const keypair = generateEd25519KeyPair();
      const built = requireSuccess(
        buildValid({
          homeDomain: "join.example",
          profileBytes: PROFILE_INPUT,
          key: keypair.privateKeyPem,
          now: BASE_TIME,
        }),
      );
      const domain = built.homeDomain;
      const store = new MemoryAdmissionStore();
      let profileFetches = 0;
      const registry = new AdmissionRegistry({
        store,
        uia: requireUia(),
        now: () => BASE_TIME,
        fetchProfile: async (homeDomain: string) => {
          profileFetches += 1;
          if (homeDomain !== domain) return { ok: false, reason: "profile_fetch_failed" };
          return {
            ok: true,
            url: `https://${domain}/.well-known/agent-federation/profile.json`,
            bytes: built.canonicalProfileBytes,
          };
        },
        fetchIdentityPublication: async (homeDomain: string) => {
          if (homeDomain !== domain) return { ok: false, reason: "identity_fetch_failed" };
          return {
            ok: true,
            url: `https://${domain}/.well-known/agent-federation/identity.json`,
            bytes: built.identityBytes,
          };
        },
      });

      const challenge = registry.issueChallenge();
      expect(challenge.ok).toBe(true);
      if (!challenge.ok) return;
      const fields = {
        participant_id: built.participantId,
        identity_version_id: built.identityVersionId,
        nonce: challenge.nonce,
        idempotencyKey: "join-init-resolved-v2",
      };
      const payload = resolvedRegistrationSigningPayload({ ...fields, signature: "" }, built.descriptorHash);
      const signature = Buffer.from(
        cryptoSign(null, Buffer.from(payload), createPrivateKey(keypair.privateKeyPem)),
      ).toString("base64url");

      const outcome = await registry.register({ ...fields, signature }, null);
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;
      expect(outcome.record.subject_version_id).toBe(built.identityVersionId);
      expect(outcome.record.decision).toBe("ACCEPTED");
      expect(outcome.record.context_scope).toBe("probation");
      expect(Object.keys(outcome.record).sort()).toEqual(
        [
          "acceptance_id",
          "subject_version_id",
          "accepting_domain",
          "context_scope",
          "grounding_assessments",
          "decision",
          "policy_rule_ref",
          "decided_by_principal",
          "decided_at",
        ].sort(),
      );
      expect(profileFetches).toBe(1);
      const views = registry.listAcceptances();
      expect(views).toHaveLength(1);
      expect(views[0]?.identity_basis).toBe("resolved");
      expect(views[0]?.identity_publication_digest).toBe(
        parseRequired(built.identityBytes).publicationDigest,
      );
    },
  );
});

describe("join init CLI", () => {
  const cliTest = test.skipIf(!UIA_AVAILABLE);

  cliTest("generates identity.json, canonical profile.json and a 0600 key outside --out", () => {
    const dir = makeTempDir();
    try {
      const outDir = path.join(dir, "out");
      const keyPath = path.join(dir, "keys", "participant-ed25519.pem");
      const result = runCli([
        "init",
        "--domain",
        "Agent.Example.com",
        "--out",
        outDir,
        "--profile",
        PROFILE_PATH,
        "--generate-key",
        keyPath,
      ]);
      expect(result.status).toBe(0);
      expect(result.stderr).toBe("");
      const summary = JSON.parse(result.stdout) as {
        readonly ok: boolean;
        readonly domain: string;
        readonly participant_id: string;
        readonly identity_version_id: string;
        readonly profile_sha256: string;
        readonly profile_hash_ref: string;
        readonly key_generated: boolean;
        readonly key_file: string;
        readonly identity_file: string;
        readonly profile_file: string;
        readonly public_key_canonical: string;
        readonly descriptor_hash: string;
      };
      expect(summary.ok).toBe(true);
      expect(summary.domain).toBe(HOME_DOMAIN);
      expect(summary.participant_id).toBe(PARTICIPANT_ID);
      expect(summary.identity_version_id).toBe(VERSION_ID);
      expect(summary.profile_sha256).toBe(PROFILE_SHA256);
      expect(summary.profile_hash_ref).toBe(`urn:agent-federation:profile:sha256:${PROFILE_SHA256}`);
      expect(summary.key_generated).toBe(true);
      expect(summary.key_file).toBe(keyPath);
      expect(summary.identity_file).toBe(path.join(outDir, JOIN_IDENTITY_FILE_NAME));
      expect(summary.profile_file).toBe(path.join(outDir, JOIN_PROFILE_FILE_NAME));
      expect(summary.public_key_canonical).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(summary.descriptor_hash).toMatch(/^urn:hash:sha256:[0-9a-f]{64}$/);

      expect(existsSync(keyPath)).toBe(true);
      expect(statSync(keyPath).mode & 0o777).toBe(0o600);
      const keyText = readFileSync(keyPath, "utf8");
      expect(keyText.startsWith(`${PRIVATE_KEY_PEM_HEADER}\n`)).toBe(true);
      const parsedKey = parseEd25519KeyMaterial(keyText);
      expect(parsedKey.ok).toBe(true);
      if (parsedKey.ok) expect(parsedKey.value.publicKeyCanonical).toBe(summary.public_key_canonical);

      const identityBytes = new Uint8Array(readFileSync(path.join(outDir, JOIN_IDENTITY_FILE_NAME)));
      const profileBytes = new Uint8Array(readFileSync(path.join(outDir, JOIN_PROFILE_FILE_NAME)));
      const goldenProfile = readFileSync(path.join(GOLDEN_DIR, JOIN_PROFILE_FILE_NAME));
      expect(Buffer.from(profileBytes).equals(goldenProfile)).toBe(true);
      expect(createHash("sha256").update(profileBytes).digest("hex")).toBe(PROFILE_SHA256);

      const parsed = parseRequired(identityBytes);
      expect(parsed.descriptorHash).toBe(summary.descriptor_hash);
      expect(
        checkIdentityBinding({
          homeDomain: HOME_DOMAIN,
          participantId: PARTICIPANT_ID,
          identityVersionId: VERSION_ID,
          participant: parsed.participant,
          descriptor: parsed.descriptor,
        }),
      ).toEqual({ ok: true });
      const descriptor = parsed.descriptor as {
        readonly profile_ref: { readonly hash: { readonly value: string } };
        readonly public_credentials: readonly { readonly public_key_canonical: string }[];
      };
      expect(descriptor.profile_ref.hash.value).toBe(PROFILE_SHA256);
      expect(descriptor.public_credentials[0]?.public_key_canonical).toBe(summary.public_key_canonical);
      const canonicalProfile = canonicalProfileFromBytes(profileBytes);
      expect(canonicalProfile.ok).toBe(true);
      if (canonicalProfile.ok) {
        expect(Buffer.from(canonicalProfile.canonicalBytes).equals(Buffer.from(profileBytes))).toBe(true);
        expect(canonicalProfile.sha256).toBe(PROFILE_SHA256);
      }

      // The generated PKCS#8 PEM is reusable via --key for the same public key.
      const reuseOut = path.join(dir, "out-reuse");
      const reuse = runCli([
        "init",
        "--domain",
        HOME_DOMAIN,
        "--out",
        reuseOut,
        "--profile",
        PROFILE_PATH,
        "--key",
        keyPath,
      ]);
      expect(reuse.status).toBe(0);
      const reusedSummary = JSON.parse(reuse.stdout) as {
        readonly public_key_canonical: string;
        readonly key_generated: boolean;
      };
      expect(reusedSummary.key_generated).toBe(false);
      expect(reusedSummary.public_key_canonical).toBe(summary.public_key_canonical);
      expect(readFileSync(keyPath, "utf8")).toBe(keyText);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  cliTest("uses an existing key file without writing it and does not invent a profile", () => {
    const dir = makeTempDir();
    try {
      const keyPath = path.join(dir, "public-key.txt");
      writeFileSync(keyPath, FIXED_PUBLIC_KEY);
      const outDir = path.join(dir, "out");
      const result = runCli([
        "init",
        "--domain",
        HOME_DOMAIN,
        "--out",
        outDir,
        "--profile",
        PROFILE_PATH,
        "--key",
        keyPath,
      ]);
      expect(result.status).toBe(0);
      expect(result.stderr).toBe("");
      const summary = JSON.parse(result.stdout) as {
        readonly key_generated: boolean;
        readonly key_file: string;
        readonly public_key_canonical: string;
      };
      expect(summary.key_generated).toBe(false);
      expect(summary.key_file).toBe(keyPath);
      expect(summary.public_key_canonical).toBe(FIXED_PUBLIC_KEY);
      expect(readFileSync(keyPath, "utf8")).toBe(FIXED_PUBLIC_KEY);

      const identityBytes = new Uint8Array(readFileSync(path.join(outDir, JOIN_IDENTITY_FILE_NAME)));
      const profileBytes = new Uint8Array(readFileSync(path.join(outDir, JOIN_PROFILE_FILE_NAME)));
      const parsed = parseRequired(identityBytes);
      const descriptor = parsed.descriptor as {
        readonly public_credentials: readonly { readonly public_key_canonical: string }[];
      };
      expect(descriptor.public_credentials[0]?.public_key_canonical).toBe(FIXED_PUBLIC_KEY);
      expect(createHash("sha256").update(profileBytes).digest("hex")).toBe(PROFILE_SHA256);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  cliTest("malformed domain, key and profile produce stable refusal JSON and no stack trace", () => {
    const dir = makeTempDir();
    try {
      const validKeyPath = path.join(dir, "public-key.txt");
      writeFileSync(validKeyPath, FIXED_PUBLIC_KEY);
      const badProfilePath = path.join(dir, "bad-profile.json");
      writeFileSync(badProfilePath, '{"profile_version":');
      const badKeyPath = path.join(dir, "bad-key.txt");
      writeFileSync(badKeyPath, "not-a-key");
      const outDir = path.join(dir, "out");

      const cases: readonly {
        readonly label: string;
        readonly args: string[];
        readonly status: number;
        readonly code: string;
        readonly message: string;
      }[] = [
        {
          label: "malformed domain",
          args: [
            "init",
            "--domain",
            "https://agent.example.com/path",
            "--out",
            outDir,
            "--profile",
            PROFILE_PATH,
            "--key",
            validKeyPath,
          ],
          status: 1,
          code: "identity_url_invalid",
          message: "The domain is not a valid bare home_domain hostname.",
        },
        {
          label: "malformed key",
          args: [
            "init",
            "--domain",
            HOME_DOMAIN,
            "--out",
            outDir,
            "--profile",
            PROFILE_PATH,
            "--key",
            badKeyPath,
          ],
          status: 1,
          code: "no_verification_key",
          message: "No usable ed25519 key was provided.",
        },
        {
          label: "malformed profile",
          args: [
            "init",
            "--domain",
            HOME_DOMAIN,
            "--out",
            outDir,
            "--profile",
            badProfilePath,
            "--key",
            validKeyPath,
          ],
          status: 1,
          code: "profile_invalid_json",
          message: "The profile document is not strict, duplicate-free JSON.",
        },
        {
          label: "missing profile",
          args: ["init", "--domain", HOME_DOMAIN, "--out", outDir, "--key", validKeyPath],
          status: 64,
          code: "invalid_request",
          message: "Missing required --profile argument; join init does not invent a profile.",
        },
        {
          label: "missing key option",
          args: ["init", "--domain", HOME_DOMAIN, "--out", outDir, "--profile", PROFILE_PATH],
          status: 64,
          code: "invalid_request",
          message: "Provide exactly one of --key <file> or --generate-key <file>.",
        },
        {
          label: "unreadable profile file",
          args: [
            "init",
            "--domain",
            HOME_DOMAIN,
            "--out",
            outDir,
            "--profile",
            path.join(dir, "does-not-exist.json"),
            "--key",
            validKeyPath,
          ],
          status: 64,
          code: "invalid_request",
          message: "The profile file could not be read.",
        },
        {
          label: "generated key inside public output",
          args: [
            "init",
            "--domain",
            HOME_DOMAIN,
            "--out",
            outDir,
            "--profile",
            PROFILE_PATH,
            "--generate-key",
            path.join(outDir, "participant-ed25519.pem"),
          ],
          status: 64,
          code: "invalid_request",
          message: "The key file must be outside the public output directory.",
        },
      ];

      for (const item of cases) {
        const result = runCli(item.args);
        expect(result.status, item.label).toBe(item.status);
        expect(result.stdout, item.label).toBe("");
        expect(parseCliError(result.stderr), item.label).toEqual({
          code: item.code,
          message: item.message,
        });
        expect(result.stderr, item.label).not.toContain(dir);
        expect(result.stderr, item.label).not.toContain("    at ");
        expect(result.stderr, item.label).not.toContain("Error:");
        expect(result.stderr, item.label).not.toContain("stack");
        expect(existsSync(outDir), item.label).toBe(false);
      }

      // Missing --domain and --out are also static refusals.
      const noDomain = runCli(["init", "--out", outDir, "--profile", PROFILE_PATH, "--key", validKeyPath]);
      expect(noDomain.status).toBe(64);
      expect(parseCliError(noDomain.stderr)).toEqual({
        code: "invalid_request",
        message: "Missing required --domain argument.",
      });
      const noOut = runCli([
        "init",
        "--domain",
        HOME_DOMAIN,
        "--profile",
        PROFILE_PATH,
        "--key",
        validKeyPath,
      ]);
      expect(noOut.status).toBe(64);
      expect(parseCliError(noOut.stderr)).toEqual({
        code: "invalid_request",
        message: "Missing required --out argument.",
      });

      // The S2 register command is not part of this slice.
      const register = runCli(["register", "--domain", HOME_DOMAIN]);
      expect(register.status).toBe(64);
      expect(parseCliError(register.stderr).code).toBe("invalid_request");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  cliTest("refuses any key inside --out and input/output path collisions using real paths", () => {
    const dir = makeTempDir();
    try {
      const validKeyPath = path.join(dir, "public-key.txt");
      writeFileSync(validKeyPath, FIXED_PUBLIC_KEY);
      const outDir = path.join(dir, "out");
      mkdirSync(outDir, { recursive: true });

      // An existing --key inside --out is refused, not only --generate-key.
      const insideKey = path.join(outDir, "participant-ed25519.pem");
      writeFileSync(insideKey, FIXED_PUBLIC_KEY);
      const existingInside = runCli([
        "init",
        "--domain",
        HOME_DOMAIN,
        "--out",
        outDir,
        "--profile",
        PROFILE_PATH,
        "--key",
        insideKey,
      ]);
      expect(existingInside.status).toBe(64);
      expect(parseCliError(existingInside.stderr)).toEqual({
        code: "invalid_request",
        message: "The key file must be outside the public output directory.",
      });
      expect(readFileSync(insideKey, "utf8")).toBe(FIXED_PUBLIC_KEY);
      expect(existsSync(path.join(outDir, JOIN_IDENTITY_FILE_NAME))).toBe(false);
      expect(existsSync(path.join(outDir, JOIN_PROFILE_FILE_NAME))).toBe(false);

      // A symlinked key outside --out that resolves into --out is refused too.
      const keyLink = path.join(dir, "key-link.pem");
      symlinkSync(insideKey, keyLink);
      const linkedKey = runCli([
        "init",
        "--domain",
        HOME_DOMAIN,
        "--out",
        outDir,
        "--profile",
        PROFILE_PATH,
        "--key",
        keyLink,
      ]);
      expect(linkedKey.status).toBe(64);
      expect(parseCliError(linkedKey.stderr)).toEqual({
        code: "invalid_request",
        message: "The key file must be outside the public output directory.",
      });

      // A symlinked --out still resolves to the same real directory.
      const outLink = path.join(dir, "out-link");
      symlinkSync(outDir, outLink);
      const viaOutLink = runCli([
        "init",
        "--domain",
        HOME_DOMAIN,
        "--out",
        outLink,
        "--profile",
        PROFILE_PATH,
        "--key",
        insideKey,
      ]);
      expect(viaOutLink.status).toBe(64);
      expect(parseCliError(viaOutLink.stderr)).toEqual({
        code: "invalid_request",
        message: "The key file must be outside the public output directory.",
      });

      const originalProfile = readFileSync(PROFILE_PATH);
      for (const outputName of [JOIN_IDENTITY_FILE_NAME, JOIN_PROFILE_FILE_NAME]) {
        const collision = path.join(outDir, outputName);
        writeFileSync(collision, originalProfile);
        const result = runCli([
          "init",
          "--domain",
          HOME_DOMAIN,
          "--out",
          outDir,
          "--profile",
          collision,
          "--key",
          validKeyPath,
        ]);
        expect(result.status, outputName).toBe(64);
        expect(parseCliError(result.stderr), outputName).toEqual({
          code: "invalid_request",
          message: "The profile file must not be one of the output files.",
        });
        expect(Buffer.from(readFileSync(collision)).equals(originalProfile), outputName).toBe(true);
      }

      for (const outputName of [JOIN_IDENTITY_FILE_NAME, JOIN_PROFILE_FILE_NAME]) {
        const collision = path.join(outDir, outputName);
        writeFileSync(collision, FIXED_PUBLIC_KEY);
        const result = runCli([
          "init",
          "--domain",
          HOME_DOMAIN,
          "--out",
          outDir,
          "--profile",
          PROFILE_PATH,
          "--key",
          collision,
        ]);
        expect(result.status, outputName).toBe(64);
        expect(parseCliError(result.stderr), outputName).toEqual({
          code: "invalid_request",
          message: "The key file must not be one of the output files.",
        });
        expect(readFileSync(collision, "utf8"), outputName).toBe(FIXED_PUBLIC_KEY);
      }

      // A symlinked profile that resolves to an output path is refused as well.
      const outProfile = path.join(outDir, JOIN_PROFILE_FILE_NAME);
      writeFileSync(outProfile, FIXED_PUBLIC_KEY);
      const profileLink = path.join(dir, "profile-link.json");
      symlinkSync(outProfile, profileLink);
      const linkedProfile = runCli([
        "init",
        "--domain",
        HOME_DOMAIN,
        "--out",
        outDir,
        "--profile",
        profileLink,
        "--key",
        validKeyPath,
      ]);
      expect(linkedProfile.status).toBe(64);
      expect(parseCliError(linkedProfile.stderr)).toEqual({
        code: "invalid_request",
        message: "The profile file must not be one of the output files.",
      });
      expect(readFileSync(outProfile, "utf8")).toBe(FIXED_PUBLIC_KEY);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  cliTest("refuses to overwrite an existing generated key file", () => {
    const dir = makeTempDir();
    try {
      const outDir = path.join(dir, "out");
      const keyPath = path.join(dir, "participant-ed25519.pem");
      const first = runCli([
        "init",
        "--domain",
        HOME_DOMAIN,
        "--out",
        outDir,
        "--profile",
        PROFILE_PATH,
        "--generate-key",
        keyPath,
      ]);
      expect(first.status).toBe(0);
      const keyBefore = readFileSync(keyPath, "utf8");
      const second = runCli([
        "init",
        "--domain",
        HOME_DOMAIN,
        "--out",
        outDir,
        "--profile",
        PROFILE_PATH,
        "--generate-key",
        keyPath,
      ]);
      expect(second.status).toBe(64);
      expect(parseCliError(second.stderr)).toEqual({
        code: "invalid_request",
        message: "The generated key file already exists; refusing to overwrite it.",
      });
      expect(readFileSync(keyPath, "utf8")).toBe(keyBefore);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("the join init library and CLI contain no network calls or operator-token access", () => {
    const joinSource = readFileSync(path.join(REPO_ROOT, "src", "joinInit.ts"), "utf8");
    const cliSource = readFileSync(path.join(REPO_ROOT, "scripts", "join.ts"), "utf8");
    const forbidden = [
      /\bfetch\s*\(/,
      /from\s+["']node:(?:http|https|net|dns)/,
      /\bfetchParticipantProfile\b/,
      /\bfetchIdentityPublication\b/,
      /\.request\s*\(/,
      /\blookup\s*\(/,
      /\bconnect\s*\(/,
      /OPERATOR_TOKEN|GATEWAY_ADMISSION/,
    ];
    for (const source of [joinSource, cliSource]) {
      for (const pattern of forbidden) {
        expect(source).not.toMatch(pattern);
      }
    }
  });
});
