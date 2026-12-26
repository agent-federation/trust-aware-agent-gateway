// Offline participant join init generator (Issue #103, Slice S1).
//
// Builds the two participant-hosted files from a home_domain, an explicit
// Participant Profile v0 document and an ed25519 key:
//
//   identity.json  agent-federation/identity-publication/v0 (UIA ParticipantRecord
//                  + IdentityVersionDescriptor)
//   profile.json   Participant Profile v0, written in RFC 8785 JCS canonical form
//
// Reuse is deliberate: UIA validates both records and computes the §7.1/§7.3
// descriptor hash; src/canonical.ts performs RFC 8785 JCS; the v0 profile
// schema/declaration boundary and canonical form live in src/participantProfile.ts;
// home_domain and fixed .well-known URL rules come from src/federationFetch.ts.
// No second descriptor hash, JCS implementation, or profile schema exists here.
//
// Boundary: this is a participant-side, offline generator. It performs no
// network I/O, needs no gateway call or operator token, holds no gateway
// signing key and claims no authority. The participant's private key is parsed
// or generated locally only for the caller's chosen key file; the hosted
// gateway never holds it. `join register` lives in src/joinRegister.ts (S2).

import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import type { UiaModule } from "./adapters/uiaAdapter.js";
import type { AdmissionRefusalReason } from "./admission.js";
import { canonicalizeToBytes } from "./canonical.js";
import {
  deriveIdentityPublicationUrl,
  deriveProfileUrl,
  IDENTITY_PUBLICATION_MAX_BYTES,
} from "./federationFetch.js";
import {
  checkIdentityBinding,
  IDENTITY_PUBLICATION_FORMAT,
  parseIdentityPublication,
} from "./identityPublication.js";
import {
  canonicalProfileFromBytes,
  decodeStrictUtf8,
  PROFILE_MAX_BYTES,
  type ProfileContentReason,
} from "./participantProfile.js";

export const JOIN_IDENTITY_FILE_NAME = "identity.json";
export const JOIN_PROFILE_FILE_NAME = "profile.json";
export const JOIN_DEFAULT_PARTICIPANT_KIND = "AGENT" as const;
export const JOIN_DEFAULT_VERSION_LABEL = "1.0.0" as const;
export const JOIN_DEFAULT_VERSION_SCHEME = "SEMVER_2" as const;
export const JOIN_CREDENTIAL_USAGE = "AUTHENTICATION" as const;
// A fresh credential becomes valid shortly before creation so minor clock skew
// between the participant host and a gateway cannot reject the first
// registration. The value is a local validity bound, not a trust claim.
export const JOIN_CREDENTIAL_NOT_BEFORE_GRACE_MS = 60_000;

/**
 * Closed refusal vocabulary for `join init`. Every code is an existing
 * admission-registry static reason (no new reason vocabulary); the messages are
 * fixed strings that never echo paths, key material, or exception text.
 */
export const JOIN_INIT_REFUSAL_REASONS = [
  "invalid_request",
  "identity_url_invalid",
  "participant_record_invalid",
  "identity_descriptor_invalid",
  "profile_body_too_large",
  "profile_invalid_encoding",
  "profile_invalid_json",
  "profile_too_deep",
  "profile_schema_invalid",
  "identity_publication_invalid",
  "no_verification_key",
  "internal_error",
] as const;

export type JoinInitRefusalReason = (typeof JOIN_INIT_REFUSAL_REASONS)[number];

const JOIN_INIT_REFUSAL_MESSAGES: Record<JoinInitRefusalReason, string> = {
  invalid_request: "The join init request is invalid.",
  identity_url_invalid: "The domain is not a valid bare home_domain hostname.",
  participant_record_invalid: "The generated participant_record failed UIA validation.",
  identity_descriptor_invalid: "The generated identity_version_descriptor failed UIA validation.",
  profile_body_too_large: "The profile document exceeds 16,384 bytes.",
  profile_invalid_encoding: "The profile document is not valid UTF-8 or starts with a BOM.",
  profile_invalid_json: "The profile document is not strict, duplicate-free JSON.",
  profile_too_deep: "The profile document exceeds the maximum nesting depth.",
  profile_schema_invalid: "The profile document is not a valid Participant Profile v0 declaration.",
  identity_publication_invalid: "The generated identity publication is not a valid v0 publication document.",
  no_verification_key: "No usable ed25519 key was provided.",
  internal_error: "The join init operation could not be completed.",
};

export interface JoinInitRefusal {
  readonly ok: false;
  readonly reason: JoinInitRefusalReason;
  readonly message: string;
}

/** Builds a refusal with a caller-supplied, fixed static message. */
export function joinInitRefusal(reason: JoinInitRefusalReason, message?: string): JoinInitRefusal {
  return { ok: false, reason, message: message ?? JOIN_INIT_REFUSAL_MESSAGES[reason] };
}

export const JOIN_INIT_REFUSAL_TEXT: Readonly<Record<JoinInitRefusalReason, string>> =
  JOIN_INIT_REFUSAL_MESSAGES;

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export interface GeneratedEd25519KeyPair {
  /** PKCS#8 PEM private key; the caller owns where this secret is written. */
  readonly privateKeyPem: string;
  /** Raw 32-byte ed25519 public key as unpadded base64url (43 characters). */
  readonly publicKeyCanonical: string;
}

/**
 * Generates a fresh ed25519 key pair locally. This is participant-side tooling,
 * not the gateway: no route in the gateway imports or calls this for a stored
 * key, and the private half is never written by `join init` unless the caller
 * passes an explicit `--generate-key <path>`.
 */
export function generateEd25519KeyPair(): GeneratedEd25519KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ format: "pem", type: "pkcs8" }) as string;
  const publicKeyCanonical = rawPublicKeyOf(publicKey);
  if (publicKeyCanonical === null) {
    throw new Error("generated key is not an ed25519 public key");
  }
  return { privateKeyPem, publicKeyCanonical };
}

export interface ParsedEd25519Key {
  /** Raw 32-byte ed25519 public key as unpadded base64url (43 characters). */
  readonly publicKeyCanonical: string;
  /** Present when the input carried a private key (PKCS#8 PEM or JSON seed). */
  readonly privateKeyPem?: string;
}

export type Ed25519KeyParseResult = { readonly ok: true; readonly value: ParsedEd25519Key } | JoinInitRefusal;

function rawPublicKeyOf(key: KeyObject): string | null {
  try {
    if (key.asymmetricKeyType !== "ed25519") return null;
    const publicKey = key.type === "public" ? key : createPublicKey(key);
    if (publicKey.asymmetricKeyType !== "ed25519") return null;
    const der = publicKey.export({ format: "der", type: "spki" }) as Buffer;
    if (der.length !== ED25519_SPKI_PREFIX.length + 32) return null;
    const raw = der.subarray(der.length - 32);
    if (raw.length !== 32) return null;
    return Buffer.from(raw).toString("base64url");
  } catch {
    return null;
  }
}

function publicKeyFromRaw(raw: Uint8Array): KeyObject | null {
  if (raw.length !== 32) return null;
  try {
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

function privateKeyFromSeed(seed: Uint8Array): KeyObject | null {
  if (seed.length !== 32) return null;
  try {
    const key = createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed)]),
      format: "der",
      type: "pkcs8",
    });
    return key.asymmetricKeyType === "ed25519" ? key : null;
  } catch {
    return null;
  }
}

/** Decodes a raw 32-byte key encoded as base64url, standard base64, or 64-hex. */
function decodeRawKeyText(value: string): Uint8Array | null {
  const trimmed = value.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return new Uint8Array(Buffer.from(trimmed, "hex"));
  }
  const base64url = /^([A-Za-z0-9_-]{43})(?:=)?$/.exec(trimmed);
  if (base64url !== null && base64url[1] !== undefined) {
    const bytes = Buffer.from(`${base64url[1].replace(/-/g, "+").replace(/_/g, "/")}=`, "base64");
    return bytes.length === 32 ? new Uint8Array(bytes) : null;
  }
  const base64 = /^([A-Za-z0-9+/]{43})(?:=)?$/.exec(trimmed);
  if (base64 !== null && base64[1] !== undefined) {
    const bytes = Buffer.from(base64[1], "base64");
    return bytes.length === 32 ? new Uint8Array(bytes) : null;
  }
  return null;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value) as unknown;
  return prototype === Object.prototype || prototype === null;
}

function badKey(): JoinInitRefusal {
  return joinInitRefusal("no_verification_key");
}

/**
 * Parses participant ed25519 key material for `join init`.
 *
 * Accepted forms:
 * - PKCS#8 PEM private key (canonical; reusable by `join register` S2);
 * - SPKI PEM public key;
 * - one raw public key encoded as 43-character base64url, standard base64, or
 *   64-hex;
 * - the JSON key file written by `scripts/generate-key.ts` (`privateRaw` seed
 *   and/or `publicKeyRaw` public key, base64url).
 *
 * A bare raw 32-byte value is interpreted as a PUBLIC key: the same 32 bytes
 * cannot distinguish an ed25519 seed from a public key, so private seeds must
 * use PKCS#8 PEM or the labelled JSON form.
 */
export function parseEd25519KeyMaterial(input: string | Uint8Array): Ed25519KeyParseResult {
  let text: string;
  if (typeof input === "string") {
    text = input;
  } else {
    const decoded = decodeStrictUtf8(input);
    if (decoded === null) return badKey();
    text = decoded;
  }
  const trimmed = text.trim();
  if (trimmed.length === 0) return badKey();

  if (trimmed.startsWith("-----BEGIN ")) {
    try {
      const candidate = createPrivateKey(trimmed);
      if (candidate.asymmetricKeyType === "ed25519") {
        const publicKeyCanonical = rawPublicKeyOf(candidate);
        if (publicKeyCanonical !== null) {
          const privateKeyPem = candidate.export({ format: "pem", type: "pkcs8" }) as string;
          return { ok: true, value: { publicKeyCanonical, privateKeyPem } };
        }
      }
    } catch {
      // Fall through to the public-key PEM form.
    }
    try {
      const publicKey = createPublicKey(trimmed);
      if (publicKey.asymmetricKeyType === "ed25519") {
        const publicKeyCanonical = rawPublicKeyOf(publicKey);
        if (publicKeyCanonical !== null) return { ok: true, value: { publicKeyCanonical } };
      }
    } catch {
      // Refused below as no usable ed25519 key.
    }
    return badKey();
  }

  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return badKey();
    }
    if (!isPlainRecord(parsed)) return badKey();
    const privateRaw = parsed.privateRaw;
    const publicRaw = parsed.publicKeyRaw;
    if (typeof privateRaw === "string") {
      const seed = decodeRawKeyText(privateRaw);
      if (seed === null) return badKey();
      const privateKey = privateKeyFromSeed(seed);
      if (privateKey === null) return badKey();
      const derivedPublic = rawPublicKeyOf(privateKey);
      if (derivedPublic === null) return badKey();
      if (publicRaw !== undefined) {
        if (typeof publicRaw !== "string") return badKey();
        const declared = decodeRawKeyText(publicRaw);
        if (declared === null || Buffer.from(declared).toString("base64url") !== derivedPublic) {
          return badKey();
        }
      }
      const privateKeyPem = privateKey.export({ format: "pem", type: "pkcs8" }) as string;
      return { ok: true, value: { publicKeyCanonical: derivedPublic, privateKeyPem } };
    }
    if (typeof publicRaw === "string") {
      const raw = decodeRawKeyText(publicRaw);
      if (raw === null) return badKey();
      const key = publicKeyFromRaw(raw);
      if (key === null) return badKey();
      const publicKeyCanonical = rawPublicKeyOf(key);
      if (publicKeyCanonical === null) return badKey();
      return { ok: true, value: { publicKeyCanonical } };
    }
    return badKey();
  }

  const raw = decodeRawKeyText(trimmed);
  if (raw === null) return badKey();
  const key = publicKeyFromRaw(raw);
  if (key === null) return badKey();
  const publicKeyCanonical = rawPublicKeyOf(key);
  if (publicKeyCanonical === null) return badKey();
  return { ok: true, value: { publicKeyCanonical } };
}

export interface ParsedEd25519PublicKey {
  /** Raw 32-byte ed25519 public key as unpadded base64url (43 characters). */
  readonly publicKeyCanonical: string;
}

export type Ed25519PublicKeyParseResult =
  | { readonly ok: true; readonly value: ParsedEd25519PublicKey }
  | JoinInitRefusal;

const CANONICAL_RAW_PUBLIC_KEY = /^[A-Za-z0-9_-]{43}$/;
const PUBLIC_KEY_PEM_BEGIN = "-----BEGIN PUBLIC KEY-----";
const PUBLIC_KEY_PEM_END = "-----END PUBLIC KEY-----";
const PRIVATE_KEY_FIELD = /^(?:d|seed)$|private/i;

function decodeCanonicalRawPublicKey(text: string): Uint8Array | null {
  if (!CANONICAL_RAW_PUBLIC_KEY.test(text)) return null;
  const bytes = Buffer.from(text, "base64url");
  if (bytes.length !== 32) return null;
  // The final base64url character carries two unused bits; require the exact
  // canonical encoding rather than accepting any string that decodes to 32 bytes.
  if (bytes.toString("base64url") !== text) return null;
  return new Uint8Array(bytes);
}

function containsPrivateKeyField(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(containsPrivateKeyField);
  if (!isPlainRecord(value)) return false;
  return Object.entries(value).some(
    ([key, child]) => PRIVATE_KEY_FIELD.test(key) || containsPrivateKeyField(child),
  );
}

/**
 * Strict public-only key boundary for the hosted `POST /join/init` route.
 *
 * Accepted forms (Issue #148):
 * - the canonical raw 32-byte ed25519 public key as 43-character unpadded
 *   base64url;
 * - an SPKI PEM public key (`-----BEGIN PUBLIC KEY-----`);
 * - a public JWK OKP (`kty: "OKP"`, `crv: "Ed25519"`, `x`).
 *
 * No multibase form is accepted. Private-key material — including a PKCS#8 PEM,
 * the `scripts/generate-key.ts` JSON (`privateRaw`) and a private JWK (`d`) — is
 * refused with the same static `no_verification_key` refusal; no private branch
 * is ever attempted. This is deliberately separate from the CLI's
 * parseEd25519KeyMaterial, which accepts private inputs for local signing.
 */
export function parsePublicEd25519KeyMaterial(input: string): Ed25519PublicKeyParseResult {
  const trimmed = input.trim();
  if (trimmed.length === 0) return badKey();

  if (trimmed.startsWith(PUBLIC_KEY_PEM_BEGIN)) {
    if (!trimmed.endsWith(PUBLIC_KEY_PEM_END)) return badKey();
    try {
      const publicKey = createPublicKey(trimmed);
      if (publicKey.asymmetricKeyType !== "ed25519") return badKey();
      const publicKeyCanonical = rawPublicKeyOf(publicKey);
      if (publicKeyCanonical === null) return badKey();
      return { ok: true, value: { publicKeyCanonical } };
    } catch {
      return badKey();
    }
  }

  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return badKey();
    }
    if (!isPlainRecord(parsed) || containsPrivateKeyField(parsed)) return badKey();
    if (parsed.kty !== "OKP" || parsed.crv !== "Ed25519" || typeof parsed.x !== "string") {
      return badKey();
    }
    const raw = decodeCanonicalRawPublicKey(parsed.x);
    if (raw === null) return badKey();
    const publicKey = publicKeyFromRaw(raw);
    if (publicKey === null) return badKey();
    const publicKeyCanonical = rawPublicKeyOf(publicKey);
    if (publicKeyCanonical === null) return badKey();
    return { ok: true, value: { publicKeyCanonical } };
  }

  const raw = decodeCanonicalRawPublicKey(trimmed);
  if (raw === null) return badKey();
  const publicKey = publicKeyFromRaw(raw);
  if (publicKey === null) return badKey();
  const publicKeyCanonical = rawPublicKeyOf(publicKey);
  if (publicKeyCanonical === null) return badKey();
  return { ok: true, value: { publicKeyCanonical } };
}

export interface JoinProfileReference {
  readonly media_type: "application/json";
  readonly canonicalization: "RFC8785-JCS";
  readonly hash: { readonly algorithm: "sha256"; readonly value: string };
}

export interface JoinIdentityPublicationDocument {
  readonly format: typeof IDENTITY_PUBLICATION_FORMAT;
  readonly participant_record: Record<string, unknown>;
  readonly identity_version_descriptor: Record<string, unknown>;
}

export interface JoinInitBuildInput {
  /** Bare DNS home_domain, e.g. `agent.example.com`; normalized lowercase. */
  readonly homeDomain: string;
  /** Bytes of the explicit Participant Profile v0 file. */
  readonly profileBytes: Uint8Array;
  /** Ed25519 key material accepted by parseEd25519KeyMaterial. */
  readonly key: string | Uint8Array;
  /** Evaluation/creation instant in epoch milliseconds; defaults to Date.now(). */
  readonly now?: number;
}

export interface JoinInitSuccess {
  readonly ok: true;
  readonly homeDomain: string;
  readonly participantId: string;
  readonly identityVersionId: string;
  readonly createdAt: number;
  readonly publicKeyCanonical: string;
  readonly privateKeyPem?: string;
  readonly profileDocument: unknown;
  readonly canonicalProfileBytes: Uint8Array;
  readonly profileSha256: string;
  readonly profileUrn: string;
  readonly profileRef: JoinProfileReference;
  readonly identityDocument: JoinIdentityPublicationDocument;
  readonly identityBytes: Uint8Array;
  readonly descriptorHash: string;
}

export type JoinInitOutcome = JoinInitSuccess | JoinInitRefusal;

function profileRefusal(reason: ProfileContentReason): JoinInitRefusal {
  switch (reason) {
    case "profile_body_too_large":
    case "profile_invalid_encoding":
    case "profile_invalid_json":
    case "profile_too_deep":
    case "profile_schema_invalid":
      return joinInitRefusal(reason);
    default:
      return joinInitRefusal("internal_error");
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Offline identity/profile generation. Pure apart from key parsing and
 * deterministic given `now` and the same UIA library; no file or network I/O.
 * Domain, profile, key and records are validated before any bytes are returned.
 */
export function buildJoinInit(
  input: JoinInitBuildInput,
  uia: Pick<UiaModule, "validateParticipantRecord" | "validateIdentityVersionDescriptor" | "descriptorHash">,
): JoinInitOutcome {
  const createdAt = input.now ?? Date.now();
  if (!Number.isFinite(createdAt) || !Number.isSafeInteger(createdAt)) {
    return joinInitRefusal("invalid_request", "The join init timestamp is invalid.");
  }

  const identityUrl = deriveIdentityPublicationUrl(input.homeDomain);
  const profileUrl = deriveProfileUrl(input.homeDomain);
  if (!identityUrl.ok || !profileUrl.ok) return joinInitRefusal("identity_url_invalid");
  const homeDomain = identityUrl.hostname;

  const profile = canonicalProfileFromBytes(input.profileBytes);
  if (!profile.ok) return profileRefusal(profile.reason);
  if (profile.canonicalBytes.byteLength > PROFILE_MAX_BYTES) {
    return joinInitRefusal("profile_body_too_large");
  }

  const keyResult = parseEd25519KeyMaterial(input.key);
  if (!keyResult.ok) return keyResult;
  const { publicKeyCanonical } = keyResult.value;

  const participantId = `participant:${homeDomain}`;
  // S1 (and S2) always emit the initial version id for the domain. Version
  // selection / rotation (so a changed profile or key does not reuse a
  // published id) is deferred to a follow-up.
  const identityVersionId = `idv:${homeDomain}@1`;

  const participantRecordInput = {
    id: participantId,
    kind: JOIN_DEFAULT_PARTICIPANT_KIND,
    home_domain: homeDomain,
    registered_at: createdAt,
  };
  const participantResult = uia.validateParticipantRecord(participantRecordInput);
  if (!participantResult.ok || !isRecord(participantResult.value)) {
    return joinInitRefusal("participant_record_invalid");
  }

  const profileRef: JoinProfileReference = {
    media_type: "application/json",
    canonicalization: "RFC8785-JCS",
    hash: { algorithm: "sha256", value: profile.sha256 },
  };

  const descriptorInput = {
    id: identityVersionId,
    participant_id: participantId,
    version_label: JOIN_DEFAULT_VERSION_LABEL,
    version_scheme: JOIN_DEFAULT_VERSION_SCHEME,
    declared_protocols: [] as string[],
    profile_ref: profileRef,
    public_credentials: [
      {
        credential_id: `cred:${homeDomain}:ed25519:1`,
        issuer_domain: `domain:${homeDomain}`,
        usage: [JOIN_CREDENTIAL_USAGE],
        algorithm_family: "ed25519",
        public_key_canonical: publicKeyCanonical,
        not_before: createdAt - JOIN_CREDENTIAL_NOT_BEFORE_GRACE_MS,
      },
    ],
    lineage: [] as unknown[],
    published_at: createdAt,
  };
  const descriptorResult = uia.validateIdentityVersionDescriptor(descriptorInput);
  if (!descriptorResult.ok || !isRecord(descriptorResult.value)) {
    return joinInitRefusal("identity_descriptor_invalid");
  }

  const envelope = {
    format: IDENTITY_PUBLICATION_FORMAT,
    participant_record: participantResult.value,
    identity_version_descriptor: descriptorResult.value,
  };
  let identityBytes: Uint8Array;
  try {
    identityBytes = canonicalizeToBytes(envelope);
  } catch {
    return joinInitRefusal("identity_publication_invalid");
  }
  if (identityBytes.byteLength > IDENTITY_PUBLICATION_MAX_BYTES) {
    return joinInitRefusal("identity_publication_invalid");
  }

  // Re-read the generated bytes through the gateway's own strict publication
  // parser and binding rule. This is the same boundary registration uses, so a
  // locally generated file cannot drift from what the gateway accepts.
  const parsed = parseIdentityPublication(identityBytes, uia);
  if (!parsed.ok) return joinInitRefusal("identity_publication_invalid");
  const binding = checkIdentityBinding({
    homeDomain,
    participantId,
    identityVersionId,
    participant: parsed.participant,
    descriptor: parsed.descriptor,
  });
  if (!binding.ok) return joinInitRefusal("identity_publication_invalid");

  const identityDocument: JoinIdentityPublicationDocument = {
    format: IDENTITY_PUBLICATION_FORMAT,
    participant_record: parsed.participant,
    identity_version_descriptor: parsed.descriptor,
  };

  return {
    ok: true,
    homeDomain,
    participantId,
    identityVersionId,
    createdAt,
    publicKeyCanonical,
    ...(keyResult.value.privateKeyPem === undefined ? {} : { privateKeyPem: keyResult.value.privateKeyPem }),
    profileDocument: profile.document,
    canonicalProfileBytes: profile.canonicalBytes,
    profileSha256: profile.sha256,
    profileUrn: profile.urn,
    profileRef,
    identityDocument,
    identityBytes,
    descriptorHash: parsed.descriptorHash,
  };
}

/** Type guard: the join-init refusal vocabulary is a subset of the admission vocabulary. */
export function isJoinInitRefusalReason(reason: string): reason is JoinInitRefusalReason {
  return (JOIN_INIT_REFUSAL_REASONS as readonly string[]).includes(reason);
}

// Compile-time check that every documented join reason is an existing admission
// refusal reason (no new vocabulary). This is erased at runtime.
type AssertJoinReasonSubset<T extends AdmissionRefusalReason> = T;
export type _JoinInitReasonsAreAdmissionReasons = AssertJoinReasonSubset<JoinInitRefusalReason>;
