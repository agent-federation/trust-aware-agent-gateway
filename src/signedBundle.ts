// Signed evidence bundles (Issue #23).
//
// A bundle binds the target's DEFINITION to its EVIDENCE with an Ed25519
// signature:
//
//   { payload: { purpose, formatVersion, targetRef, participantId,
//                identityVersionId, originVersionId, evidence },
//     keyId, algorithm: "ed25519", signature }
//
// The payload is canonicalised with RFC 8785 JCS (src/canonical.ts) and the
// signature covers those exact bytes — never `JSON.stringify` output, which
// depends on insertion order and on which values happen to be `undefined`.
//
// THREE OUTCOMES, NOT TWO
// Verification answers "were these bytes signed by this key?". Authorization
// answers "may this key attest for this?". They are reported separately
// (Issue #23, constraint 1) because collapsing them makes a key that is merely
// PRESENT look like a key that is ENTITLED, and makes a key that is entitled but
// not scoped look like a forgery. Both wrong answers are cheap to produce and
// expensive to notice.
//
// WHERE CONTEXT IS CHECKED
// `verifyBundle` answers the cryptographic questions only. Whether the bundle
// describes the target being evaluated — the replay guard — is a CONTEXT
// question answered by the orchestrator. The two are reported apart for the same
// reason as verification and authorization: a perfectly signed bundle for
// someone else's target is not a forgery, it is the wrong document.
//
// WHAT A VALID SIGNATURE MEANS — AND DOES NOT
// It does not make evidence true, it does not satisfy UIA identity or provenance,
// and it does not produce `accepted`. It removes one specific limitation: "this
// evidence is unsigned, so the gateway cannot tell who vouched for it". The
// policy still decides, on all the same evidence.

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import { CanonicalizationError, canonicalizeToBytes } from "./canonical.js";
import {
  authorizeKey,
  BUNDLE_PURPOSE,
  type DeploymentEnvironment,
  deploymentEnvironment,
  isDemoKey,
  KEY_AUTHORIZATION_POLICY_VERSION,
  type KeyAuthorization,
  type TrustedKey,
} from "./trustRoots.js";

/** The only bundle format this build understands. */
export const BUNDLE_FORMAT_VERSION = 1;
/** The only signature algorithm. Listed explicitly so the field is not free text. */
export const BUNDLE_ALGORITHM = "ed25519";

export class SignedBundleError extends Error {
  constructor(
    message: string,
    public readonly problems: readonly string[] = [],
  ) {
    super(message);
    this.name = "SignedBundleError";
  }
}

/**
 * The data the signature covers.
 *
 * Every field Issue #23 requires to be bound is here: targetRef, participantId,
 * identityVersionId, originVersionId, the evidence content, the format version
 * and the purpose. `purpose` is the domain separator — a signature minted for
 * this protocol cannot be replayed as a signature for some other payload shape,
 * because the purpose string is part of the signed bytes.
 */
export interface BundlePayload {
  readonly purpose: typeof BUNDLE_PURPOSE;
  readonly formatVersion: number;
  readonly targetRef: string;
  readonly participantId: string;
  readonly identityVersionId: string;
  readonly originVersionId: string;
  /** The evidence document itself, embedded — not a pointer to it. */
  readonly evidence: unknown;
}

export interface SignedBundle {
  readonly payload: BundlePayload;
  readonly keyId: string;
  readonly algorithm: typeof BUNDLE_ALGORITHM;
  /** Base64url Ed25519 signature over the JCS bytes of `payload`. */
  readonly signature: string;
}

/**
 * Signature verification, on its own.
 *
 * `crypto-unavailable` is distinct from `invalid` on purpose: a runtime without
 * a usable Ed25519 implementation has not proven anything about the bundle, and
 * reporting that as "invalid" would be a fabricated finding — the same class of
 * error the evidence vocabulary already forbids (`error`, never `failed`).
 */
export type SignatureVerification =
  | { readonly status: "valid" }
  | { readonly status: "invalid"; readonly reason: string }
  | { readonly status: "crypto-unavailable"; readonly reason: string };

/**
 * The complete outcome of evaluating a bundle against the trust root.
 *
 * `eligible` is true only for `valid` + `authorized`. Everything else is a
 * refusal whose reason the caller must surface as an `error`, never as a
 * verdict about the target.
 */
export interface BundleVerification {
  /**
   * True only when the signature is valid AND the key is authorized — i.e. the
   * bundle is cryptographically fit to be considered for this evidence.
   *
   * NOT the same as "usable for this target": whether the bundle describes the
   * target being evaluated, and embeds the evidence being evaluated, is a
   * CONTEXT question answered by the orchestrator. Keeping the names apart
   * prevents "the signature checked out" from being read as "this is the right
   * evidence for this target".
   */
  readonly eligible: boolean;
  /** Digest of the canonical payload bytes: what the signature covers. */
  readonly payloadDigest: string;
  /** Digest of the whole bundle document: what the decision binds. */
  readonly bundleDigest: string;
  readonly signature: SignatureVerification;
  readonly authorization: KeyAuthorization;
  /** The key, when it was found (even if unauthorized). */
  readonly key: TrustedKey | null;
  /** The policy version that was applied. Part of the decision identity. */
  readonly policyVersion: string;
  /** The deployment environment the key was authorized against. */
  readonly environment: DeploymentEnvironment;
}

/** sha256 over bytes, in the `sha256:<hex>` shape used throughout the repo. */
function sha256Hex(bytes: Uint8Array | string): string {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function base64UrlToBytes(value: string, at: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new SignedBundleError(`${at} is not base64url`);
  }
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const withPadding = padded + "=".repeat((4 - (padded.length % 4)) % 4);
  return new Uint8Array(Buffer.from(withPadding, "base64"));
}

/**
 * Builds the SPKI DER wrapper around a raw 32-byte Ed25519 public key.
 *
 * Node wants a KeyObject; a raw key is what we store (it is what the JWK `x`
 * field is). The prefix is the fixed RFC 8410 SubjectPublicKeyInfo header for
 * Ed25519 — 12 bytes, then the 32-byte key.
 */
function ed25519PublicKeyFromRaw(raw: Uint8Array): ReturnType<typeof createPublicKey> {
  if (raw.length !== 32) {
    throw new SignedBundleError(`an Ed25519 public key must be 32 bytes, got ${String(raw.length)}`);
  }
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  return createPublicKey({ key: Buffer.concat([spkiPrefix, Buffer.from(raw)]), format: "der", type: "spki" });
}

/** Canonical bytes of a payload. Throws `CanonicalizationError` on bad input. */
export function payloadBytes(payload: BundlePayload): Uint8Array {
  return canonicalizeToBytes(payload);
}

/**
 * Signs a payload. Used by offline tooling (scripts/sign-bundle.ts) and the
 * tests — never by the server. The gateway only ever VERIFIES, so a compromised
 * gateway can refuse evidence but cannot mint it.
 */
export function signBundle(payload: BundlePayload, keyId: string, privateKeySeed: Uint8Array): SignedBundle {
  const prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const key = createPrivateKey({
    key: Buffer.concat([prefix, Buffer.from(privateKeySeed)]),
    format: "der",
    type: "pkcs8",
  });
  const signature = cryptoSign(null, payloadBytes(payload), key);
  return {
    payload,
    keyId,
    algorithm: BUNDLE_ALGORITHM,
    signature: Buffer.from(signature).toString("base64url"),
  };
}

/**
 * Reads one JSON string literal starting at `start` (which must be `"`), and
 * returns its DECODED value plus the index just past the closing quote.
 *
 * Decoding is the point: `purpose` and `purpose` are the same property name but
 * different source text, and a scanner that compares source spellings sees two
 * distinct keys. Comparing decoded names is the only comparison that matches what
 * `JSON.parse` will do.
 *
 * `TextEncoder`/`TextDecoder` are deliberately not used here — the decoding rules
 * are JSON's own (`\uXXXX` escapes, including surrogate pairs), not UTF-8's.
 */
function readJsonString(text: string, start: number): { value: string; next: number } {
  let index = start + 1;
  let value = "";
  while (index < text.length) {
    const char = text[index];
    if (char === '"') return { value, next: index + 1 };
    if (char !== "\\") {
      value += char;
      index += 1;
      continue;
    }
    const escaped = text[index + 1];
    switch (escaped) {
      case '"':
        value += '"';
        index += 2;
        break;
      case "\\":
        value += "\\";
        index += 2;
        break;
      case "/":
        value += "/";
        index += 2;
        break;
      case "b":
        value += "\b";
        index += 2;
        break;
      case "f":
        value += "\f";
        index += 2;
        break;
      case "n":
        value += "\n";
        index += 2;
        break;
      case "r":
        value += "\r";
        index += 2;
        break;
      case "t":
        value += "\t";
        index += 2;
        break;
      case "u": {
        // A `\uXXXX` escape may be one half of a surrogate pair; `String.fromCharCode`
        // assembles the two units and the pair reads back as one code point.
        const hex = text.slice(index + 2, index + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          throw new SignedBundleError("invalid JSON", [`malformed \\u escape at index ${String(index)}`]);
        }
        value += String.fromCharCode(Number.parseInt(hex, 16));
        index += 6;
        break;
      }
      default:
        throw new SignedBundleError("invalid JSON", [`unknown escape "\\${String(escaped)}"`]);
    }
  }
  throw new SignedBundleError("invalid JSON", ["unterminated string"]);
}

/**
 * Detects duplicate keys in a raw JSON text, and refuses them.
 *
 * `JSON.parse` keeps the LAST occurrence of a duplicated key and reports nothing,
 * which is a signature hazard rather than a style issue: the bytes a signer
 * produced can contain two different values for one field, a verifier's parse
 * silently picks one, and two implementations that pick differently disagree
 * about what was signed while both report success. I-JSON (RFC 7493) forbids
 * duplicates for exactly this reason.
 *
 * This walks structure (object/array frames) and compares DECODED property names,
 * so `"purpose"` and `"purpose"` are one key. An earlier version compared raw
 * literal text and could be bypassed with an escape — the check sits on the
 * signature input boundary, so an approximation of JSON parsing is not enough.
 *
 * Values are skipped structurally: a string is consumed as a string wherever it
 * appears, so repeated string VALUES in an array are never mistaken for keys.
 */
export function assertNoDuplicateJsonKeys(text: string, at: string): void {
  type Frame =
    | { kind: "object"; keys: Set<string>; expectKey: boolean }
    // An array never has keys; keeping it as its own frame is what stops a
    // repeated string VALUE from being compared as a property name.
    | { kind: "array" };
  const stack: Frame[] = [];
  let index = 0;
  while (index < text.length) {
    const char = text[index];
    if (char === '"') {
      const { value, next } = readJsonString(text, index);
      const frame = stack.at(-1);
      if (frame?.kind === "object" && frame.expectKey) {
        if (frame.keys.has(value)) {
          throw new SignedBundleError(`${at} contains a duplicate key`, [`duplicate key: ${value}`]);
        }
        frame.keys.add(value);
        frame.expectKey = false;
      }
      index = next;
      continue;
    }
    if (char === "{") {
      stack.push({ kind: "object", keys: new Set(), expectKey: true });
    } else if (char === "[") {
      stack.push({ kind: "array" });
    } else if (char === "}" || char === "]") {
      stack.pop();
    } else if (char === ",") {
      const frame = stack.at(-1);
      if (frame?.kind === "object") frame.expectKey = true;
    }
    index += 1;
  }
}

/**
 * Parses an untrusted value into a bundle, or throws `SignedBundleError`.
 *
 * Structural validation is NOT a trust decision: a well-formed bundle is only
 * well-formed. Everything that matters happens in `verifyBundle`.
 */
export function parseBundle(value: unknown): SignedBundle {
  return parseBundleValue(value);
}

/**
 * Parses bundle TEXT, refusing duplicate keys before `JSON.parse` can lose them.
 *
 * This is what the evaluator uses: by the time a JavaScript value exists, a
 * duplicated key is already gone and cannot be reported.
 */
export function parseBundleText(text: string, at = "bundle"): SignedBundle {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new SignedBundleError(`${at} is not valid JSON`, [
      error instanceof Error ? error.message : String(error),
    ]);
  }
  assertNoDuplicateJsonKeys(text, at);
  return parseBundleValue(value);
}

function parseBundleValue(value: unknown): SignedBundle {
  const problems: string[] = [];
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new SignedBundleError("a signed bundle must be an object", ["expected an object"]);
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!["payload", "keyId", "algorithm", "signature"].includes(key)) {
      problems.push(`unknown field "${key}"`);
    }
  }
  if (record.algorithm !== BUNDLE_ALGORITHM) {
    problems.push(`algorithm must be "${BUNDLE_ALGORITHM}", got ${JSON.stringify(record.algorithm)}`);
  }
  if (typeof record.keyId !== "string" || record.keyId.length === 0) {
    problems.push("keyId must be a non-empty string");
  }
  if (typeof record.signature !== "string" || record.signature.length === 0) {
    problems.push("signature must be a non-empty string");
  }
  const payload = record.payload;
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    problems.push("payload must be an object");
  } else {
    const p = payload as Record<string, unknown>;
    if (p.purpose !== BUNDLE_PURPOSE) {
      problems.push(
        `payload.purpose must be "${BUNDLE_PURPOSE}" (domain separation), got ${JSON.stringify(p.purpose)}`,
      );
    }
    if (p.formatVersion !== BUNDLE_FORMAT_VERSION) {
      // A v2 bundle read by a v1 verifier must be refused, not partially
      // interpreted: unknown fields could carry meaning we would silently drop.
      problems.push(
        `payload.formatVersion must be ${String(BUNDLE_FORMAT_VERSION)}, got ${JSON.stringify(p.formatVersion)}`,
      );
    }
    for (const field of ["targetRef", "participantId", "identityVersionId", "originVersionId"] as const) {
      const value = p[field];
      if (typeof value !== "string" || value.length === 0) {
        problems.push(`payload.${field} must be a non-empty string`);
      }
    }
    if (!("evidence" in p)) {
      problems.push("payload.evidence is required (the evidence is embedded, not referenced)");
    }
    const known = [
      "purpose",
      "formatVersion",
      "targetRef",
      "participantId",
      "identityVersionId",
      "originVersionId",
      "evidence",
    ];
    for (const key of Object.keys(p)) {
      if (!known.includes(key)) problems.push(`payload has unknown field "${key}"`);
    }
  }
  if (problems.length > 0) {
    throw new SignedBundleError("malformed signed bundle", problems);
  }
  return value as SignedBundle;
}

/**
 * Verifies a bundle: signature first, then key authorization, reported apart.
 *
 * Never throws for verification outcomes — only for a key whose stored encoding
 * is corrupt, which is a build error rather than a bundle error.
 */
/**
 * Verifies a bundle against the trust root.
 *
 * @param rawDigest sha256 of the RAW BYTES the caller read. When provided it is
 *   used verbatim as `bundleDigest`, so the recorded digest always names the
 *   document that was presented — including when canonicalisation fails and no
 *   stable re-serialisation exists. Omitting it falls back to hashing a
 *   canonical re-serialisation, which is only correct for well-formed input.
 * @param keys the ACTIVE operational key set (Issue #62). Defaults to empty: no
 *   key is trusted unless the caller supplies the verified trust snapshot's
 *   keys, so a missing snapshot cannot fall back to an older trust root.
 */
export function verifyBundle(
  bundle: SignedBundle,
  environment: DeploymentEnvironment = deploymentEnvironment(),
  rawDigest?: string,
  keys: readonly TrustedKey[] = [],
): BundleVerification {
  let bytes: Uint8Array;
  try {
    bytes = payloadBytes(bundle.payload);
  } catch (error) {
    const reason = error instanceof CanonicalizationError ? error.message : String(error);
    return {
      eligible: false,
      payloadDigest: `unresolvable: ${reason}`,
      // The signature covers the payload, which could not be canonicalised, so
      // there is no payload digest. The BUNDLE digest must still identify the
      // document: two raw files that parse to the same object but differ in
      // spelling (escape forms, key order, whitespace) are two documents.
      bundleDigest: rawDigest ?? sha256Hex(JSON.stringify(bundle)),
      signature: { status: "invalid", reason: `payload is not canonicalisable: ${reason}` },
      authorization: authorizeKey(bundle.keyId, "target-evidence", environment, keys),
      key: null,
      policyVersion: KEY_AUTHORIZATION_POLICY_VERSION,
      environment,
    };
  }

  const payloadDigest = sha256Hex(bytes);
  const bundleDigest =
    rawDigest ??
    sha256Hex(
      canonicalizeToBytes({
        payload: bundle.payload,
        keyId: bundle.keyId,
        algorithm: bundle.algorithm,
        signature: bundle.signature,
      }),
    );
  const authorization = authorizeKey(bundle.keyId, "target-evidence", environment, keys);
  const key = authorization.kind === "unknown-key" ? null : authorization.key;

  const signature = verifySignature(bundle, bytes, key);

  return {
    eligible: signature.status === "valid" && authorization.kind === "authorized",
    payloadDigest,
    bundleDigest,
    signature,
    authorization,
    key,
    policyVersion: KEY_AUTHORIZATION_POLICY_VERSION,
    environment,
  };
}

function verifySignature(
  bundle: SignedBundle,
  bytes: Uint8Array,
  key: TrustedKey | null,
): SignatureVerification {
  if (key === null) {
    // The key is unknown, so there is nothing to check the signature against.
    // Reporting `invalid` here would claim the signature is bad; it is simply
    // unverifiable, and the missing authorization already fails the bundle.
    return {
      status: "invalid",
      reason: `key "${bundle.keyId}" is not in the trust root, so the signature cannot be checked`,
    };
  }
  let signatureBytes: Uint8Array;
  try {
    signatureBytes = base64UrlToBytes(bundle.signature, "signature");
  } catch (error) {
    return { status: "invalid", reason: error instanceof Error ? error.message : String(error) };
  }
  if (signatureBytes.length !== 64) {
    return {
      status: "invalid",
      reason: `an Ed25519 signature is 64 bytes, got ${String(signatureBytes.length)}`,
    };
  }
  try {
    const publicKey = ed25519PublicKeyFromRaw(
      base64UrlToBytes(key.publicKeyRaw, `trust root key ${key.keyId}`),
    );
    const ok = cryptoVerify(null, Buffer.from(bytes), publicKey, Buffer.from(signatureBytes));
    return ok
      ? { status: "valid" }
      : { status: "invalid", reason: "signature does not verify against the pinned key" };
  } catch (error) {
    // Ed25519 absent or unusable: not a finding about the bundle.
    return { status: "crypto-unavailable", reason: error instanceof Error ? error.message : String(error) };
  }
}

/** True when the verification used a demo key — surfaced in `limitations`. */
export function usesDemoKey(verification: BundleVerification): boolean {
  return verification.key !== null && isDemoKey(verification.key);
}
