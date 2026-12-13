// Signed trust-config snapshots (Issue #62).
//
// This is Tier 2 of the two-tier trust root: the operational keys (the ones that
// verify target evidence and assessor verdicts) are no longer compiled in. They
// arrive in a canonicalised JSON document, signed by a Tier-1 authority pinned
// in src/trustRoots.ts, and hash-chained to the snapshot before it.
//
// WHAT A SNAPSHOT BUYS
// Rotation, revocation and expiry of operational keys without rebuilding the
// gateway. A key that is compromised can be dropped from the next snapshot
// instead of waiting for a release.
//
// WHAT IT DOES NOT BUY
// It is not a trust score and it does not make a key trustworthy: it says which
// keys the pinned authority says are active at a given instant. The anchor is
// still a key in code, and a compromised authority can authorize anything.
//
// THE FIVE THINGS THAT ARE CHECKED, AND WHY EACH IS SEPARATE
//   1. BOUNDARY      the document has exactly the declared shape (strict types,
//                    strict ISO 8601 UTC instants, no unknown fields)
//   2. AUTHORITY     the signing key is a PINNED snapshot authority for this
//                    deployment environment
//   3. SIGNATURE     DSSE v1 PAE over the JCS payload verifies under Ed25519
//   4. CONTINUITY    previous_snapshot_digest is the accepted head (or genesis
//                    for epoch 1), and the epoch is strictly monotonic
//   5. FRESHNESS     evaluation_time is inside [issued_at, expires_at]
// Then keys are filtered: revoked ids are dropped, and so is every key outside
// its own [notBefore, notAfter).
//
// FAIL-CLOSED
// Every failure returns a structured error and NO keys. There is deliberately no
// fallback to an older snapshot, to the previous accepted keys, or to a built-in
// set: a verifier that keeps trusting the last known good configuration after
// failing to verify a new one turns a broken trust update into a silent no-op,
// and an attacker who can make verification fail controls the key set forever.
//
// OFFLINE AND DETERMINISTIC
// No network, no clock read inside verification: freshness is judged against the
// evaluation instant the caller passes. The same document, head and instant
// always produce the same answer.

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import { canonicalizeToBytes } from "./canonical.js";
import { decodeUtf8Strict, readBytesInsideRoot } from "./pathGuard.js";
import { assertNoDuplicateJsonKeys, SignedBundleError } from "./signedBundle.js";
import { isValidUtcInstant } from "./time.js";
import {
  authorizeSnapshotAuthority,
  type DeploymentEnvironment,
  deploymentEnvironment,
  KEY_SCOPES,
  type KeyScope,
  SNAPSHOT_AUTHORITY_KEYS,
  type SnapshotAuthorityKey,
  type TrustedKey,
} from "./trustRoots.js";

/** The DSSE payload type, and the snapshot's own schema identifier. */
export const TRUST_SNAPSHOT_SCHEMA = "tagw.trust-config-snapshot.v1";
/** The only signature algorithm this build understands. */
export const TRUST_SNAPSHOT_ALGORITHM = "ed25519";
/** Where the genesis snapshot is read from unless a caller overrides it. */
export const DEFAULT_TRUST_SNAPSHOT_PATH = "fixtures/trust-snapshot.json";
/** Sentinel predecessor of epoch 1. */
export const TRUST_SNAPSHOT_GENESIS_DIGEST = "sha256:genesis";
/** Optional deployment pin of the exact genesis digest. */
export const TRUST_SNAPSHOT_GENESIS_ENV_VAR = "GATEWAY_TRUST_SNAPSHOT_GENESIS_DIGEST";

/**
 * Structured failure codes. They are part of the public decision, so they are a
 * closed vocabulary rather than free text.
 */
export const TRUST_SNAPSHOT_ERROR_CODES = [
  /** No snapshot was configured or loaded. */
  "ERR_TRUST_SNAPSHOT_MISSING",
  /** Malformed, unauthorized, badly signed, or otherwise unusable. */
  "ERR_TRUST_SNAPSHOT_INVALID",
  /** Well-formed and authentic, but expired at the evaluation instant. */
  "ERR_TRUST_SNAPSHOT_STALE",
  /** Authentic, but older than, or forked from, the accepted head. */
  "ERR_TRUST_SNAPSHOT_ROLLBACK",
] as const;

export type TrustSnapshotErrorCode = (typeof TRUST_SNAPSHOT_ERROR_CODES)[number];

export class TrustSnapshotError extends Error {
  constructor(
    message: string,
    public readonly problems: readonly string[] = [],
  ) {
    super(message);
    this.name = "TrustSnapshotError";
  }
}

const DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

/** One operational key as the snapshot declares it. */
export interface TrustSnapshotKey {
  readonly keyId: string;
  /** Who holds the private half. Documentation for a reviewer; never parsed. */
  readonly owner: string;
  readonly algorithm: typeof TRUST_SNAPSHOT_ALGORITHM;
  /** Base64url-encoded 32-byte Ed25519 public key. */
  readonly publicKeyBase64: string;
  readonly scopes: readonly KeyScope[];
  readonly notBefore: string;
  readonly notAfter: string;
}

/**
 * The signed part of a snapshot.
 *
 * `previous_snapshot_digest` is the sha256 of the PREVIOUS payload's JCS bytes
 * (the same digest this module calls the snapshot digest). Chaining payloads
 * rather than whole documents keeps the link meaningful: the signature is not
 * part of what the next epoch commits to, so re-signing the same statement with
 * an equivalent authority does not fork the chain.
 */
export interface TrustSnapshotPayload {
  readonly schema: typeof TRUST_SNAPSHOT_SCHEMA;
  /** Monotonic, strictly increasing across accepted snapshots. */
  readonly epoch: number;
  readonly previous_snapshot_digest: string;
  readonly issued_at: string;
  readonly expires_at: string;
  readonly keys: readonly TrustSnapshotKey[];
  readonly revoked_key_ids: readonly string[];
}

export interface TrustSnapshotSignature {
  /** The Tier-1 authority that signed. Never an operational key. */
  readonly keyId: string;
  readonly algorithm: typeof TRUST_SNAPSHOT_ALGORITHM;
  /** Base64url Ed25519 signature over the DSSE PAE bytes. */
  readonly value: string;
}

/** The complete document as it is delivered and signed. */
export interface TrustConfigSnapshot extends TrustSnapshotPayload {
  readonly signature: TrustSnapshotSignature;
}

/**
 * The accepted head: the highest epoch this gateway has ever accepted, and the
 * digest of that snapshot. Persisted in the audit ledger so a restart does not
 * reset rollback protection.
 */
export interface TrustSnapshotHead {
  /** 0 means "nothing accepted yet". */
  readonly epoch: number;
  /** Null means "nothing accepted yet". */
  readonly digest: string | null;
}

export const EMPTY_TRUST_SNAPSHOT_HEAD: TrustSnapshotHead = Object.freeze({
  epoch: 0,
  digest: null,
});

/**
 * The material a caller hands to verification: the presented document, the
 * persisted head, and (for tests) alternate authority material.
 */
export interface TrustSnapshotRuntime {
  readonly snapshot: TrustConfigSnapshot | null;
  readonly head: TrustSnapshotHead;
  /** Where the document came from, repo-relative. Part of the decision record. */
  readonly source: string;
  /** Why the document could not be read/parsed, when `snapshot` is null. */
  readonly loadProblem: string | null;
  /**
   * TEST SEAM: an authority set whose private halves a test controls. Production
   * omits it and the pinned set is used.
   */
  readonly authorityKeys?: readonly SnapshotAuthorityKey[];
  /** TEST SEAM / deployment pin for the genesis digest. */
  readonly genesisDigest?: string;
  /** Overrides the deployment environment (tests only). */
  readonly environment?: DeploymentEnvironment;
}

export interface TrustSnapshotVerificationOptions {
  readonly authorityKeys?: readonly SnapshotAuthorityKey[];
  readonly genesisDigest?: string;
  readonly environment?: DeploymentEnvironment;
}

/**
 * The result of asking "may this snapshot be the active trust configuration?".
 *
 * On success `keys` are the ACTIVE operational keys at the evaluation instant;
 * on failure it carries a closed error code and no keys at all.
 */
export type TrustSnapshotVerification =
  | {
      readonly ok: true;
      readonly source: string;
      /** sha256 of the signed payload: the chain link and the decision binding. */
      readonly digest: string;
      readonly epoch: number;
      readonly issuedAt: string;
      readonly expiresAt: string;
      readonly authorityKeyId: string;
      readonly keys: readonly TrustedKey[];
      readonly revokedKeyIds: readonly string[];
    }
  | {
      readonly ok: false;
      readonly source: string;
      readonly code: TrustSnapshotErrorCode;
      readonly detail: string;
      readonly problems: readonly string[];
      /**
       * Identity of the document as presented (sha256 of its JCS form), or the
       * payload digest when the payload was readable. Null only when the value
       * is not canonicalisable at all.
       */
      readonly documentDigest: string | null;
      readonly epoch: number | null;
    };

function sha256(bytes: Uint8Array | string): string {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0 && value === value.trim();
}

function base64UrlToBytes(value: string): Uint8Array {
  if (!BASE64URL_PATTERN.test(value)) throw new TrustSnapshotError("value is not base64url", [value]);
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  return new Uint8Array(Buffer.from(padded + "=".repeat((4 - (padded.length % 4)) % 4), "base64"));
}

/**
 * Builds the SPKI DER wrapper around a raw 32-byte Ed25519 public key
 * (the fixed RFC 8410 header, then the key).
 */
function ed25519PublicKeyFromRaw(raw: Uint8Array): ReturnType<typeof createPublicKey> {
  if (raw.length !== 32) {
    throw new TrustSnapshotError(`an Ed25519 public key must be 32 bytes, got ${String(raw.length)}`);
  }
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  return createPublicKey({ key: Buffer.concat([spkiPrefix, Buffer.from(raw)]), format: "der", type: "spki" });
}

/**
 * DSSE v1 pre-authentication encoding:
 *
 *   `PAE(type, body) = "DSSEv1" SP len(type) SP type SP len(body) SP body`
 *
 * Lengths are ASCII decimal BYTE lengths. Exported because it is a wire format:
 * an independent verifier must be able to reproduce it exactly, and a test that
 * hard-codes a vector is the only way to notice a silent change.
 */
export function dssePae(payloadType: string, body: Uint8Array): Uint8Array {
  const encoder = new TextEncoder();
  const type = encoder.encode(payloadType);
  const header = encoder.encode(`DSSEv1 ${String(type.length)} `);
  const separator = encoder.encode(` ${String(body.length)} `);
  const out = new Uint8Array(header.length + type.length + separator.length + body.length);
  out.set(header, 0);
  out.set(type, header.length);
  out.set(separator, header.length + type.length);
  out.set(body, header.length + type.length + separator.length);
  return out;
}

/** The signed preimage of a snapshot payload: DSSE PAE over its JCS bytes. */
export function trustSnapshotPaeBytes(payload: TrustSnapshotPayload): Uint8Array {
  return dssePae(TRUST_SNAPSHOT_SCHEMA, canonicalizeToBytes(payload));
}

/** The stable payload view of a document: exactly the signed fields. */
export function trustSnapshotPayloadOf(snapshot: TrustConfigSnapshot): TrustSnapshotPayload {
  return {
    schema: snapshot.schema,
    epoch: snapshot.epoch,
    previous_snapshot_digest: snapshot.previous_snapshot_digest,
    issued_at: snapshot.issued_at,
    expires_at: snapshot.expires_at,
    keys: snapshot.keys.map((key) => ({
      keyId: key.keyId,
      owner: key.owner,
      algorithm: key.algorithm,
      publicKeyBase64: key.publicKeyBase64,
      scopes: [...key.scopes],
      notBefore: key.notBefore,
      notAfter: key.notAfter,
    })),
    revoked_key_ids: [...snapshot.revoked_key_ids],
  };
}

/** sha256 of the JCS payload: what the signature covers and what the chain links. */
export function trustSnapshotDigest(snapshot: TrustConfigSnapshot): string {
  return sha256(canonicalizeToBytes(trustSnapshotPayloadOf(snapshot)));
}

function validateTimestamp(value: unknown, at: string, problems: string[]): void {
  if (typeof value !== "string" || !isValidUtcInstant(value)) {
    problems.push(
      `${at} must be a strict ISO 8601 UTC instant (YYYY-MM-DDTHH:MM:SS.sssZ), got ${JSON.stringify(value)}`,
    );
  }
}

function validateScopes(value: unknown, at: string, problems: string[]): KeyScope[] {
  if (!Array.isArray(value) || value.length === 0) {
    problems.push(`${at} must be a non-empty array of scopes`);
    return [];
  }
  const scopes: KeyScope[] = [];
  for (const [index, scope] of value.entries()) {
    if (!(KEY_SCOPES as readonly unknown[]).includes(scope)) {
      problems.push(
        `${at}[${String(index)}] must be one of ${KEY_SCOPES.join(", ")}, got ${JSON.stringify(scope)}`,
      );
      continue;
    }
    if (scopes.includes(scope as KeyScope))
      problems.push(`${at}[${String(index)}] repeats scope "${String(scope)}"`);
    scopes.push(scope as KeyScope);
  }
  return scopes;
}

function validateKey(value: unknown, at: string, problems: string[]): TrustSnapshotKey | null {
  const before = problems.length;
  if (!isRecord(value)) {
    problems.push(`${at} must be an object`);
    return null;
  }
  const known = new Set([
    "keyId",
    "owner",
    "algorithm",
    "publicKeyBase64",
    "scopes",
    "notBefore",
    "notAfter",
  ]);
  for (const key of Object.keys(value)) {
    if (!known.has(key)) problems.push(`${at} has unknown field "${key}"`);
  }
  if (!isNonEmptyString(value.keyId) || value.keyId.length > 128) {
    problems.push(`${at}.keyId must be a non-empty string of at most 128 characters`);
  }
  if (!isNonEmptyString(value.owner) || value.owner.length > 256) {
    problems.push(`${at}.owner must name who holds the key (a non-empty string)`);
  }
  if (value.algorithm !== TRUST_SNAPSHOT_ALGORITHM) {
    problems.push(
      `${at}.algorithm must be "${TRUST_SNAPSHOT_ALGORITHM}", got ${JSON.stringify(value.algorithm)}`,
    );
  }
  if (typeof value.publicKeyBase64 !== "string") {
    problems.push(`${at}.publicKeyBase64 must be a base64url string`);
  } else {
    try {
      const raw = base64UrlToBytes(value.publicKeyBase64);
      if (raw.length !== 32)
        problems.push(`${at}.publicKeyBase64 must decode to 32 bytes, got ${String(raw.length)}`);
    } catch {
      problems.push(`${at}.publicKeyBase64 is not base64url`);
    }
  }
  const scopes = validateScopes(value.scopes, `${at}.scopes`, problems);
  validateTimestamp(value.notBefore, `${at}.notBefore`, problems);
  validateTimestamp(value.notAfter, `${at}.notAfter`, problems);
  if (
    typeof value.notBefore === "string" &&
    typeof value.notAfter === "string" &&
    isValidUtcInstant(value.notBefore) &&
    isValidUtcInstant(value.notAfter) &&
    Date.parse(value.notBefore) >= Date.parse(value.notAfter)
  ) {
    problems.push(`${at}.notBefore must be strictly before ${at}.notAfter`);
  }
  if (problems.length > before) return null;
  return {
    keyId: value.keyId as string,
    owner: value.owner as string,
    algorithm: TRUST_SNAPSHOT_ALGORITHM,
    publicKeyBase64: value.publicKeyBase64 as string,
    scopes,
    notBefore: value.notBefore as string,
    notAfter: value.notAfter as string,
  };
}

/**
 * Validates an untrusted value into a snapshot, or throws `TrustSnapshotError`
 * listing every problem at once.
 *
 * Structural validation is NOT a trust decision: a well-formed snapshot is only
 * well-formed. Authority, signature, chain and freshness are checked by
 * `verifyTrustSnapshot`.
 */
export function parseTrustSnapshot(value: unknown): TrustConfigSnapshot {
  const problems: string[] = [];
  if (!isRecord(value)) {
    throw new TrustSnapshotError("a trust snapshot must be a JSON object", ["expected an object"]);
  }
  const known = new Set([
    "schema",
    "epoch",
    "previous_snapshot_digest",
    "issued_at",
    "expires_at",
    "keys",
    "revoked_key_ids",
    "signature",
  ]);
  for (const key of Object.keys(value)) {
    if (!known.has(key)) problems.push(`unknown field "${key}"`);
  }
  if (value.schema !== TRUST_SNAPSHOT_SCHEMA) {
    problems.push(`schema must be "${TRUST_SNAPSHOT_SCHEMA}", got ${JSON.stringify(value.schema)}`);
  }
  if (typeof value.epoch !== "number" || !Number.isSafeInteger(value.epoch) || value.epoch < 1) {
    problems.push(`epoch must be an integer >= 1, got ${JSON.stringify(value.epoch)}`);
  }
  if (
    typeof value.previous_snapshot_digest !== "string" ||
    (value.previous_snapshot_digest !== TRUST_SNAPSHOT_GENESIS_DIGEST &&
      !DIGEST_PATTERN.test(value.previous_snapshot_digest))
  ) {
    problems.push(
      `previous_snapshot_digest must be "${TRUST_SNAPSHOT_GENESIS_DIGEST}" or a sha256:<64 hex> digest, got ${JSON.stringify(value.previous_snapshot_digest)}`,
    );
  }
  validateTimestamp(value.issued_at, "issued_at", problems);
  validateTimestamp(value.expires_at, "expires_at", problems);
  if (
    typeof value.issued_at === "string" &&
    typeof value.expires_at === "string" &&
    isValidUtcInstant(value.issued_at) &&
    isValidUtcInstant(value.expires_at) &&
    Date.parse(value.issued_at) >= Date.parse(value.expires_at)
  ) {
    problems.push("issued_at must be strictly before expires_at");
  }

  const keys: TrustSnapshotKey[] = [];
  if (!Array.isArray(value.keys)) {
    problems.push("keys must be an array");
  } else {
    const seen = new Set<string>();
    value.keys.forEach((entry, index) => {
      const key = validateKey(entry, `keys[${String(index)}]`, problems);
      if (key === null) return;
      if (seen.has(key.keyId)) problems.push(`keys[${String(index)}].keyId "${key.keyId}" is declared twice`);
      seen.add(key.keyId);
      keys.push(key);
    });
  }

  const revoked: string[] = [];
  if (!Array.isArray(value.revoked_key_ids)) {
    problems.push("revoked_key_ids must be an array");
  } else {
    const seen = new Set<string>();
    value.revoked_key_ids.forEach((entry, index) => {
      const at = `revoked_key_ids[${String(index)}]`;
      if (!isNonEmptyString(entry) || entry.length > 128) {
        problems.push(`${at} must be a non-empty key id`);
        return;
      }
      if (seen.has(entry)) {
        problems.push(`${at} "${entry}" is listed twice`);
        return;
      }
      seen.add(entry);
      revoked.push(entry);
    });
  }

  if (!isRecord(value.signature)) {
    problems.push("signature must be an object");
  } else {
    const signature = value.signature;
    for (const key of Object.keys(signature)) {
      if (!["keyId", "algorithm", "value"].includes(key))
        problems.push(`signature has unknown field "${key}"`);
    }
    if (!isNonEmptyString(signature.keyId)) problems.push("signature.keyId must be a non-empty string");
    if (signature.algorithm !== TRUST_SNAPSHOT_ALGORITHM) {
      problems.push(
        `signature.algorithm must be "${TRUST_SNAPSHOT_ALGORITHM}", got ${JSON.stringify(signature.algorithm)}`,
      );
    }
    if (typeof signature.value !== "string" || !BASE64URL_PATTERN.test(signature.value)) {
      problems.push("signature.value must be a base64url string");
    }
  }

  if (problems.length > 0) {
    throw new TrustSnapshotError(
      `malformed trust snapshot (${String(problems.length)} problem(s)): ${problems[0] ?? ""}`,
      problems,
    );
  }
  return {
    schema: TRUST_SNAPSHOT_SCHEMA,
    epoch: value.epoch as number,
    previous_snapshot_digest: value.previous_snapshot_digest as string,
    issued_at: value.issued_at as string,
    expires_at: value.expires_at as string,
    keys,
    revoked_key_ids: revoked,
    signature: {
      keyId: (value.signature as Record<string, unknown>).keyId as string,
      algorithm: TRUST_SNAPSHOT_ALGORITHM,
      value: (value.signature as Record<string, unknown>).value as string,
    },
  };
}

/**
 * Parses snapshot TEXT, refusing duplicate keys before `JSON.parse` can lose
 * them (a duplicated field means two different documents with one parse).
 */
export function parseTrustSnapshotText(text: string, at = "trust snapshot"): TrustConfigSnapshot {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new TrustSnapshotError(`${at} is not valid JSON`, [
      error instanceof Error ? error.message : String(error),
    ]);
  }
  try {
    assertNoDuplicateJsonKeys(text, at);
  } catch (error) {
    // The scanner is shared with signed evidence bundles and throws that
    // module's error type; this module's boundary speaks its own.
    const problems =
      error instanceof SignedBundleError
        ? error.problems
        : [error instanceof Error ? error.message : String(error)];
    throw new TrustSnapshotError(`${at} contains a duplicate key`, problems);
  }
  return parseTrustSnapshot(value);
}

/**
 * The genesis digest this deployment expects an epoch-1 snapshot to chain from.
 *
 * Unset means the sentinel `sha256:genesis`: any correctly signed epoch-1
 * snapshot may start the chain. A deployment that pins an exact genesis digest
 * gets the stronger property that even the first snapshot must be the one it
 * deployed.
 */
export function trustSnapshotGenesisDigest(env: Record<string, string | undefined> = process.env): string {
  const raw = env[TRUST_SNAPSHOT_GENESIS_ENV_VAR]?.trim();
  if (raw === undefined || raw.length === 0) return TRUST_SNAPSHOT_GENESIS_DIGEST;
  if (!DIGEST_PATTERN.test(raw)) {
    throw new TrustSnapshotError(
      `${TRUST_SNAPSHOT_GENESIS_ENV_VAR} must be a sha256:<64 hex> digest when set, got ${JSON.stringify(raw)}`,
      [`${TRUST_SNAPSHOT_GENESIS_ENV_VAR} is malformed`],
    );
  }
  return raw;
}

/** Default validity of a newly generated snapshot: one year. */
export const DEFAULT_TRUST_SNAPSHOT_VALIDITY_MS = 365 * 24 * 60 * 60 * 1000;

/** Temporal bounds for a new snapshot epoch. */
export interface TrustSnapshotTimes {
  readonly issuedAt: string;
  readonly expiresAt: string;
  /** True when the previous snapshot was already expired at the new issuedAt. */
  readonly renewedAfterExpiry: boolean;
}

/**
 * Temporal bounds for a NEW snapshot epoch.
 *
 * A new epoch is a new statement with a new validity window, so the previous
 * snapshot's expiry is NEVER inherited: rotating a nearly expired (or already
 * expired) configuration would produce a document that is fresh in epoch but
 * stale in time, and the rotation would silently renew nothing.
 *
 * Defaults: issued now, expiring one year later. Explicit values are honoured
 * verbatim and must leave a non-empty window.
 */
export function trustSnapshotTimesForNewEpoch(
  previous: { readonly issued_at: string; readonly expires_at: string } | null,
  nowMs: number,
  explicit: { readonly issuedAt?: string; readonly expiresAt?: string } = {},
): TrustSnapshotTimes {
  if (!Number.isFinite(nowMs)) {
    throw new TrustSnapshotError("the generation instant is not a finite timestamp", [String(nowMs)]);
  }
  const issuedMs = explicit.issuedAt === undefined ? nowMs : Date.parse(explicit.issuedAt);
  if (!Number.isFinite(issuedMs)) {
    throw new TrustSnapshotError(`issued_at ${JSON.stringify(explicit.issuedAt)} is not a timestamp`, [
      "issued_at",
    ]);
  }
  const expiresMs =
    explicit.expiresAt === undefined
      ? issuedMs + DEFAULT_TRUST_SNAPSHOT_VALIDITY_MS
      : Date.parse(explicit.expiresAt);
  if (!Number.isFinite(expiresMs)) {
    throw new TrustSnapshotError(`expires_at ${JSON.stringify(explicit.expiresAt)} is not a timestamp`, [
      "expires_at",
    ]);
  }
  if (expiresMs <= issuedMs) {
    throw new TrustSnapshotError("expires_at must be strictly after issued_at", [
      `issued_at ${new Date(issuedMs).toISOString()} >= expires_at ${new Date(expiresMs).toISOString()}`,
    ]);
  }
  return {
    issuedAt: new Date(issuedMs).toISOString(),
    expiresAt: new Date(expiresMs).toISOString(),
    renewedAfterExpiry: previous !== null && Date.parse(previous.expires_at) <= issuedMs,
  };
}

function toTrustedKey(key: TrustSnapshotKey, environment: DeploymentEnvironment, epoch: number): TrustedKey {
  return {
    keyId: key.keyId,
    publicKeyRaw: key.publicKeyBase64,
    scopes: [...key.scopes],
    environment,
    description: `${key.owner} (trust snapshot epoch ${String(epoch)})`,
  };
}

/**
 * Verifies one presented snapshot against the accepted head at an evaluation
 * instant.
 *
 * The order is deliberate: shape, then authority, then signature, then chain,
 * then freshness. A rollback verdict is only meaningful for a snapshot that is
 * authentic; reporting "rollback" for a forged document would attribute intent
 * to bytes nobody signed.
 */
export function verifyTrustSnapshot(
  document: unknown,
  head: TrustSnapshotHead,
  evaluationTime: string,
  options: TrustSnapshotVerificationOptions = {},
  source = DEFAULT_TRUST_SNAPSHOT_PATH,
): TrustSnapshotVerification {
  let documentDigest: string | null = null;
  try {
    documentDigest = sha256(canonicalizeToBytes(document));
  } catch {
    // Not canonicalisable: the identity stays null, which is itself a distinct,
    // honest value (it is not "no document was presented").
  }
  const fail = (
    code: TrustSnapshotErrorCode,
    detail: string,
    problems: readonly string[] = [],
    extra: { digest?: string | null; epoch?: number | null } = {},
  ): TrustSnapshotVerification => ({
    ok: false,
    source,
    code,
    detail,
    problems,
    documentDigest: extra.digest === undefined ? documentDigest : extra.digest,
    epoch: extra.epoch === undefined ? null : extra.epoch,
  });

  // 1. BOUNDARY ------------------------------------------------------------
  let snapshot: TrustConfigSnapshot;
  try {
    snapshot = parseTrustSnapshot(document);
  } catch (error) {
    const problems = error instanceof TrustSnapshotError ? error.problems : [String(error)];
    const epoch =
      isRecord(document) && typeof document.epoch === "number" && Number.isSafeInteger(document.epoch)
        ? document.epoch
        : null;
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      error instanceof Error ? error.message : String(error),
      problems,
      { epoch },
    );
  }

  let payloadBytes: Uint8Array;
  let digest: string;
  try {
    payloadBytes = canonicalizeToBytes(trustSnapshotPayloadOf(snapshot));
    digest = sha256(payloadBytes);
  } catch (error) {
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      `the snapshot payload is not canonicalisable: ${error instanceof Error ? error.message : String(error)}`,
      [],
      { epoch: snapshot.epoch },
    );
  }

  // 2. AUTHORITY -----------------------------------------------------------
  let environment: DeploymentEnvironment;
  try {
    environment = options.environment ?? deploymentEnvironment();
  } catch (error) {
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      `the deployment environment is not configured, so no snapshot authority can be authorized: ${
        error instanceof Error ? error.message : String(error)
      }`,
      [],
      { digest, epoch: snapshot.epoch },
    );
  }
  const authorityKeys = options.authorityKeys ?? SNAPSHOT_AUTHORITY_KEYS;
  const authority = authorizeSnapshotAuthority(snapshot.signature.keyId, environment, authorityKeys);
  if (authority.kind !== "authorized") {
    return fail("ERR_TRUST_SNAPSHOT_INVALID", authority.reason, [], { digest, epoch: snapshot.epoch });
  }

  // 3. SIGNATURE ----------------------------------------------------------
  let signatureBytes: Uint8Array;
  try {
    signatureBytes = base64UrlToBytes(snapshot.signature.value);
  } catch (error) {
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      `the snapshot signature is not decodable: ${error instanceof Error ? error.message : String(error)}`,
      [],
      { digest, epoch: snapshot.epoch },
    );
  }
  if (signatureBytes.length !== 64) {
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      `an Ed25519 signature is 64 bytes, got ${String(signatureBytes.length)}`,
      [],
      { digest, epoch: snapshot.epoch },
    );
  }
  let signatureValid: boolean;
  try {
    const publicKey = ed25519PublicKeyFromRaw(base64UrlToBytes(authority.key.publicKeyRaw));
    const pae = dssePae(TRUST_SNAPSHOT_SCHEMA, payloadBytes);
    signatureValid = cryptoVerify(null, Buffer.from(pae), publicKey, Buffer.from(signatureBytes));
  } catch (error) {
    // Ed25519 absent or unusable is NOT a finding about the snapshot.
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      `the snapshot signature could not be checked (Ed25519 unavailable or the authority key is malformed): ${
        error instanceof Error ? error.message : String(error)
      }`,
      [],
      { digest, epoch: snapshot.epoch },
    );
  }
  if (!signatureValid) {
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      `the snapshot signature does not verify against the pinned authority "${authority.key.keyId}"`,
      [],
      { digest, epoch: snapshot.epoch },
    );
  }

  // A key that shadows the authority would make the two tiers indistinguishable
  // in every report that names a keyId. Authenticated content, so checked here.
  const shadowed = snapshot.keys.filter((key) => authorityKeys.some((entry) => entry.keyId === key.keyId));
  if (shadowed.length > 0) {
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      `operational key(s) ${shadowed.map((key) => `"${key.keyId}"`).join(", ")} shadow a pinned snapshot authority; the two tiers must stay distinguishable`,
      [],
      { digest, epoch: snapshot.epoch },
    );
  }

  // 4. CONTINUITY ---------------------------------------------------------
  // Epoch monotonicity is checked BEFORE predecessor continuity: for a
  // same-epoch document with different content the predecessor check would also
  // fail (the head's digest is not the previous epoch's), and reporting that as
  // a "fork" would name the wrong problem. Same epoch + different digest is
  // equivocation, and that is what it must say.
  let genesis: string;
  try {
    genesis = options.genesisDigest ?? trustSnapshotGenesisDigest();
  } catch (error) {
    // A malformed deployment pin is a configuration error, not a crash: the
    // snapshot cannot be judged against a genesis digest that is not one.
    return fail("ERR_TRUST_SNAPSHOT_INVALID", error instanceof Error ? error.message : String(error), [], {
      digest,
      epoch: snapshot.epoch,
    });
  }
  const idempotent = head.digest !== null && snapshot.epoch === head.epoch && digest === head.digest;
  if (!idempotent) {
    if (snapshot.epoch < head.epoch) {
      return fail(
        "ERR_TRUST_SNAPSHOT_ROLLBACK",
        `epoch ${String(snapshot.epoch)} is older than the accepted head epoch ${String(head.epoch)}; a rollback is refused`,
        [],
        { digest, epoch: snapshot.epoch },
      );
    }
    if (snapshot.epoch === head.epoch) {
      return fail(
        "ERR_TRUST_SNAPSHOT_ROLLBACK",
        `epoch ${String(snapshot.epoch)} was already accepted with digest ${String(head.digest)}; a different document at the same epoch is equivocation`,
        [],
        { digest, epoch: snapshot.epoch },
      );
    }
    if (snapshot.previous_snapshot_digest === genesis) {
      if (snapshot.epoch !== 1) {
        return fail(
          "ERR_TRUST_SNAPSHOT_ROLLBACK",
          `epoch ${String(snapshot.epoch)} chains from genesis, but only epoch 1 may start the chain`,
          [],
          { digest, epoch: snapshot.epoch },
        );
      }
      if (head.digest !== null) {
        return fail(
          "ERR_TRUST_SNAPSHOT_ROLLBACK",
          `a genesis-rooted snapshot cannot replace the accepted head (epoch ${String(head.epoch)}, ${head.digest})`,
          [],
          { digest, epoch: snapshot.epoch },
        );
      }
    } else if (head.digest === null) {
      return fail(
        "ERR_TRUST_SNAPSHOT_ROLLBACK",
        `epoch ${String(snapshot.epoch)} continues from ${snapshot.previous_snapshot_digest}, but no accepted predecessor is known; chain continuity cannot be established`,
        [],
        { digest, epoch: snapshot.epoch },
      );
    } else if (snapshot.previous_snapshot_digest !== head.digest) {
      return fail(
        "ERR_TRUST_SNAPSHOT_ROLLBACK",
        `the snapshot forks the chain: previous_snapshot_digest ${snapshot.previous_snapshot_digest} is not the accepted head ${head.digest}`,
        [],
        { digest, epoch: snapshot.epoch },
      );
    }
  }

  // 5. FRESHNESS ----------------------------------------------------------
  if (!isValidUtcInstant(evaluationTime)) {
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      `evaluation time must be a strict ISO 8601 UTC instant, got ${JSON.stringify(evaluationTime)}`,
      [],
      { digest, epoch: snapshot.epoch },
    );
  }
  const instant = Date.parse(evaluationTime);
  if (instant > Date.parse(snapshot.expires_at)) {
    return fail(
      "ERR_TRUST_SNAPSHOT_STALE",
      `the snapshot expired at ${snapshot.expires_at}; evaluation time ${evaluationTime} is after it. Refusing to keep using an expired trust configuration`,
      [],
      { digest, epoch: snapshot.epoch },
    );
  }
  if (instant < Date.parse(snapshot.issued_at)) {
    return fail(
      "ERR_TRUST_SNAPSHOT_INVALID",
      `the snapshot is not valid before ${snapshot.issued_at}; evaluation time ${evaluationTime} is earlier. A snapshot from the future cannot be trusted at the present instant`,
      [],
      { digest, epoch: snapshot.epoch },
    );
  }

  // KEY FILTERING: revoked first (a revocation wins over any window), then the
  // half-open validity window [notBefore, notAfter).
  const revoked = new Set(snapshot.revoked_key_ids);
  const keys = snapshot.keys
    .filter(
      (key) =>
        !revoked.has(key.keyId) && instant >= Date.parse(key.notBefore) && instant < Date.parse(key.notAfter),
    )
    .map((key) => toTrustedKey(key, environment, snapshot.epoch));

  return {
    ok: true,
    source,
    digest,
    epoch: snapshot.epoch,
    issuedAt: snapshot.issued_at,
    expiresAt: snapshot.expires_at,
    authorityKeyId: authority.key.keyId,
    keys,
    revokedKeyIds: [...snapshot.revoked_key_ids],
  };
}

/** Verifies the document a runtime holds, against the head it holds. */
export function resolveTrustSnapshot(
  runtime: TrustSnapshotRuntime,
  evaluationTime: string,
): TrustSnapshotVerification {
  if (runtime.snapshot === null) {
    return {
      ok: false,
      source: runtime.source,
      code: "ERR_TRUST_SNAPSHOT_MISSING",
      detail: runtime.loadProblem ?? `no trust-config snapshot was loaded from ${runtime.source}`,
      problems: [],
      documentDigest: null,
      epoch: null,
    };
  }
  return verifyTrustSnapshot(
    runtime.snapshot,
    runtime.head,
    evaluationTime,
    {
      ...(runtime.authorityKeys === undefined ? {} : { authorityKeys: runtime.authorityKeys }),
      ...(runtime.genesisDigest === undefined ? {} : { genesisDigest: runtime.genesisDigest }),
      ...(runtime.environment === undefined ? {} : { environment: runtime.environment }),
    },
    runtime.source,
  );
}

/**
 * Reads a snapshot from disk through `src/pathGuard.ts` (confined to the
 * repository, `O_NOFOLLOW`, descriptor identity checked) and returns a runtime
 * that can be verified later at any evaluation instant.
 *
 * Reading and verifying are separate because the evaluation instant is not known
 * at load time, and a snapshot that is valid now may be expired for a pinned
 * evaluation instant. The runtime keeps the document; `resolveTrustSnapshot`
 * judges it.
 */
export function loadTrustSnapshotRuntime(
  repoRoot: string,
  source: string,
  head: TrustSnapshotHead,
  options: Omit<TrustSnapshotRuntime, "snapshot" | "head" | "source" | "loadProblem"> = {},
): TrustSnapshotRuntime {
  try {
    const bytes = readBytesInsideRoot(repoRoot, source);
    const text = decodeUtf8Strict(bytes, source);
    const snapshot = parseTrustSnapshotText(text, source);
    return { snapshot, head, source, loadProblem: null, ...options };
  } catch (error) {
    return {
      snapshot: null,
      head,
      source,
      loadProblem: `the trust-config snapshot could not be loaded from ${source} (fail-closed): ${
        error instanceof Error ? error.message : String(error)
      }`,
      ...options,
    };
  }
}

/** Reads and verifies a snapshot from disk in one step. */
export function loadAndVerifyTrustSnapshot(
  repoRoot: string,
  source: string,
  head: TrustSnapshotHead,
  evaluationTime: string,
  options: TrustSnapshotVerificationOptions = {},
): TrustSnapshotVerification {
  const runtime = loadTrustSnapshotRuntime(repoRoot, source, head, {
    ...(options.authorityKeys === undefined ? {} : { authorityKeys: options.authorityKeys }),
    ...(options.genesisDigest === undefined ? {} : { genesisDigest: options.genesisDigest }),
    ...(options.environment === undefined ? {} : { environment: options.environment }),
  });
  return resolveTrustSnapshot(runtime, evaluationTime);
}

/**
 * Signs a snapshot payload. OFFLINE TOOLING AND TESTS ONLY: the gateway verifies
 * snapshots and never holds the authority's private key, so a compromised
 * gateway cannot mint a new trust configuration.
 */
export function signTrustSnapshot(
  payload: TrustSnapshotPayload,
  authorityKeyId: string,
  privateKeySeed: Uint8Array,
): TrustConfigSnapshot {
  const prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const key = createPrivateKey({
    key: Buffer.concat([prefix, Buffer.from(privateKeySeed)]),
    format: "der",
    type: "pkcs8",
  });
  const signature = cryptoSign(null, trustSnapshotPaeBytes(payload), key);
  return {
    ...payload,
    signature: {
      keyId: authorityKeyId,
      algorithm: TRUST_SNAPSHOT_ALGORITHM,
      value: Buffer.from(signature).toString("base64url"),
    },
  };
}
