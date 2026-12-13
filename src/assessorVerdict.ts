// Signed assessor verdicts (Issue #57, roadmap §6).
//
// An assessor vouches for a claim about ONE target. That is a different thing
// from the target's own evidence, and the two must not be interchangeable:
//
//   evidence bundle  — "these bytes are this target's identity/provenance
//                       evidence, signed by whoever owns that evidence"
//   verdict          — "I, this assessor, assert THIS about THAT target"
//
// So the verdict payload carries its own purpose string. A verdict signature
// cannot be replayed as an evidence signature, or the reverse, because `purpose`
// is inside the signed bytes.
//
// WHAT A VERDICT DOES AND DOES NOT BUY
// A verified, authorized verdict removes one limitation: "this assessment is
// unsigned, so nobody is accountable for it". It does not make the claim true,
// does not satisfy an identity or provenance rule on its own, and does not
// produce `accepted`. The gateway reports WHO vouched and WHAT it spoke to, and
// still resolves nothing between two assessors who disagree — that would be
// deriving authority from an assertion, which this project does not do.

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
  type DeploymentEnvironment,
  deploymentEnvironment,
  KEY_AUTHORIZATION_POLICY_VERSION,
  type KeyAuthorization,
  type TrustedKey,
} from "./trustRoots.js";

/** Domain separator: a verdict is not evidence, and its signature says so. */
export const VERDICT_PURPOSE = "tagw.assessor-verdict.v1";
/** The only verdict format this build understands. */
export const VERDICT_FORMAT_VERSION = 1;
/** The only signature algorithm. */
export const VERDICT_ALGORITHM = "ed25519";

/**
 * What an assessor may speak to.
 *
 * A closed union on purpose: a free-text claim key would let an assessor vouch
 * for something the policy never reads, and the decision would then look as if
 * that claim had been established. These are the claim keys the demo's
 * assessments actually carry.
 */
export const VERDICT_CLAIMS = [
  /** The assessor asserts the target's identity binding is consistent. */
  "identity-binding",
  /** The assessor asserts the target's provenance lineage is closed. */
  "provenance-lineage",
] as const;

export type VerdictClaim = (typeof VERDICT_CLAIMS)[number];

export class VerdictError extends Error {
  constructor(
    message: string,
    public readonly problems: readonly string[] = [],
  ) {
    super(message);
    this.name = "VerdictError";
  }
}

/**
 * Validates an `assertedAt` timestamp.
 *
 * Strict ISO 8601 in UTC with milliseconds, exactly `YYYY-MM-DDTHH:MM:SS.sssZ`.
 * A lenient date parser accepts `2026-02-30` and rolls it into March; a verdict
 * whose timestamp silently means a different moment is a verdict that binds
 * nothing reproducible. UTC only, and only the `Z` form: an offset like `+03:00`
 * denotes the same instant but is a different string, and two implementations
 * writing "the same" time differently would produce different signed bytes.
 *
 * FUTURE TIMESTAMPS ARE ALLOWED. There is no trusted-time authority here (see
 * #23's deployment-environment note), so refusing a future timestamp would only
 * punish clock skew. This validates FORM, not trustworthiness of the instant.
 */
export function isValidAssertedAt(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return false;
  // Round-trip: `Date.parse` accepts impossible calendar dates by rolling them
  // over, so the only reliable check is that the exact string comes back.
  return new Date(parsed).toISOString() === value;
}

/**
 * The signed statement.
 *
 * The subject is spelled out field by field rather than as a reused object: the
 * signature must bind exactly the identity being evaluated, and a nested shape
 * invites a verifier to compare only the part it happened to remember.
 */
export interface VerdictPayload {
  readonly purpose: typeof VERDICT_PURPOSE;
  readonly formatVersion: number;
  /** The assessor making the statement. */
  readonly assessorId: string;
  /** What the statement is about. */
  readonly targetRef: string;
  readonly participantId: string;
  readonly identityVersionId: string;
  readonly originVersionId: string;
  /** Which claim, and what the assessor says about it. */
  readonly claim: VerdictClaim;
  readonly claimOutcome: "supports" | "contradicts";
  /** When the assessor formed the verdict (ISO 8601). */
  readonly assertedAt: string;
}

export interface SignedVerdict {
  readonly payload: VerdictPayload;
  readonly keyId: string;
  readonly algorithm: typeof VERDICT_ALGORITHM;
  /** Base64url Ed25519 signature over the JCS bytes of `payload`. */
  readonly signature: string;
}

export type VerdictSignature =
  | { readonly status: "valid" }
  | { readonly status: "invalid"; readonly reason: string }
  | { readonly status: "crypto-unavailable"; readonly reason: string };

/**
 * The outcome of checking one verdict against the trust root.
 *
 * Three independent facts, as in #23 — and a fourth specific to verdicts:
 * whether the statement is about the target actually being evaluated.
 */
export interface VerdictVerification {
  readonly assessorId: string;
  readonly claim: VerdictClaim;
  readonly claimOutcome: "supports" | "contradicts";
  readonly assertedAt: string;
  /** Digest of the canonical payload: what the signature covers. */
  readonly payloadDigest: string;
  /** Digest of the whole document: what the decision binds. */
  readonly verdictDigest: string;
  readonly signature: VerdictSignature;
  readonly authorization: KeyAuthorization;
  /** Whether the asserted assessor identity may use the signing key. */
  readonly attribution: AssessorAttribution;
  /** Whether the signed subject matches the target being evaluated. */
  readonly subjectBinding: "matched" | "mismatched" | "not-checked";
  /**
   * True only when the signature is valid, the key is authorized for
   * `assessor-verdict`, and the subject matches. Anything less is a refusal, and
   * the caller must report it as an `error` — never as a finding about the target.
   */
  readonly established: boolean;
  readonly policyVersion: string;
  readonly environment: DeploymentEnvironment;
}

function sha256Hex(bytes: Uint8Array | string): string {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function base64UrlToBytes(value: string, at: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new VerdictError(`${at} is not base64url`);
  }
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  return new Uint8Array(Buffer.from(padded + "=".repeat((4 - (padded.length % 4)) % 4), "base64"));
}

/**
 * Builds the SPKI DER wrapper around a raw 32-byte Ed25519 public key
 * (the fixed RFC 8410 header, then the key).
 */
function ed25519PublicKeyFromRaw(raw: Uint8Array): ReturnType<typeof createPublicKey> {
  if (raw.length !== 32) {
    throw new VerdictError(`an Ed25519 public key must be 32 bytes, got ${String(raw.length)}`);
  }
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  return createPublicKey({ key: Buffer.concat([spkiPrefix, Buffer.from(raw)]), format: "der", type: "spki" });
}

/** Canonical bytes of a payload. */
export function verdictBytes(payload: VerdictPayload): Uint8Array {
  return canonicalizeToBytes(payload);
}

/**
 * Signs a verdict. Offline tooling and tests only — the gateway verifies and
 * never holds an assessor's key, so a compromised gateway cannot mint verdicts
 * in an assessor's name.
 */
export function signVerdict(
  payload: VerdictPayload,
  keyId: string,
  privateKeySeed: Uint8Array,
): SignedVerdict {
  const prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const key = createPrivateKey({
    key: Buffer.concat([prefix, Buffer.from(privateKeySeed)]),
    format: "der",
    type: "pkcs8",
  });
  const signature = cryptoSign(null, verdictBytes(payload), key);
  return {
    payload,
    keyId,
    algorithm: VERDICT_ALGORITHM,
    signature: Buffer.from(signature).toString("base64url"),
  };
}

/** Parses an untrusted value into a verdict, or throws. Structure, not trust. */
export function parseVerdict(value: unknown): SignedVerdict {
  const problems: string[] = [];
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new VerdictError("a signed verdict must be an object", ["expected an object"]);
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!["payload", "keyId", "algorithm", "signature"].includes(key))
      problems.push(`unknown field "${key}"`);
  }
  if (record.algorithm !== VERDICT_ALGORITHM) {
    problems.push(`algorithm must be "${VERDICT_ALGORITHM}", got ${JSON.stringify(record.algorithm)}`);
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
    if (p.purpose !== VERDICT_PURPOSE) {
      // Domain separation: an evidence bundle carries a different purpose, so a
      // verdict cannot be replayed as evidence or the other way round.
      problems.push(`payload.purpose must be "${VERDICT_PURPOSE}", got ${JSON.stringify(p.purpose)}`);
    }
    if (p.formatVersion !== VERDICT_FORMAT_VERSION) {
      problems.push(`payload.formatVersion must be ${String(VERDICT_FORMAT_VERSION)}`);
    }
    for (const field of [
      "assessorId",
      "targetRef",
      "participantId",
      "identityVersionId",
      "originVersionId",
      "assertedAt",
    ] as const) {
      const fieldValue = p[field];
      if (typeof fieldValue !== "string" || fieldValue.length === 0) {
        problems.push(`payload.${field} must be a non-empty string`);
      }
    }
    if (typeof p.assertedAt === "string" && !isValidAssertedAt(p.assertedAt)) {
      problems.push(
        `payload.assertedAt must be an ISO 8601 UTC instant with milliseconds (YYYY-MM-DDTHH:MM:SS.sssZ), got ${JSON.stringify(p.assertedAt)}`,
      );
    }
    if (!(VERDICT_CLAIMS as readonly unknown[]).includes(p.claim)) {
      problems.push(`payload.claim must be one of ${VERDICT_CLAIMS.join(", ")}`);
    }
    if (p.claimOutcome !== "supports" && p.claimOutcome !== "contradicts") {
      problems.push('payload.claimOutcome must be "supports" or "contradicts"');
    }
    const known = [
      "purpose",
      "formatVersion",
      "assessorId",
      "targetRef",
      "participantId",
      "identityVersionId",
      "originVersionId",
      "claim",
      "claimOutcome",
      "assertedAt",
    ];
    for (const key of Object.keys(p)) {
      if (!known.includes(key)) problems.push(`payload has unknown field "${key}"`);
    }
  }
  if (problems.length > 0) throw new VerdictError("malformed signed verdict", problems);
  return value as SignedVerdict;
}

/**
 * Where an assessor is registered, and what that registration claims.
 *
 * The registry is not consulted for cryptographic material — the key is pinned
 * in `src/trustRoots.ts` and nowhere else. It answers a different question:
 * *is this assessor allowed to use this key?* Without it, a valid signature from
 * assessor A's key could be presented as a verdict BY assessor B, and every
 * cryptographic check would pass.
 */
export interface AssessorRegistration {
  readonly id: string;
  readonly keyId: string | null;
  readonly attestation: "none" | "detached-signature" | "credential";
}

/**
 * How the asserted assessor identity relates to the signing key.
 *
 * Separate from the cryptographic result on purpose: "signed by an authorized
 * key" and "signed by an authorized key ON BEHALF OF this assessor" are
 * different facts, and merging them makes the second silent.
 */
export type AssessorAttribution =
  | { readonly status: "attributed"; readonly assessorId: string }
  | {
      readonly status:
        | "unknown-assessor"
        | "key-mismatch"
        | "unsupported-attestation"
        | "registry-unavailable";
      readonly assessorId: string;
      readonly reason: string;
    };

/**
 * Decides whether `payload.assessorId` may present a verdict signed by `keyId`.
 *
 * @param assessorId the identity the verdict claims.
 * @param keyId the key that actually signed.
 * @param registrations the registry entries, or `null` when the registry could
 *   not be read — which is a refusal, never a pass.
 */
export function attributeAssessor(
  assessorId: string,
  keyId: string,
  registrations: readonly AssessorRegistration[] | null,
): AssessorAttribution {
  if (registrations === null) {
    return {
      status: "registry-unavailable",
      assessorId,
      reason: "the assessor registry could not be read, so the asserted assessor identity cannot be checked",
    };
  }
  const entry = registrations.find(
    (candidate) => candidate.id.trim().toLowerCase() === assessorId.trim().toLowerCase(),
  );
  if (entry === undefined) {
    return {
      status: "unknown-assessor",
      assessorId,
      reason: `assessor "${assessorId}" is not registered, so a verdict in its name cannot be accepted`,
    };
  }
  if (entry.attestation !== "detached-signature") {
    // An assessor registered as unsigned must not produce signed verdicts: the
    // registry says how its evidence is meant to be substantiated.
    return {
      status: "unsupported-attestation",
      assessorId,
      reason: `assessor "${assessorId}" is registered with attestation "${entry.attestation}", which does not permit a detached-signature verdict`,
    };
  }
  if (entry.keyId === null || entry.keyId !== keyId) {
    return {
      status: "key-mismatch",
      assessorId,
      reason: `assessor "${assessorId}" is registered to key ${JSON.stringify(entry.keyId)}, not ${JSON.stringify(keyId)}: a signature from another assessor's key is not this assessor's verdict`,
    };
  }
  return { status: "attributed", assessorId: entry.id };
}

/** The subject being evaluated, as the orchestrator knows it. */
export interface VerdictSubject {
  readonly targetRef: string;
  readonly participantId: string;
  readonly identityVersionId: string;
  readonly originVersionId: string;
}

/**
 * Verifies one verdict: signature, key authorization, and subject binding,
 * reported separately.
 *
 * The subject comparison is what stops a valid verdict about target A from being
 * attached to target B — every cryptographic check would still pass, and the
 * decision would claim an assessor vouched for a target it never saw.
 */
export function verifyVerdict(
  verdict: SignedVerdict,
  subject: VerdictSubject | null,
  environment: DeploymentEnvironment = deploymentEnvironment(),
  registrations: readonly AssessorRegistration[] | null = null,
  // Test seam: a key set whose private halves the test controls. Production
  // always uses the pinned set — this only lets a test prove a signature
  // verifies without committing a secret.
  keys: readonly TrustedKey[] | undefined = undefined,
): VerdictVerification {
  let bytes: Uint8Array;
  let payloadDigest: string;
  try {
    bytes = verdictBytes(verdict.payload);
    payloadDigest = sha256Hex(bytes);
  } catch (error) {
    const reason = error instanceof CanonicalizationError ? error.message : String(error);
    return {
      assessorId: verdict.payload.assessorId,
      claim: verdict.payload.claim,
      claimOutcome: verdict.payload.claimOutcome,
      assertedAt: verdict.payload.assertedAt,
      payloadDigest: `unresolvable: ${reason}`,
      verdictDigest: sha256Hex(JSON.stringify(verdict)),
      signature: { status: "invalid", reason: `payload is not canonicalisable: ${reason}` },
      authorization: authorizeKey(verdict.keyId, "assessor-verdict", environment, keys),
      attribution: attributeAssessor(verdict.payload.assessorId, verdict.keyId, registrations),
      subjectBinding: "not-checked",
      established: false,
      policyVersion: KEY_AUTHORIZATION_POLICY_VERSION,
      environment,
    };
  }

  const verdictDigest = sha256Hex(
    canonicalizeToBytes({
      payload: verdict.payload,
      keyId: verdict.keyId,
      algorithm: verdict.algorithm,
      signature: verdict.signature,
    }),
  );
  const authorization = authorizeKey(verdict.keyId, "assessor-verdict", environment, keys);
  const key: TrustedKey | null = authorization.kind === "unknown-key" ? null : authorization.key;
  const signature = verifySignature(verdict, bytes, key);
  const attribution = attributeAssessor(verdict.payload.assessorId, verdict.keyId, registrations);
  const subjectBinding = bindSubject(verdict.payload, subject);

  return {
    assessorId: verdict.payload.assessorId,
    claim: verdict.payload.claim,
    claimOutcome: verdict.payload.claimOutcome,
    assertedAt: verdict.payload.assertedAt,
    payloadDigest,
    verdictDigest,
    signature,
    authorization,
    attribution,
    subjectBinding,
    // FOUR facts, all required. The fourth is the one the audit found missing:
    // a valid signature proves the key signed; only the registry says the key
    // speaks for this assessor.
    established:
      signature.status === "valid" &&
      authorization.kind === "authorized" &&
      attribution.status === "attributed" &&
      subjectBinding === "matched",
    policyVersion: KEY_AUTHORIZATION_POLICY_VERSION,
    environment,
  };
}

function bindSubject(payload: VerdictPayload, subject: VerdictSubject | null): "matched" | "mismatched" {
  if (subject === null) return "mismatched";
  const same = (left: string, right: string) => left.trim().toLowerCase() === right.trim().toLowerCase();
  const matched =
    same(payload.targetRef, subject.targetRef) &&
    same(payload.participantId, subject.participantId) &&
    same(payload.identityVersionId, subject.identityVersionId) &&
    same(payload.originVersionId, subject.originVersionId);
  return matched ? "matched" : "mismatched";
}

function verifySignature(
  verdict: SignedVerdict,
  bytes: Uint8Array,
  key: TrustedKey | null,
): VerdictSignature {
  if (key === null) {
    return {
      status: "invalid",
      reason: `key "${verdict.keyId}" is not in the trust root, so the verdict signature cannot be checked`,
    };
  }
  let signatureBytes: Uint8Array;
  try {
    signatureBytes = base64UrlToBytes(verdict.signature, "signature");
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
    return { status: "crypto-unavailable", reason: error instanceof Error ? error.message : String(error) };
  }
}
