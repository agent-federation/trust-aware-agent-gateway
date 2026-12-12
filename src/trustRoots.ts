// The trust root for signed evidence (Issue #23).
//
// Two things live here and they are deliberately different:
//
//   1. WHICH KEYS WE RECOGNISE       (`TRUSTED_KEYS`)
//   2. WHAT EACH KEY IS AUTHORISED FOR (`scope`, `environment`)
//
// A key being present establishes (1) only. Issue #23's authorization note puts
// it plainly: a valid signature proves *these bytes were signed by this key's
// private key*, not that the signer may attest for a given target, nor that we
// should believe it. Merging the two checks is how "the checkbox went green"
// becomes "the evidence is trustworthy".
//
// WHY THE KEYS ARE CODE, NOT REGISTRY DATA
// The runtime registry is external data (#45). If an entry could name the public
// key that vouches for it, the registry could certify itself — the exact bypass
// #45 exists to prevent ("registration is not trust"). So keys are compiled in:
// a registry names a `keyId`, and a `keyId` that is not in this file is an
// unknown key, full stop.
//
// WHAT THIS FILE DOES NOT DO
// No rotation, no revocation, no expiry, no multi-signature, no external PKI.
// The set is static for the build. See docs/SIGNED-EVIDENCE.md for what that
// means operationally and how a key is retired (it requires a release).

/** What a key may attest for. Kept as a closed union so scope is not free text. */
export const KEY_SCOPES = [
  /** May sign target evidence bundles consumed by `evaluate_delegation`. */
  "target-evidence",
  /** Reserved: assessor verdicts. No key holds it in this build. */
  "assessor-verdict",
] as const;

export type KeyScope = (typeof KEY_SCOPES)[number];

/** Which deployment a key belongs to. See `DEMO_KEYS_ARE_NOT_PRODUCTION`. */
export type KeyEnvironment = "demo" | "production";

export interface TrustedKey {
  /** Stable identifier the bundle and the registry refer to. Never the key itself. */
  readonly keyId: string;
  /** Base64url-encoded 32-byte Ed25519 public key (SPKI is parsed from it). */
  readonly publicKeyRaw: string;
  /** The only scopes this key may attest for. Empty array would be a mistake. */
  readonly scopes: readonly KeyScope[];
  /**
   * `demo` keys exist so the sample bundles in this repository can be verified
   * end to end. They are NOT production roots: `demo.strict` refuses to treat a
   * demo key's signature as evidence of anything beyond "the demo signed it".
   */
  readonly environment: KeyEnvironment;
  /** Human note; never parsed. */
  readonly description: string;
}

/**
 * A demo signing key, generated for this repository.
 *
 * The private half is NOT in the repository: the sample bundles under
 * `fixtures/evidence/` were signed offline with a throwaway key, and the
 * corresponding private key was discarded. To regenerate samples, generate a
 * new pair (`bun run sign:demo`), which prints a key to paste here — that is a
 * deliberate, reviewable change to the trust root, not a runtime operation.
 */
const DEMO_TARGET_EVIDENCE_KEY: TrustedKey = {
  keyId: "demo:evidence-key-2026-12",
  publicKeyRaw: "Umf6pyJmd_7JKRPQwVL76hW_wWMeUldtG19QjXXZfgw",
  scopes: ["target-evidence"],
  environment: "demo",
  description: "Demo key for sample bundles. Not a production trust root.",
};

/** The pinned key set for this build. Order is irrelevant; keyId is unique. */
export const TRUSTED_KEYS: readonly TrustedKey[] = Object.freeze([DEMO_TARGET_EVIDENCE_KEY]);

/**
 * Bumped whenever `TRUSTED_KEYS` or the authorization rules change.
 *
 * Issue #23 requires `decisionId` to bind "the key authorization policy/version
 * used": two decisions made under different trust roots must not share an id,
 * even when the bundle and every check are identical. Rotating a key therefore
 * changes the identity of every decision that touches a signature.
 */
export const KEY_AUTHORIZATION_POLICY_VERSION = "keyauth:v1";

/** The protocol identifier that domain-separates this bundle format. */
export const BUNDLE_PURPOSE = "tagw.evidence-bundle.v1";

export type KeyLookup = { readonly kind: "found"; readonly key: TrustedKey } | { readonly kind: "unknown" };

/** Finds a key by id. Exact match only — no prefix or fuzzy matching. */
export function findTrustedKey(keyId: string): KeyLookup {
  const key = TRUSTED_KEYS.find((candidate) => candidate.keyId === keyId);
  return key === undefined ? { kind: "unknown" } : { kind: "found", key };
}

/**
 * The outcome of asking "may this key attest for this?".
 *
 * Distinct from signature verification on purpose (Issue #23, constraint 1).
 * A key that exists, verifies, but is not authorized for the scope must read as
 * a refusal to authorize — not as a forgery, and not as success.
 */
export type KeyAuthorization =
  | { readonly kind: "authorized"; readonly key: TrustedKey }
  | { readonly kind: "not-authorized"; readonly key: TrustedKey; readonly reason: string }
  | { readonly kind: "unknown-key"; readonly reason: string };

/**
 * Decides whether `keyId` may attest for `scope` in this deployment.
 *
 * @param keyId the identifier the bundle names.
 * @param scope what the signature is being used for.
 */
export function authorizeKey(keyId: string, scope: KeyScope): KeyAuthorization {
  const lookup = findTrustedKey(keyId);
  if (lookup.kind === "unknown") {
    return {
      kind: "unknown-key",
      reason: `keyId "${keyId}" is not in the pinned trust root (${KEY_AUTHORIZATION_POLICY_VERSION}); a registry cannot introduce its own trust anchor`,
    };
  }
  const key = lookup.key;
  if (!key.scopes.includes(scope)) {
    return {
      kind: "not-authorized",
      key,
      reason: `key "${keyId}" is not authorized for scope "${scope}" (holds: ${
        key.scopes.length === 0 ? "none" : key.scopes.join(", ")
      })`,
    };
  }
  return { kind: "authorized", key };
}

/**
 * True when the pinned set contains a key that is a DEMO key.
 *
 * Exposed so the policy can say so in `limitations` rather than letting a demo
 * key quietly pass as a production trust anchor (Issue #23, constraint 1:
 * "a development/demo key must not silently become a production trust root").
 */
export function isDemoKey(key: TrustedKey): boolean {
  return key.environment === "demo";
}
