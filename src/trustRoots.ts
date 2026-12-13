// The trust root for signed evidence (Issue #23) and trust-config snapshots
// (Issue #62).
//
// TWO TIERS, and they are deliberately different:
//
//   1. TIER 1 (this file)  — the SNAPSHOT AUTHORITY key(s), pinned in code.
//      They sign the trust-config snapshot, and nothing else.
//   2. TIER 2 (src/trustSnapshot.ts) — the OPERATIONAL key set (target-evidence
//      and assessor-verdict keys), delivered as a signed, hash-chained snapshot.
//
// WHY THE AUTHORITY IS CODE, NOT DATA
// The snapshot decides which operational keys are trusted. If the snapshot could
// name the authority that vouches for it, the trust configuration could certify
// itself. So the authority is compiled in: a snapshot names a `signature.keyId`,
// and a keyId that is not pinned here is an unknown authority, full stop.
//
// WHY THE OPERATIONAL KEYS ARE NOT CODE ANY MORE
// They used to be. A compromised assessor key was compromised until a release
// removed it, and there was no rotation, revocation or expiry. Moving them into
// a signed snapshot makes those operations possible WITHOUT rebuilding, while
// keeping the anchor that authorizes the change pinned. The snapshot is verified
// offline against an evaluation instant, so rotation does not buy a network
// dependency: see src/trustSnapshot.ts for the fail-closed rules.
//
// WHAT THIS FILE DOES NOT DO
// The authority set is static for the build: rotating an authority still
// requires a release. That is the root of trust, and a root that can rotate
// itself is not a root.

/** What an operational key may attest for. Kept as a closed union so scope is not free text. */
export const KEY_SCOPES = [
  /** May sign target evidence bundles consumed by `evaluate_delegation`. */
  "target-evidence",
  /** May sign assessor verdicts consumed by `evaluate_delegation` (Issue #57). */
  "assessor-verdict",
] as const;

export type KeyScope = (typeof KEY_SCOPES)[number];

/** The deployment a key belongs to. ENFORCED, not descriptive — see below. */
export type KeyEnvironment = "demo" | "production";

/**
 * The deployment the gateway is running as.
 *
 * This is the input to environment enforcement: a `demo` key is only accepted in
 * the `demo` context, so a key that exists to make the sample bundles verify can
 * never act as a production trust anchor.
 *
 * HOW IT IS CHOSEN, AND ITS LIMITS
 * It is read from `GATEWAY_ENVIRONMENT`, which is REQUIRED: unset, empty and
 * unknown values all fail. There is no default.
 *
 * The image does not set it either: a deployment that omits the variable stops
 * at startup instead of inheriting the least restrictive environment. What
 * remains outside this mechanism is that the process cannot cryptographically
 * prove which environment it runs in — an operator who explicitly sets `demo` on
 * a production host gets demo trust roots and the gateway cannot tell. That is a
 * deployment-control problem, stated here rather than implied.
 */
export type DeploymentEnvironment = KeyEnvironment;

/** The variable that names the deployment environment. */
export const ENVIRONMENT_VARIABLE = "GATEWAY_ENVIRONMENT";

/**
 * Reads the deployment environment, FAIL-CLOSED.
 *
 * Unset and empty both throw. An unknown or misspelled value throws for the same
 * reason (`prod` must not be guessed at), so the only accepted inputs are exactly
 * `demo` and `production`.
 */
export function deploymentEnvironment(value?: string): DeploymentEnvironment {
  // `value === undefined` means "read the environment"; an explicit empty string
  // means "the operator set it to nothing", and both are unconfigured. A default
  // parameter would silently substitute the process value for an explicit
  // `undefined`, which made the function untestable for the unset case.
  const raw = value === undefined ? process.env[ENVIRONMENT_VARIABLE] : value;
  if (raw === undefined || raw.trim().length === 0) {
    throw new Error(
      `${ENVIRONMENT_VARIABLE} is not set. It must name the deployment environment explicitly ` +
        '("demo" or "production"). Refusing to assume one: the environment decides which trust ' +
        "roots are accepted, so a default would silently pick a trust policy.",
    );
  }
  const normalised = raw.trim().toLowerCase();
  if (normalised === "demo" || normalised === "production") return normalised;
  throw new Error(
    `${ENVIRONMENT_VARIABLE}="${raw}" is not a known environment; expected "demo" or "production". ` +
      "Refusing to guess, because a wrong guess would accept keys meant for another deployment.",
  );
}

/**
 * True when an environment has been named. Lets entry points report a missing
 * configuration clearly instead of surfacing it as a failed evaluation.
 */
export function environmentIsConfigured(
  value: string | undefined = process.env[ENVIRONMENT_VARIABLE],
): boolean {
  return value !== undefined && value.trim().length > 0;
}

/**
 * An operational key, as the trust-config snapshot declares it.
 *
 * This is the shape the verification code consumes after the snapshot has been
 * checked: it is not the on-disk snapshot format (that carries validity windows
 * and an owner, see src/trustSnapshot.ts).
 */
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
 * A Tier-1 key: the only kind pinned in code.
 *
 * It has no scope union because it has exactly one job: signing trust-config
 * snapshots. Keeping it a separate type from `TrustedKey` is what stops an
 * operational key from being mistaken for an authority (or the reverse) by
 * shape alone.
 */
export interface SnapshotAuthorityKey {
  readonly keyId: string;
  /** Base64url-encoded 32-byte Ed25519 public key. */
  readonly publicKeyRaw: string;
  readonly environment: KeyEnvironment;
  /** Human note; never parsed. */
  readonly description: string;
}

/**
 * The demo snapshot authority.
 *
 * The private half is NOT in the repository: `fixtures/trust-snapshot.json` was
 * signed offline with a throwaway key, and that key was discarded. Regenerating
 * the fixture means generating a new pair (scripts/generate-snapshot.ts) and
 * pinning the new public half here — a deliberate, reviewable change to the root
 * of trust, not a runtime operation.
 */
const DEMO_SNAPSHOT_AUTHORITY_KEY: SnapshotAuthorityKey = {
  keyId: "demo:snapshot-authority-2026-12",
  publicKeyRaw: "gIB60tGFr918g5BEo_8vPinYKpzKdMkAOj7tjtSg0T4",
  environment: "demo",
  description: "Demo snapshot authority. Signs the checked-in trust snapshots; not a production trust root.",
};

/** The pinned authority set for this build. Order is irrelevant; keyId is unique. */
export const SNAPSHOT_AUTHORITY_KEYS: readonly SnapshotAuthorityKey[] = Object.freeze([
  DEMO_SNAPSHOT_AUTHORITY_KEY,
]);

/**
 * The outcome of asking "may this key authorize a trust-config snapshot?".
 *
 * Same three-way distinction as operational keys: unknown (we do not know the
 * key), not-authorized (we know it, it may not act here) and authorized.
 */
export type SnapshotAuthorityAuthorization =
  | { readonly kind: "authorized"; readonly key: SnapshotAuthorityKey }
  | { readonly kind: "not-authorized"; readonly key: SnapshotAuthorityKey; readonly reason: string }
  | { readonly kind: "unknown-key"; readonly reason: string };

/**
 * Decides whether `keyId` may sign a trust-config snapshot in `environment`.
 *
 * @param keyId the authority the snapshot's signature names.
 * @param environment the deployment asking. Defaults to the process
 *   environment, so a caller cannot quietly opt into accepting demo authorities.
 * @param keys the pinned authority set; a parameter only so a TEST can verify a
 *   snapshot whose private half it generated. Production never passes another
 *   set, and the pinned set is what bounds trust.
 */
export function authorizeSnapshotAuthority(
  keyId: string,
  environment: DeploymentEnvironment = deploymentEnvironment(),
  keys: readonly SnapshotAuthorityKey[] = SNAPSHOT_AUTHORITY_KEYS,
): SnapshotAuthorityAuthorization {
  const key = keys.find((candidate) => candidate.keyId === keyId);
  if (key === undefined) {
    return {
      kind: "unknown-key",
      reason: `keyId "${keyId}" is not a pinned trust-snapshot authority; only a pinned authority may change the operational trust root`,
    };
  }
  if (key.environment !== environment) {
    return {
      kind: "not-authorized",
      key,
      reason: `snapshot authority "${keyId}" belongs to the "${key.environment}" environment and is not accepted in "${environment}"; a demo authority is not a production trust anchor`,
    };
  }
  return { kind: "authorized", key };
}

/** The protocol identifier that domain-separates target-evidence bundles. */
export const BUNDLE_PURPOSE = "tagw.evidence-bundle.v1";

/**
 * Bumped whenever the key-authorization rules change.
 *
 * v2 (Issue #57): assessor keys added, and attribution became part of the
 * authorization decision.
 *
 * v3 (Issue #62): the operational key set is no longer compiled in. It comes
 * from a signed, hash-chained trust-config snapshot, and that snapshot's digest
 * is bound into `decisionId` directly. Two decisions made under different key
 * sets must not share an id, even when the bundle and every check are identical.
 */
export const KEY_AUTHORIZATION_POLICY_VERSION = "keyauth:v3";

export type KeyLookup = { readonly kind: "found"; readonly key: TrustedKey } | { readonly kind: "unknown" };

/**
 * Finds an operational key by id. Exact match only — no prefix or fuzzy matching.
 *
 * @param keyId the identifier to resolve.
 * @param keys the set to search. There is deliberately NO default: the trust
 *   root is supplied by the verified snapshot, and a default would be a key set
 *   that appeared without anyone deciding it.
 */
export function findTrustedKey(keyId: string, keys: readonly TrustedKey[]): KeyLookup {
  const key = keys.find((candidate) => candidate.keyId === keyId);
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
 * Decides whether `keyId` may attest for `scope` in `environment`.
 *
 * Two independent conditions, both required:
 *   1. the key is in the supplied set;
 *   2. its scope includes the requested one, AND its environment equals the
 *      deployment's.
 *
 * The set defaults to EMPTY, not to some built-in root: when the trust snapshot
 * cannot be verified the caller passes no keys, and "no key is trusted" must be
 * the fail-closed result rather than a fallback to an old anchor.
 *
 * @param keyId the identifier the bundle names.
 * @param scope what the signature is being used for.
 * @param environment the deployment asking. Defaults to the process environment
 *   so a caller cannot quietly opt into accepting demo keys.
 * @param keys the operational key set, normally the active keys of the verified
 *   trust snapshot.
 */
export function authorizeKey(
  keyId: string,
  scope: KeyScope,
  environment: DeploymentEnvironment = deploymentEnvironment(),
  keys: readonly TrustedKey[] = [],
): KeyAuthorization {
  const lookup = findTrustedKey(keyId, keys);
  if (lookup.kind === "unknown") {
    return {
      kind: "unknown-key",
      reason: `keyId "${keyId}" is not in the active trust root (${KEY_AUTHORIZATION_POLICY_VERSION}); a registry cannot introduce its own trust anchor`,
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
  if (key.environment !== environment) {
    return {
      kind: "not-authorized",
      key,
      reason: `key "${keyId}" belongs to the "${key.environment}" environment and is not accepted in "${environment}"; a demo key is not a production trust anchor`,
    };
  }
  return { kind: "authorized", key };
}

/**
 * True when a key belongs to the demo environment.
 *
 * Exposed so the policy can say so in `limitations` rather than letting a demo
 * key quietly pass as a production trust anchor (Issue #23, constraint 1:
 * "a development/demo key must not silently become a production trust root").
 */
export function isDemoKey(key: TrustedKey): boolean {
  return key.environment === "demo";
}
