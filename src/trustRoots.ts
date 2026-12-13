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
 * unknown values all fail. There is no default — an earlier revision defaulted
 * to `demo`, which made the guarantee advisory rather than enforced.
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
 * Unset and empty both throw. An earlier version defaulted to `demo`, which made
 * the guarantee advisory: a production deployment that forgot the variable would
 * have been treated as demo and would have accepted demo trust roots. The
 * environment participates in the authorization decision, so an unknown one must
 * not be read as the LEAST restrictive context — it must stop the run.
 *
 * An unknown or misspelled value throws for the same reason (`prod` must not be
 * guessed at), so the only accepted inputs are exactly `demo` and `production`.
 *
 * Entry points that should work without configuration (`bun run demo`, the tests,
 * the hosted demo image) set `GATEWAY_ENVIRONMENT=demo` explicitly.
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

/**
 * Two assessor keys (Issue #57).
 *
 * Each is scoped to `assessor-verdict` ONLY: a key that may vouch for a claim is
 * not thereby a key that may attest target evidence. Separate scopes keep the two
 * statements from being interchangeable, which is the whole reason the two
 * modules have different purpose strings.
 *
 * Two, not one, on purpose: with a single assessor a "verified" flag would be
 * indistinguishable from a hard-coded pass. Two prove the decision is actually
 * assessor-dependent.
 */
const DEMO_ASSESSOR_A_KEY: TrustedKey = {
  keyId: "demo:assessor-a-2026-12",
  publicKeyRaw: "fRxos4l5noZnRXCztuz00f6_1OnrJ3EAPMOzkrgjEIA",
  scopes: ["assessor-verdict"],
  environment: "demo",
  description: "Assessor A. Signs demo verdicts; not a production trust root.",
};

const DEMO_ASSESSOR_B_KEY: TrustedKey = {
  keyId: "demo:assessor-b-2026-12",
  publicKeyRaw: "1EN-On5I7RmGvHLqWm5_M37oLol0orsK4QICFmhe8wM",
  scopes: ["assessor-verdict"],
  environment: "demo",
  description: "Assessor B. Signs demo verdicts; not a production trust root.",
};

/** The pinned key set for this build. Order is irrelevant; keyId is unique. */
export const TRUSTED_KEYS: readonly TrustedKey[] = Object.freeze([
  DEMO_TARGET_EVIDENCE_KEY,
  DEMO_ASSESSOR_A_KEY,
  DEMO_ASSESSOR_B_KEY,
]);

/**
 * Bumped whenever `TRUSTED_KEYS` or the authorization rules change.
 *
 * v2 (Issue #57): assessor keys added, and attribution — a key must belong to the
 * assessor that presents the verdict — became part of the authorization decision.
 * v1 decisions were computed without that check, so their ids must not collide
 * with v2 ones.
 *
 * Issue #23 requires `decisionId` to bind "the key authorization policy/version
 * used": two decisions made under different trust roots must not share an id,
 * even when the bundle and every check are identical. Rotating a key therefore
 * changes the identity of every decision that touches a signature.
 */
export const KEY_AUTHORIZATION_POLICY_VERSION = "keyauth:v2";

/** The protocol identifier that domain-separates this bundle format. */
export const BUNDLE_PURPOSE = "tagw.evidence-bundle.v1";

export type KeyLookup = { readonly kind: "found"; readonly key: TrustedKey } | { readonly kind: "unknown" };

/**
 * Finds a key by id. Exact match only — no prefix or fuzzy matching.
 *
 * @param keyId the identifier to resolve.
 * @param keys the set to search. Defaults to the pinned `TRUSTED_KEYS`; a
 *   parameter exists so a TEST can verify a signature against a key whose private
 *   half it generated, without inventing a second verification path. Nothing in
 *   production passes a different set, and the pinned set is what bounds trust.
 */
export function findTrustedKey(keyId: string, keys: readonly TrustedKey[] = TRUSTED_KEYS): KeyLookup {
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
 *   1. the key is in the pinned set;
 *   2. its scope includes the requested one, AND its environment equals the
 *      deployment's.
 *
 * The environment check is the one that keeps a demo key out of production. It
 * used to be a comment on a field; a field that only feeds a limitation message
 * does not restrict anything, and reading "environment: demo" as if it did was
 * the bug.
 *
 * @param keyId the identifier the bundle names.
 * @param scope what the signature is being used for.
 * @param environment the deployment asking. Defaults to the process environment
 *   so a caller cannot quietly opt into accepting demo keys.
 */
export function authorizeKey(
  keyId: string,
  scope: KeyScope,
  environment: DeploymentEnvironment = deploymentEnvironment(),
  keys: readonly TrustedKey[] = TRUSTED_KEYS,
): KeyAuthorization {
  const lookup = findTrustedKey(keyId, keys);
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
 * True when the pinned set contains a key that is a DEMO key.
 *
 * Exposed so the policy can say so in `limitations` rather than letting a demo
 * key quietly pass as a production trust anchor (Issue #23, constraint 1:
 * "a development/demo key must not silently become a production trust root").
 */
export function isDemoKey(key: TrustedKey): boolean {
  return key.environment === "demo";
}
