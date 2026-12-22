// Identity publication v0 (pilot) parsing, binding and profile reference
// extraction for Issues #89/#90 (Slice 2) and #92 (Slice 3 profile_ref).
//
// The publication is fetched from the participant's home_domain by the shared
// fetch-safety envelope in src/federationFetch.ts. This module applies the
// gateway's strict consumer view of the envelope:
//
//   {
//     "format": "agent-federation/identity-publication/v0",
//     "participant_record": { ... UIA ParticipantRecord §3.1 ... },
//     "identity_version_descriptor": { ... UIA IdentityVersionDescriptor §3.2 ... }
//   }
//
// It reuses the strict UTF-8/JSON helpers and RFC 8785 JCS canonicalization
// from participantProfile.ts/canonical.ts, the pinned UIA boundary validators
// and the UIA §7.1/§7.3 descriptorHash. No second hashing or JSON scheme is
// introduced. The descriptor's optional `profile_ref` (CORE-001 Rev 0.4.0
// §3.2.1) is the normative profile reference; the legacy
// `urn:agent-federation:profile:sha256:<hex>` entry in declared_protocols stays
// accepted as a deprecated alias. Binding is the pilot rule from Issue #89: the URL host equals
// participant_record.home_domain (lowercase), participant_id equals
// `participant:<home_domain>`, the descriptor belongs to the participant and
// the descriptor id equals the requested identity_version_id.

import { createHash } from "node:crypto";
import type { UiaModule } from "./adapters/uiaAdapter.js";
import { canonicalizeToBytes } from "./canonical.js";
import {
  deriveIdentityPublicationUrl,
  IDENTITY_PUBLICATION_MAX_BYTES,
  IDENTITY_PUBLICATION_PATH,
} from "./federationFetch.js";
import {
  containsUnpairedSurrogate,
  decodeStrictUtf8,
  isProfileHashRef,
  maxDepthOf,
  PROFILE_HASH_PREFIX,
  parseStrictJson,
} from "./participantProfile.js";

export { IDENTITY_PUBLICATION_MAX_BYTES, IDENTITY_PUBLICATION_PATH };
export const IDENTITY_PUBLICATION_FORMAT = "agent-federation/identity-publication/v0";
export const IDENTITY_PUBLICATION_MAX_DEPTH = 8;
export const IDENTITY_PUBLICATION_DIGEST_PREFIX = "urn:hash:sha256:";

export type IdentityPublicationFailureReason =
  | "identity_publication_invalid"
  | "participant_record_invalid"
  | "identity_descriptor_invalid"
  | "identity_domain_mismatch"
  | "identity_version_mismatch"
  | "identity_profile_ref_missing"
  | "identity_profile_ref_ambiguous"
  | "profile_ref_invalid"
  | "identity_url_invalid";

export interface ParsedIdentityPublication {
  readonly participant: Record<string, unknown>;
  readonly descriptor: Record<string, unknown>;
  readonly descriptorHash: string;
  readonly publicationDigest: string;
  readonly format: typeof IDENTITY_PUBLICATION_FORMAT;
}

export type IdentityPublicationParseResult =
  | ({ readonly ok: true } & ParsedIdentityPublication)
  | { readonly ok: false; readonly reason: IdentityPublicationFailureReason };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
  );
}

const ENVELOPE_FIELDS = new Set(["format", "participant_record", "identity_version_descriptor"]);

/**
 * Strictly parses and validates one identity-publication body, then computes
 * the UIA §7.1 descriptor hash and the publication digest over the RFC 8785
 * JCS canonical form of the validated envelope. Unknown fields, duplicate JSON
 * members, bad encoding, nesting deeper than 8 and malformed envelopes are
 * closed refusals, never exceptions.
 */
export function parseIdentityPublication(
  bytes: Uint8Array,
  uia: Pick<UiaModule, "validateParticipantRecord" | "validateIdentityVersionDescriptor" | "descriptorHash">,
): IdentityPublicationParseResult {
  if (bytes.byteLength > IDENTITY_PUBLICATION_MAX_BYTES) {
    return { ok: false, reason: "identity_publication_invalid" };
  }
  const text = decodeStrictUtf8(bytes);
  if (text === null) return { ok: false, reason: "identity_publication_invalid" };
  const parsed = parseStrictJson(text);
  if (!parsed.ok) return { ok: false, reason: "identity_publication_invalid" };
  if (maxDepthOf(parsed.value, 1) > IDENTITY_PUBLICATION_MAX_DEPTH) {
    return { ok: false, reason: "identity_publication_invalid" };
  }
  if (containsUnpairedSurrogate(parsed.value)) {
    return { ok: false, reason: "identity_publication_invalid" };
  }
  if (!isPlainObject(parsed.value)) return { ok: false, reason: "identity_publication_invalid" };
  for (const key of Object.keys(parsed.value)) {
    if (!ENVELOPE_FIELDS.has(key)) return { ok: false, reason: "identity_publication_invalid" };
  }
  if (parsed.value.format !== IDENTITY_PUBLICATION_FORMAT) {
    return { ok: false, reason: "identity_publication_invalid" };
  }
  const participantRaw = parsed.value.participant_record;
  const descriptorRaw = parsed.value.identity_version_descriptor;
  if (!isPlainObject(participantRaw) || !isPlainObject(descriptorRaw)) {
    return { ok: false, reason: "identity_publication_invalid" };
  }

  const participantResult = uia.validateParticipantRecord(participantRaw);
  if (!participantResult.ok || !isPlainObject(participantResult.value)) {
    return { ok: false, reason: "participant_record_invalid" };
  }
  const descriptorResult = uia.validateIdentityVersionDescriptor(descriptorRaw);
  if (!descriptorResult.ok || !isPlainObject(descriptorResult.value)) {
    return { ok: false, reason: "identity_descriptor_invalid" };
  }
  const participant = participantResult.value;
  const descriptor = descriptorResult.value;

  let descriptorHash: string;
  try {
    descriptorHash = uia.descriptorHash(descriptor);
  } catch {
    return { ok: false, reason: "identity_descriptor_invalid" };
  }
  if (typeof descriptorHash !== "string" || descriptorHash.length === 0) {
    return { ok: false, reason: "identity_descriptor_invalid" };
  }

  let canonical: Uint8Array;
  try {
    canonical = canonicalizeToBytes({
      format: IDENTITY_PUBLICATION_FORMAT,
      participant_record: participant,
      identity_version_descriptor: descriptor,
    });
  } catch {
    return { ok: false, reason: "identity_publication_invalid" };
  }
  const hex = createHash("sha256").update(canonical).digest("hex");
  return {
    ok: true,
    format: IDENTITY_PUBLICATION_FORMAT,
    participant,
    descriptor,
    descriptorHash,
    publicationDigest: `${IDENTITY_PUBLICATION_DIGEST_PREFIX}${hex}`,
  };
}

export type DeriveIdentityHomeDomainResult =
  | { readonly ok: true; readonly homeDomain: string; readonly publicationUrl: string }
  | { readonly ok: false; readonly reason: "identity_url_invalid" };

/**
 * Derives the participant home domain from the pilot `participant:<home_domain>`
 * convention and validates it as a bare lowercase DNS hostname. A malformed id
 * or domain is `identity_url_invalid`; a case/binding disagreement is rejected
 * later by checkIdentityBinding as `identity_domain_mismatch`.
 */
export function deriveIdentityHomeDomain(participantId: string): DeriveIdentityHomeDomainResult {
  const prefix = "participant:";
  if (typeof participantId !== "string" || !participantId.startsWith(prefix)) {
    return { ok: false, reason: "identity_url_invalid" };
  }
  const rawDomain = participantId.slice(prefix.length);
  if (rawDomain.length === 0) return { ok: false, reason: "identity_url_invalid" };
  const derived = deriveIdentityPublicationUrl(rawDomain);
  if (!derived.ok) return { ok: false, reason: "identity_url_invalid" };
  return { ok: true, homeDomain: derived.hostname, publicationUrl: derived.url.href };
}

/**
 * Extracts the authoritative home domain from the URL a publication was
 * actually fetched from: HTTPS, fixed identity publication path, no
 * credentials/port/query/fragment. Anything else is identity_url_invalid.
 */
export function homeDomainFromPublicationUrl(
  value: string,
):
  | { readonly ok: true; readonly homeDomain: string; readonly publicationUrl: string }
  | { readonly ok: false; readonly reason: "identity_url_invalid" } {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return { ok: false, reason: "identity_url_invalid" };
  }
  const derived = deriveIdentityPublicationUrl(url.hostname);
  if (!derived.ok || url.href !== derived.url.href) {
    return { ok: false, reason: "identity_url_invalid" };
  }
  return { ok: true, homeDomain: derived.hostname, publicationUrl: derived.url.href };
}

export interface IdentityBindingInput {
  readonly homeDomain: string;
  readonly participantId: string;
  readonly identityVersionId: string;
  readonly participant: Record<string, unknown>;
  readonly descriptor: Record<string, unknown>;
}

export type IdentityBindingResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: "identity_domain_mismatch" | "identity_version_mismatch" };

/**
 * Pilot binding rule (Issue #89):
 * - URL host == participant_record.home_domain (lowercase);
 * - participant_id == participant:<home_domain>;
 * - participant_record.id == participant_id;
 * - descriptor.participant_id == participant_record.id;
 * - descriptor.id == requested identity_version_id.
 */
export function checkIdentityBinding(input: IdentityBindingInput): IdentityBindingResult {
  const { homeDomain, participantId, identityVersionId, participant, descriptor } = input;
  if (typeof participant.home_domain !== "string" || participant.home_domain !== homeDomain) {
    return { ok: false, reason: "identity_domain_mismatch" };
  }
  if (participantId !== `participant:${homeDomain}`) {
    return { ok: false, reason: "identity_domain_mismatch" };
  }
  if (typeof participant.id !== "string" || participant.id !== participantId) {
    return { ok: false, reason: "identity_domain_mismatch" };
  }
  if (typeof descriptor.participant_id !== "string" || descriptor.participant_id !== participant.id) {
    return { ok: false, reason: "identity_domain_mismatch" };
  }
  if (typeof descriptor.id !== "string" || descriptor.id !== identityVersionId) {
    return { ok: false, reason: "identity_version_mismatch" };
  }
  return { ok: true };
}

export interface ProfileReference {
  readonly media_type: "application/json";
  readonly canonicalization: "RFC8785-JCS";
  readonly hash: {
    readonly algorithm: "sha256";
    readonly value: string;
  };
}

const PROFILE_REFERENCE_FIELDS = ["media_type", "canonicalization", "hash"] as const;
const PROFILE_REFERENCE_HASH_FIELDS = ["algorithm", "value"] as const;

function hasExactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === expected.length && expected.every((key) => keys.includes(key));
}

/**
 * Strict CORE-001 Rev 0.4.0 §3.2.1 ProfileReference boundary (unknown fields
 * rejected). This is a defensive mirror of the pinned UIA validator's
 * `profile_ref` rules for unvalidated callers; the UIA validator remains the
 * authoritative boundary and both must be reviewed together when the UIA pin
 * moves.
 */
export function isProfileReference(value: unknown): value is ProfileReference {
  if (!isPlainObject(value)) return false;
  if (!hasExactKeys(value, PROFILE_REFERENCE_FIELDS)) return false;
  if (value.media_type !== "application/json") return false;
  if (value.canonicalization !== "RFC8785-JCS") return false;
  if (!isPlainObject(value.hash) || !hasExactKeys(value.hash, PROFILE_REFERENCE_HASH_FIELDS)) return false;
  if (value.hash.algorithm !== "sha256") return false;
  if (typeof value.hash.value !== "string" || !/^[0-9a-f]{64}$/.test(value.hash.value)) return false;
  return true;
}

function legacyProfileUrnOf(declaredProtocols: readonly unknown[]): string | undefined {
  return declaredProtocols.find(
    (entry): entry is string => typeof entry === "string" && entry.startsWith(PROFILE_HASH_PREFIX),
  );
}

export type IdentityProfileRefResult =
  | { readonly ok: true; readonly profileHashRef: string }
  | {
      readonly ok: false;
      readonly reason:
        | "identity_profile_ref_missing"
        | "identity_profile_ref_ambiguous"
        | "profile_ref_invalid";
    };

/**
 * Resolves the descriptor's single profile reference to the gateway's canonical
 * `urn:agent-federation:profile:sha256:<hex>` form.
 *
 * - When `profile_ref` is present (Issue #92, CORE-001 Rev 0.4.0 §3.2.1), its
 *   `hash.value` is authoritative; the validator rejects a descriptor carrying
 *   both `profile_ref` and the legacy URN, so this is an extra defensive check.
 *   A present-`undefined` property is rejected earlier by the UIA strict-JSON
 *   boundary; treating `undefined` as absent here keeps extraction consistent
 *   with the admission paths' `profile_ref !== undefined` check.
 * - Otherwise the legacy `urn:agent-federation:profile:sha256:<hex>` alias in
 *   `declared_protocols` stays accepted during the deprecation window: exactly
 *   one entry, well formed.
 */
export function extractIdentityProfileRef(descriptor: Record<string, unknown>): IdentityProfileRefResult {
  const declared = Array.isArray(descriptor.declared_protocols) ? descriptor.declared_protocols : [];
  if (descriptor.profile_ref !== undefined) {
    if (legacyProfileUrnOf(declared) !== undefined) {
      return { ok: false, reason: "identity_profile_ref_ambiguous" };
    }
    const profileRef = descriptor.profile_ref;
    if (!isProfileReference(profileRef)) return { ok: false, reason: "profile_ref_invalid" };
    return { ok: true, profileHashRef: `${PROFILE_HASH_PREFIX}${profileRef.hash.value}` };
  }
  const candidates = declared.filter(
    (entry): entry is string => typeof entry === "string" && entry.startsWith(PROFILE_HASH_PREFIX),
  );
  if (candidates.length === 0) return { ok: false, reason: "identity_profile_ref_missing" };
  if (candidates.length > 1) return { ok: false, reason: "identity_profile_ref_ambiguous" };
  const candidate = candidates[0] ?? "";
  if (!isProfileHashRef(candidate)) return { ok: false, reason: "profile_ref_invalid" };
  return { ok: true, profileHashRef: candidate };
}
