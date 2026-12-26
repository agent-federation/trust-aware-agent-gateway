// Read-only participant document validation for `POST /join/validate`
// (Issue #147, slice 2 of #144).
//
// Two modes share one parser/verifier path:
// - `lint`: pre-publication check of the exact identity.json/profile.json text
//   plus optional public_key; signature is reported as skipped.
// - `registration`: the same documents plus the five-field signed v2
//   statement; verifies the signature over the JCS canonical statement using
//   the descriptor's active ed25519 credential(s).
//
// Reuse is deliberate: identity parsing/binding/profile-reference extraction
// come from src/identityPublication.ts, strict profile parsing and JCS SHA-256
// from src/participantProfile.ts, statement shape/signing payload/signature
// verification from src/admission.ts, and the descriptor hash from the pinned
// UIA library. No second JCS, descriptor-hash, profile-schema or binding
// implementation exists here. The effective descriptor hash is always
// recomputed server-side; no caller-supplied hash is accepted or trusted.
//
// Boundary: no network fetch of the participant's URLs (SSRF), no store read
// or write, no challenge, no registration, no nonce issuance lookup (a valid
// registration dry-run means the assembled documents and signature are
// consistent, not that the nonce is known/unexpired/unused), and request
// bodies or key material are never logged or echoed.

import type { UiaModule } from "./adapters/uiaAdapter.js";
import {
  type AdmissionRefusalReason,
  descriptorHasActiveEd25519PublicKey,
  parseResolvedRegistrationRequest,
  type ResolvedRegistrationRequest,
  resolvedRegistrationSigningPayload,
  verifyRegistrationSignature,
} from "./admission.js";
import { renderAgentLine } from "./agentLine.js";
import { deriveIdentityPublicationUrl, deriveProfileUrl } from "./federationFetch.js";
import {
  checkIdentityBinding,
  extractIdentityProfileRef,
  type ParsedIdentityPublication,
  parseIdentityPublication,
} from "./identityPublication.js";
import { parseJoinRequestBody } from "./joinRequestBody.js";
import {
  canonicalProfileFromBytes,
  containsUnpairedSurrogate,
  type ProfileContentReason,
} from "./participantProfile.js";

export const JOIN_VALIDATE_PATH = "/join/validate";
/** Hard cap on one POST /join/validate body (same 64 KiB bound as admission). */
export const JOIN_VALIDATE_MAX_BODY_BYTES = 64 * 1024;
export const JOIN_VALIDATE_MODES = ["lint", "registration"] as const;
export type JoinValidateMode = (typeof JOIN_VALIDATE_MODES)[number];

/** Closed finding `check` vocabulary, in the fixed response order. */
export const JOIN_VALIDATE_CHECKS = [
  "identity_json",
  "participant_record",
  "identity_descriptor",
  "publication_url",
  "binding",
  "profile_ref",
  "profile_json",
  "profile_hash",
  "descriptor_hash",
  "public_key",
  "statement",
  "signature",
] as const;
export type JoinValidateCheck = (typeof JOIN_VALIDATE_CHECKS)[number];

/** Closed finding `code` vocabulary (existing admission refusal reasons). */
export const JOIN_VALIDATE_FINDING_CODES = [
  "invalid_request",
  "identity_publication_invalid",
  "participant_record_invalid",
  "identity_descriptor_invalid",
  "identity_url_invalid",
  "identity_domain_mismatch",
  "identity_version_mismatch",
  "identity_profile_ref_missing",
  "identity_profile_ref_ambiguous",
  "profile_ref_invalid",
  "profile_body_too_large",
  "profile_invalid_encoding",
  "profile_invalid_json",
  "profile_too_deep",
  "profile_schema_invalid",
  "profile_hash_mismatch",
  "no_verification_key",
  "signature_invalid",
] as const;
export type JoinValidateFindingCode = (typeof JOIN_VALIDATE_FINDING_CODES)[number];

// Compile-time check: every finding code is an existing admission reason.
type AssertJoinValidateCodeIsAdmissionReason = JoinValidateFindingCode extends AdmissionRefusalReason
  ? true
  : never;
export type _JoinValidateCodesAreAdmissionReasons = AssertJoinValidateCodeIsAdmissionReason;

const FINDING_MESSAGES: Record<JoinValidateFindingCode, string> = {
  invalid_request: "The statement does not match the five-field v2 registration statement shape.",
  identity_publication_invalid: "The identity publication is not a valid strict v0 publication document.",
  participant_record_invalid: "The participant_record failed UIA validation.",
  identity_descriptor_invalid:
    "The identity_version_descriptor failed UIA validation or could not be hashed.",
  identity_url_invalid: "The domain does not derive valid identity and profile publication URLs.",
  identity_domain_mismatch:
    "The participant_id, home_domain, participant_record and descriptor do not bind to one domain.",
  identity_version_mismatch: "The identity_version_id does not match the identity_version_descriptor.",
  identity_profile_ref_missing: "The descriptor has no profile_ref or legacy profile URN.",
  identity_profile_ref_ambiguous: "The descriptor carries both profile_ref and a legacy profile URN.",
  profile_ref_invalid: "The descriptor profile reference is not valid.",
  profile_body_too_large: "The profile document exceeds 16,384 bytes.",
  profile_invalid_encoding: "The profile document is not valid UTF-8 or starts with a BOM.",
  profile_invalid_json: "The profile document is not strict, duplicate-free JSON.",
  profile_too_deep: "The profile document exceeds the maximum nesting depth.",
  profile_schema_invalid: "The profile document is not a valid Participant Profile v0 declaration.",
  profile_hash_mismatch: "The profile hash does not match profile_ref.",
  no_verification_key: "No active ed25519 credential in the descriptor can satisfy this check.",
  signature_invalid: "The registration statement signature is invalid.",
};

const DESCRIPTOR_HASH_PATTERN = /^urn:hash:sha256:[0-9a-f]{64}$/;
const REQUEST_FIELDS = new Set([
  "mode",
  "domain",
  "identity_json",
  "profile_json",
  "public_key",
  "statement",
]);

export interface JoinValidateRequest {
  readonly mode: JoinValidateMode;
  readonly domain: string;
  /** Exact identity.json text (strictly parsed, never re-serialized). */
  readonly identityJson: string;
  /** Exact profile.json text (strictly parsed, never re-serialized). */
  readonly profileJson: string;
  /** Optional public-key text; matched against the descriptor's active credentials. */
  readonly publicKey?: string;
  /** Five-field signed v2 statement (registration mode only). */
  readonly statement?: unknown;
}

export type JoinValidateRequestBodyParse =
  | { readonly ok: true; readonly value: JoinValidateRequest }
  | {
      readonly ok: false;
      readonly error: "invalid_json" | "invalid_request";
      readonly message: string;
    };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value) as unknown;
  return prototype === Object.prototype || prototype === null;
}

function requestShapeError(message: string): JoinValidateRequestBodyParse {
  return { ok: false, error: "invalid_request", message };
}

/** Strict request-envelope validation. Document/statement checks stay findings. */
export function parseJoinValidateRequest(raw: unknown): JoinValidateRequestBodyParse {
  if (!isPlainObject(raw)) return requestShapeError("The validation request must be a JSON object.");
  for (const key of Object.keys(raw)) {
    if (!REQUEST_FIELDS.has(key)) {
      return requestShapeError("The validation request contains an unknown field.");
    }
  }
  const mode = raw.mode;
  if (mode !== "lint" && mode !== "registration") {
    return requestShapeError('"mode" must be "lint" or "registration".');
  }
  if (typeof raw.domain !== "string") {
    return requestShapeError('"domain" must be a string.');
  }
  if (typeof raw.identity_json !== "string") {
    return requestShapeError('"identity_json" must be a string.');
  }
  if (typeof raw.profile_json !== "string") {
    return requestShapeError('"profile_json" must be a string.');
  }
  if (raw.public_key !== undefined && typeof raw.public_key !== "string") {
    return requestShapeError('"public_key" must be a string when supplied.');
  }
  if (mode === "lint" && raw.statement !== undefined) {
    return requestShapeError('"statement" is only accepted in registration mode.');
  }
  if (mode === "registration" && raw.statement === undefined) {
    return requestShapeError('"statement" is required in registration mode.');
  }
  return {
    ok: true,
    value: {
      mode,
      domain: raw.domain,
      identityJson: raw.identity_json,
      profileJson: raw.profile_json,
      ...(typeof raw.public_key === "string" ? { publicKey: raw.public_key } : {}),
      ...(mode === "registration" ? { statement: raw.statement } : {}),
    },
  };
}

/**
 * Strict body boundary: UTF-8 without BOM, duplicate-free JSON without lone
 * surrogates, bounded by the caller to JOIN_VALIDATE_MAX_BODY_BYTES, then the
 * closed request shape above.
 */
/**
 * Tagged text rendering of the same result (Issue #156): one line per finding in
 * the JSON order, then one `[JOIN-VALIDATE][result]` line. A projection for
 * reading streams, never a second representation of the checks.
 */
export function renderJoinValidateLines(result: JoinValidateResult): string {
  const lines = result.findings.map((finding) =>
    renderAgentLine(["JOIN-VALIDATE", finding.check, finding.code], [["path", finding.path]]),
  );
  lines.push(
    renderAgentLine(
      ["JOIN-VALIDATE", "result"],
      [
        ["mode", result.mode],
        ["valid", result.valid ? "true" : "false"],
        ["findings", result.findings.length],
        ["skipped", result.skipped.length === 0 ? "none" : result.skipped.join(",")],
      ],
    ),
  );
  return `${lines.join("\n")}\n`;
}

export function parseJoinValidateBody(bytes: Uint8Array): JoinValidateRequestBodyParse {
  const parsed = parseJoinRequestBody(bytes);
  if (!parsed.ok) return parsed;
  return parseJoinValidateRequest(parsed.value);
}

export interface JoinValidateFinding {
  readonly check: JoinValidateCheck;
  readonly code: JoinValidateFindingCode;
  readonly path: string;
  readonly message: string;
}

export interface JoinValidateResult {
  readonly mode: JoinValidateMode;
  readonly valid: boolean;
  readonly findings: readonly JoinValidateFinding[];
  readonly skipped: readonly JoinValidateCheck[];
}

export type JoinValidateUia = Pick<
  UiaModule,
  "validateParticipantRecord" | "validateIdentityVersionDescriptor" | "descriptorHash"
>;

export interface JoinValidateOptions {
  /** Validation instant for active credential windows; defaults to Date.now(). */
  readonly now?: number;
}

function profileFindingCode(reason: ProfileContentReason): JoinValidateFindingCode {
  switch (reason) {
    case "profile_body_too_large":
    case "profile_invalid_encoding":
    case "profile_invalid_json":
    case "profile_too_deep":
    case "profile_schema_invalid":
      return reason;
    case "profile_content_type_invalid":
      return "profile_invalid_encoding";
  }
}

function identityParseFinding(reason: string): {
  readonly check: JoinValidateCheck;
  readonly code: JoinValidateFindingCode;
  readonly path: string;
} {
  if (reason === "participant_record_invalid") {
    return {
      check: "participant_record",
      code: "participant_record_invalid",
      path: "participant_record",
    };
  }
  if (reason === "identity_descriptor_invalid") {
    return {
      check: "identity_descriptor",
      code: "identity_descriptor_invalid",
      path: "identity_version_descriptor",
    };
  }
  return { check: "identity_json", code: "identity_publication_invalid", path: "$" };
}

/**
 * Validates one assembled document set. Every applicable check runs and the
 * result is a closed findings list in fixed check order; HTTP 200 is the
 * transport for both valid and invalid outcomes.
 */
export function validateJoinDocuments(
  input: JoinValidateRequest,
  uia: JoinValidateUia,
  options: JoinValidateOptions = {},
): JoinValidateResult {
  const now = options.now ?? Date.now();
  const findings: JoinValidateFinding[] = [];
  const add = (check: JoinValidateCheck, code: JoinValidateFindingCode, path: string): void => {
    findings.push({ check, code, path, message: FINDING_MESSAGES[code] });
  };

  // Domain -> fixed publication/profile URLs (derivation only; never fetched).
  const identityUrl = deriveIdentityPublicationUrl(input.domain);
  const profileUrl = deriveProfileUrl(input.domain);
  const homeDomain = identityUrl.ok && profileUrl.ok ? identityUrl.hostname : null;
  if (homeDomain === null) add("publication_url", "identity_url_invalid", "domain");

  // Identity publication: strict envelope, pinned UIA validators, descriptor hash.
  let parsedIdentity: ParsedIdentityPublication | null = null;
  if (containsUnpairedSurrogate(input.identityJson)) {
    add("identity_json", "identity_publication_invalid", "$");
  } else {
    const parsed = parseIdentityPublication(new TextEncoder().encode(input.identityJson), uia);
    if (parsed.ok) {
      parsedIdentity = parsed;
    } else {
      const mapped = identityParseFinding(parsed.reason);
      add(mapped.check, mapped.code, mapped.path);
    }
  }

  // Profile document: strict parse, v0 schema and RFC 8785 JCS SHA-256.
  let canonicalProfileUrn: string | null = null;
  if (containsUnpairedSurrogate(input.profileJson)) {
    add("profile_json", "profile_invalid_json", "$");
  } else {
    const profileResult = canonicalProfileFromBytes(new TextEncoder().encode(input.profileJson));
    if (profileResult.ok) {
      canonicalProfileUrn = profileResult.urn;
    } else {
      add("profile_json", profileFindingCode(profileResult.reason), "$");
    }
  }

  // Statement shape is independent of the documents, so it is checked in its
  // own right even when identity/profile parsing fails.
  let statementRequest: ResolvedRegistrationRequest | null = null;
  if (input.mode === "registration") {
    const parsedStatement = parseResolvedRegistrationRequest(input.statement);
    if (parsedStatement.ok) statementRequest = parsedStatement.request;
    else add("statement", "invalid_request", "statement");
  }

  if (parsedIdentity !== null) {
    const descriptor = parsedIdentity.descriptor;

    if (homeDomain !== null) {
      const requestedParticipantId = statementRequest?.participant_id ?? `participant:${homeDomain}`;
      const requestedVersionId =
        statementRequest?.identity_version_id ?? (typeof descriptor.id === "string" ? descriptor.id : "");
      const binding = checkIdentityBinding({
        homeDomain,
        participantId: requestedParticipantId,
        identityVersionId: requestedVersionId,
        participant: parsedIdentity.participant,
        descriptor,
      });
      if (!binding.ok) {
        if (binding.reason === "identity_version_mismatch") {
          add("binding", "identity_version_mismatch", "identity_version_descriptor.id");
        } else {
          add("binding", "identity_domain_mismatch", "participant_record");
        }
      }
    }

    const profileRefResult = extractIdentityProfileRef(descriptor);
    if (!profileRefResult.ok) {
      add("profile_ref", profileRefResult.reason, "identity_version_descriptor.profile_ref");
    } else if (canonicalProfileUrn !== null && canonicalProfileUrn !== profileRefResult.profileHashRef) {
      add(
        "profile_hash",
        "profile_hash_mismatch",
        descriptor.profile_ref !== undefined
          ? "identity_version_descriptor.profile_ref.hash.value"
          : "identity_version_descriptor.declared_protocols",
      );
    }

    // Recompute the descriptor hash server-side through the pinned UIA
    // library; no caller-supplied hash is read or trusted.
    let descriptorHash: string | null = null;
    try {
      const computed = uia.descriptorHash(descriptor);
      if (typeof computed === "string" && DESCRIPTOR_HASH_PATTERN.test(computed)) {
        descriptorHash = computed;
      } else {
        add("descriptor_hash", "identity_descriptor_invalid", "identity_version_descriptor");
      }
    } catch {
      add("descriptor_hash", "identity_descriptor_invalid", "identity_version_descriptor");
    }

    if (input.publicKey !== undefined) {
      if (!descriptorHasActiveEd25519PublicKey(descriptor, input.publicKey, now)) {
        add("public_key", "no_verification_key", "public_key");
      }
    }

    if (input.mode === "registration" && statementRequest !== null && descriptorHash !== null) {
      let payload: Uint8Array | null = null;
      try {
        payload = resolvedRegistrationSigningPayload(statementRequest, descriptorHash);
      } catch {
        add("signature", "signature_invalid", "statement.signature");
      }
      if (payload !== null) {
        const outcome = verifyRegistrationSignature(descriptor, payload, statementRequest.signature, now);
        if (outcome === "no_verification_key") {
          add("signature", "no_verification_key", "identity_version_descriptor.public_credentials");
        } else if (outcome === "signature_invalid") {
          add("signature", "signature_invalid", "statement.signature");
        }
      }
    }
  }

  const checkOrder = new Map<JoinValidateCheck, number>(
    JOIN_VALIDATE_CHECKS.map((check, index) => [check, index]),
  );
  findings.sort((left, right) => (checkOrder.get(left.check) ?? 0) - (checkOrder.get(right.check) ?? 0));

  // Skipped names checks that did not apply: public_key when omitted and
  // signature in lint mode. Fixed order follows the check order.
  const skippedSet = new Set<JoinValidateCheck>();
  if (input.publicKey === undefined) skippedSet.add("public_key");
  if (input.mode === "lint") skippedSet.add("signature");
  const skipped = JOIN_VALIDATE_CHECKS.filter((check) => skippedSet.has(check));

  return {
    mode: input.mode,
    valid: findings.length === 0,
    findings,
    skipped,
  };
}
