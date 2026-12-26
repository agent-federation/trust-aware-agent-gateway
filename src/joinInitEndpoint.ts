// Hosted `POST /join/init` builder boundary (Issue #148, slice 3 of #144).
//
// Public inputs only: a bare home domain, an ed25519 public key and an explicit
// Participant Profile v0 object. The route parses the *public* key first and
// then calls the same pinned `buildJoinInit` library the offline CLI uses; no
// private key branch is reachable from this module, and no response field can
// carry `privateKeyPem` or `privateRaw`.
//
// The response returns the exact canonical UTF-8 texts (`identity_json`,
// `profile_json`) that the participant publishes byte-for-byte. Server time
// sets `registered_at`/`published_at`/`not_before`, so repeated calls need not
// be byte-identical. No fetch, no store access, no publication and no key
// custody live here.

import type { UiaModule } from "./adapters/uiaAdapter.js";
import {
  buildJoinInit,
  JOIN_INIT_REFUSAL_TEXT,
  type JoinInitRefusal,
  type JoinProfileReference,
  joinInitRefusal,
  parsePublicEd25519KeyMaterial,
} from "./joinInit.js";
import { parseJoinRequestBody } from "./joinRequestBody.js";

export const JOIN_INIT_PATH = "/join/init";
/** Hard cap on one POST /join/init body (same 64 KiB bound as admission). */
export const JOIN_INIT_MAX_BODY_BYTES = 64 * 1024;

const REQUEST_FIELDS = new Set(["domain", "public_key", "profile"]);

export interface JoinInitRequest {
  readonly domain: string;
  readonly publicKey: string;
  readonly profile: Record<string, unknown>;
}

export type JoinInitRequestBodyParse =
  | { readonly ok: true; readonly value: JoinInitRequest }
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

function requestShapeError(message: string): JoinInitRequestBodyParse {
  return { ok: false, error: "invalid_request", message };
}

/** Strict request-envelope validation: exactly domain, public_key and profile. */
export function parseJoinInitRequest(raw: unknown): JoinInitRequestBodyParse {
  if (!isPlainObject(raw)) return requestShapeError("The join init request must be a JSON object.");
  for (const key of Object.keys(raw)) {
    if (!REQUEST_FIELDS.has(key)) {
      return requestShapeError("The join init request contains an unknown field.");
    }
  }
  if (typeof raw.domain !== "string") return requestShapeError('"domain" must be a string.');
  if (typeof raw.public_key !== "string") return requestShapeError('"public_key" must be a string.');
  if (!isPlainObject(raw.profile)) return requestShapeError('"profile" must be a JSON object.');
  return {
    ok: true,
    value: {
      domain: raw.domain,
      publicKey: raw.public_key,
      profile: raw.profile,
    },
  };
}

/**
 * Strict body boundary: UTF-8 without BOM, duplicate-free JSON without lone
 * surrogates, then the closed request shape above.
 */
export function parseJoinInitBody(bytes: Uint8Array): JoinInitRequestBodyParse {
  const parsed = parseJoinRequestBody(bytes);
  if (!parsed.ok) return parsed;
  return parseJoinInitRequest(parsed.value);
}

export interface JoinInitResponse {
  readonly ok: true;
  readonly domain: string;
  readonly participant_id: string;
  readonly identity_version_id: string;
  readonly identity_json: string;
  readonly profile_json: string;
  readonly profile_sha256: string;
  readonly profile_ref: JoinProfileReference;
  readonly descriptor_hash: string;
}

export type JoinInitBuildOutcome = { readonly ok: true; readonly value: JoinInitResponse } | JoinInitRefusal;

export interface JoinInitBuildOptions {
  /** Server instant in epoch milliseconds; defaults to Date.now(). */
  readonly now?: number;
}

function exactUtf8(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Builds one hosted init response. The public key is parsed strictly before the
 * profile is touched and only its canonical public value is handed to
 * `buildJoinInit`; private key material is refused and never forwarded.
 */
export function buildJoinInitResponse(
  request: JoinInitRequest,
  uia: Pick<UiaModule, "validateParticipantRecord" | "validateIdentityVersionDescriptor" | "descriptorHash">,
  options: JoinInitBuildOptions = {},
): JoinInitBuildOutcome {
  const publicKeyResult = parsePublicEd25519KeyMaterial(request.publicKey);
  if (!publicKeyResult.ok) return publicKeyResult;

  const profileText = JSON.stringify(request.profile);
  if (profileText === undefined) return joinInitRefusal("internal_error");

  const built = buildJoinInit(
    {
      homeDomain: request.domain,
      profileBytes: new TextEncoder().encode(profileText),
      key: publicKeyResult.value.publicKeyCanonical,
      ...(options.now === undefined ? {} : { now: options.now }),
    },
    uia,
  );
  if (!built.ok) return joinInitRefusal(built.reason, JOIN_INIT_REFUSAL_TEXT[built.reason]);

  const identityJson = exactUtf8(built.identityBytes);
  const profileJson = exactUtf8(built.canonicalProfileBytes);
  if (identityJson === null || profileJson === null) return joinInitRefusal("internal_error");

  return {
    ok: true,
    value: {
      ok: true,
      domain: built.homeDomain,
      participant_id: built.participantId,
      identity_version_id: built.identityVersionId,
      identity_json: identityJson,
      profile_json: profileJson,
      profile_sha256: built.profileSha256,
      profile_ref: {
        media_type: built.profileRef.media_type,
        canonicalization: built.profileRef.canonicalization,
        hash: {
          algorithm: built.profileRef.hash.algorithm,
          value: built.profileRef.hash.value,
        },
      },
      descriptor_hash: built.descriptorHash,
    },
  };
}
