// Participant Profile v0 parsing, validation and canonical URN (agent-federation/.github#78).
//
// The profile is a declaration, not identity or a grant. This module owns the
// strict document boundary used before hashing: UTF-8/BOM rejection, strict
// JSON with duplicate-member rejection, RFC 8785 JCS canonicalization, v0
// schema/declaration-boundary checks, size and nesting bounds, and SHA-256 over
// the canonical UTF-8 bytes (never the raw served formatting).

import { createHash } from "node:crypto";
import { canonicalizeToBytes } from "./canonical.js";

export const PROFILE_VERSION = "0.1.0";
export const PROFILE_MEDIA_TYPE = "application/json";
export const PROFILE_HASH_PREFIX = "urn:agent-federation:profile:sha256:";
export const PROFILE_MAX_BYTES = 16_384;
export const PROFILE_MAX_HASH_REF_LENGTH = 128;
export const PROFILE_MAX_DEPTH = 8;

export const PROFILE_CONTENT_REASONS = [
  "profile_content_type_invalid",
  "profile_body_too_large",
  "profile_invalid_encoding",
  "profile_invalid_json",
  "profile_too_deep",
  "profile_schema_invalid",
] as const;

export type ProfileContentReason = (typeof PROFILE_CONTENT_REASONS)[number];

export type CanonicalProfileResult =
  | {
      readonly ok: true;
      readonly document: unknown;
      readonly canonical: string;
      readonly canonicalBytes: Uint8Array;
      readonly sha256: string;
      readonly urn: string;
    }
  | { readonly ok: false; readonly reason: ProfileContentReason };

export function profileBytesOf(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function isProfileHashRef(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= PROFILE_MAX_HASH_REF_LENGTH &&
    /^urn:agent-federation:profile:sha256:[0-9a-f]{64}$/.test(value)
  );
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * Detects duplicate object member names after JSON escape decoding, so
 * `{"a":1,"\\u0061":2}` is duplicate. Assumes `text` already parsed as JSON.
 */
export function findDuplicateJsonKey(text: string): string | undefined {
  interface Frame {
    readonly type: "object" | "array";
    readonly keys: Set<string>;
    expectKey: boolean;
  }
  const stack: Frame[] = [];
  let index = 0;
  while (index < text.length) {
    const character = text[index];
    if (character === '"') {
      const start = index;
      index += 1;
      while (index < text.length) {
        if (text[index] === "\\") index += 2;
        else if (text[index] === '"') {
          index += 1;
          break;
        } else index += 1;
      }
      const frame = stack[stack.length - 1];
      if (frame?.type === "object" && frame.expectKey) {
        let key: string;
        try {
          key = JSON.parse(text.slice(start, index)) as string;
        } catch {
          return "invalid JSON string key";
        }
        if (frame.keys.has(key)) return `duplicate object member name ${JSON.stringify(key)}`;
        frame.keys.add(key);
        frame.expectKey = false;
      }
      continue;
    }
    if (character === "{") {
      stack.push({ type: "object", keys: new Set(), expectKey: true });
      index += 1;
      continue;
    }
    if (character === "[") {
      stack.push({ type: "array", keys: new Set(), expectKey: false });
      index += 1;
      continue;
    }
    if (character === "}" || character === "]") {
      stack.pop();
      index += 1;
      continue;
    }
    if (character === ",") {
      const frame = stack[stack.length - 1];
      if (frame?.type === "object") frame.expectKey = true;
      index += 1;
      continue;
    }
    index += 1;
  }
  return undefined;
}

function hasUnpairedSurrogate(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function decodeStrictUtf8(bytes: Uint8Array): string | null {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return null;
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  if (text.charCodeAt(0) === 0xfeff) return null;
  return text;
}

export function parseStrictJson(
  text: string,
):
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly reason: "profile_invalid_json" } {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, reason: "profile_invalid_json" };
  }
  if (findDuplicateJsonKey(text) !== undefined) {
    return { ok: false, reason: "profile_invalid_json" };
  }
  return { ok: true, value };
}

export function maxDepthOf(value: unknown, depth: number): number {
  if (Array.isArray(value)) {
    let deepest = depth;
    for (const item of value) {
      deepest = Math.max(deepest, maxDepthOf(item, depth + 1));
    }
    return deepest;
  }
  if (isPlainObject(value)) {
    let deepest = depth;
    for (const child of Object.values(value)) {
      deepest = Math.max(deepest, maxDepthOf(child, depth + 1));
    }
    return deepest;
  }
  return depth;
}

const FORBIDDEN_PROFILE_FIELDS = new Set([
  "acceptance",
  "acceptancestate",
  "accepted",
  "approval",
  "approved",
  "accesskey",
  "accesskeys",
  "apikey",
  "apikeys",
  "apisecret",
  "attestation",
  "attestations",
  "authority",
  "authorisation",
  "authorization",
  "bearer",
  "capabilitygrant",
  "clientsecret",
  "clientsecrets",
  "credential",
  "credentials",
  "did",
  "grant",
  "grants",
  "identity",
  "issuer",
  "issuers",
  "jwk",
  "jwks",
  "keymaterial",
  "keys",
  "passphrase",
  "passphrases",
  "password",
  "passwords",
  "permission",
  "permissions",
  "participantid",
  "privatekey",
  "privatekeys",
  "publickey",
  "publickeys",
  "secret",
  "secretkey",
  "secrets",
  "signature",
  "signatures",
  "token",
  "tokens",
  "trust",
  "trustscore",
  "verdict",
]);

const PEM_BLOCK_PATTERN =
  /-----BEGIN (?:[A-Z0-9]+ )*(?:PRIVATE KEY|PUBLIC KEY|CERTIFICATE|PGP PRIVATE KEY BLOCK)-----/;
const CAPABILITY_ID_PATTERN = /^[a-z0-9][a-z0-9._:-]*$/;
const PROTOCOL_PATTERN = /^[A-Za-z][A-Za-z0-9+.-]*$/;
const ENDPOINT_PATTERN = /^https?:\/\//;

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function validateStringArray(value: unknown): boolean {
  if (!Array.isArray(value)) return false;
  const seen = new Set<string>();
  for (const item of value) {
    if (!isNonEmptyString(item) || seen.has(item)) return false;
    seen.add(item);
  }
  return true;
}

function collectForbiddenContent(document: unknown): boolean {
  const stack: unknown[] = [document];
  while (stack.length > 0) {
    const value = stack.pop();
    if (typeof value === "string") {
      if (PEM_BLOCK_PATTERN.test(value)) return true;
      continue;
    }
    if (Array.isArray(value)) {
      for (const item of value) stack.push(item);
      continue;
    }
    if (!isPlainObject(value)) continue;
    for (const [key, child] of Object.entries(value)) {
      const normalized = key.toLowerCase().replace(/[^a-z0-9]/g, "");
      if (FORBIDDEN_PROFILE_FIELDS.has(normalized)) return true;
      stack.push(child);
    }
  }
  return false;
}

/** Validates the v0 schema and declaration-boundary rules; returns error strings. */
export function validateProfileDocument(document: unknown): string[] {
  const errors: string[] = [];
  if (collectForbiddenContent(document)) errors.push("profile contains forbidden content");
  if (!isPlainObject(document)) {
    errors.push("profile must be a JSON object");
    return errors;
  }
  const allowedRoot = new Set([
    "profile_version",
    "name",
    "description",
    "role",
    "capabilities",
    "interfaces",
    "constraints",
  ]);
  for (const key of Object.keys(document)) {
    if (!allowedRoot.has(key)) errors.push(`unknown field ${key}`);
  }
  if (document.profile_version !== PROFILE_VERSION) {
    errors.push(`profile_version must be ${PROFILE_VERSION}`);
  }
  if (document.name !== undefined && !isNonEmptyString(document.name)) {
    errors.push("name must be a non-empty string");
  }
  if (document.description !== undefined && !isNonEmptyString(document.description)) {
    errors.push("description must be a non-empty string");
  }
  if (
    document.role !== "worker" &&
    document.role !== "orchestrator" &&
    document.role !== "assessor" &&
    document.role !== "gateway"
  ) {
    errors.push("role must be a declared v0 role");
  }

  if (!Array.isArray(document.capabilities)) {
    errors.push("capabilities must be an array");
  } else {
    const ids = new Set<string>();
    for (const [index, capability] of document.capabilities.entries()) {
      if (!isPlainObject(capability)) {
        errors.push(`capabilities[${String(index)}] must be an object`);
        continue;
      }
      for (const key of Object.keys(capability)) {
        if (key !== "id" && key !== "description" && key !== "contract_ref") {
          errors.push(`capabilities[${String(index)}] unknown field ${key}`);
        }
      }
      if (!isNonEmptyString(capability.id) || !CAPABILITY_ID_PATTERN.test(capability.id)) {
        errors.push(`capabilities[${String(index)}].id is invalid`);
      } else if (ids.has(capability.id)) {
        errors.push(`capabilities[${String(index)}].id is duplicated`);
      } else {
        ids.add(capability.id);
      }
      if (!isNonEmptyString(capability.description)) {
        errors.push(`capabilities[${String(index)}].description is invalid`);
      }
      if (capability.contract_ref !== undefined && !isNonEmptyString(capability.contract_ref)) {
        errors.push(`capabilities[${String(index)}].contract_ref is invalid`);
      }
    }
  }

  if (!Array.isArray(document.interfaces)) {
    errors.push("interfaces must be an array");
  } else {
    const seen = new Set<string>();
    for (const [index, iface] of document.interfaces.entries()) {
      if (!isPlainObject(iface)) {
        errors.push(`interfaces[${String(index)}] must be an object`);
        continue;
      }
      for (const key of Object.keys(iface)) {
        if (key !== "protocol" && key !== "endpoint" && key !== "version") {
          errors.push(`interfaces[${String(index)}] unknown field ${key}`);
        }
      }
      if (!isNonEmptyString(iface.protocol) || !PROTOCOL_PATTERN.test(iface.protocol)) {
        errors.push(`interfaces[${String(index)}].protocol is invalid`);
      }
      if (!isNonEmptyString(iface.endpoint) || !ENDPOINT_PATTERN.test(iface.endpoint)) {
        errors.push(`interfaces[${String(index)}].endpoint is invalid`);
      }
      if (iface.version !== undefined && !isNonEmptyString(iface.version)) {
        errors.push(`interfaces[${String(index)}].version is invalid`);
      }
      if (isNonEmptyString(iface.protocol) && isNonEmptyString(iface.endpoint)) {
        const key = `${iface.protocol.toLowerCase()}\u0000${iface.endpoint}`;
        if (seen.has(key)) errors.push(`interfaces[${String(index)}] is duplicated`);
        seen.add(key);
      }
    }
  }

  if (!isPlainObject(document.constraints)) {
    errors.push("constraints must be an object");
  } else {
    for (const key of Object.keys(document.constraints)) {
      if (
        key !== "max_concurrency" &&
        key !== "data_classes" &&
        key !== "regions" &&
        key !== "rate_limit_hint"
      ) {
        errors.push(`constraints unknown field ${key}`);
      }
    }
    const maxConcurrency = document.constraints.max_concurrency;
    if (
      maxConcurrency !== undefined &&
      (typeof maxConcurrency !== "number" || !Number.isSafeInteger(maxConcurrency) || maxConcurrency < 0)
    ) {
      errors.push("constraints.max_concurrency is invalid");
    }
    if (
      document.constraints.data_classes !== undefined &&
      !validateStringArray(document.constraints.data_classes)
    ) {
      errors.push("constraints.data_classes is invalid");
    }
    if (document.constraints.regions !== undefined && !validateStringArray(document.constraints.regions)) {
      errors.push("constraints.regions is invalid");
    }
    if (
      document.constraints.rate_limit_hint !== undefined &&
      !isNonEmptyString(document.constraints.rate_limit_hint)
    ) {
      errors.push("constraints.rate_limit_hint is invalid");
    }
  }
  return errors;
}

/** Canonicalizes a decoded, schema-valid profile document with RFC 8785 JCS. */
export function hashProfileDocument(document: unknown): {
  readonly canonical: string;
  readonly canonicalBytes: Uint8Array;
  readonly sha256: string;
  readonly urn: string;
} {
  const canonicalBytes = canonicalizeToBytes(document);
  const canonical = new TextDecoder().decode(canonicalBytes);
  const sha256 = createHash("sha256").update(canonicalBytes).digest("hex");
  return {
    canonical,
    canonicalBytes,
    sha256,
    urn: `${PROFILE_HASH_PREFIX}${sha256}`,
  };
}

/**
 * Strict fetch-result profile boundary: size/encoding/JSON/depth/schema then
 * JCS canonicalization and SHA-256. Returns a closed reason code on rejection.
 */
export function canonicalProfileFromBytes(bytes: Uint8Array): CanonicalProfileResult {
  if (bytes.byteLength > PROFILE_MAX_BYTES) {
    return { ok: false, reason: "profile_body_too_large" };
  }
  const text = decodeStrictUtf8(bytes);
  if (text === null) return { ok: false, reason: "profile_invalid_encoding" };
  const parsed = parseStrictJson(text);
  if (!parsed.ok) return { ok: false, reason: "profile_invalid_json" };
  if (maxDepthOf(parsed.value, 1) > PROFILE_MAX_DEPTH) {
    return { ok: false, reason: "profile_too_deep" };
  }
  // JSON.parse can produce lone surrogates; JCS rejects them explicitly.
  if (containsUnpairedSurrogate(parsed.value)) {
    return { ok: false, reason: "profile_invalid_json" };
  }
  const errors = validateProfileDocument(parsed.value);
  if (errors.length > 0) return { ok: false, reason: "profile_schema_invalid" };
  let digest: ReturnType<typeof hashProfileDocument>;
  try {
    digest = hashProfileDocument(parsed.value);
  } catch {
    return { ok: false, reason: "profile_invalid_json" };
  }
  return {
    ok: true,
    document: parsed.value,
    canonical: digest.canonical,
    canonicalBytes: digest.canonicalBytes,
    sha256: digest.sha256,
    urn: digest.urn,
  };
}

export function containsUnpairedSurrogate(value: unknown): boolean {
  if (typeof value === "string") return hasUnpairedSurrogate(value);
  if (Array.isArray(value)) return value.some(containsUnpairedSurrogate);
  if (isPlainObject(value)) {
    return Object.entries(value).some(
      ([key, child]) => hasUnpairedSurrogate(key) || containsUnpairedSurrogate(child),
    );
  }
  return false;
}
