// Online participant join register path (Issue #108, Slice S2).
//
// `join register` reuses the offline S1 generator's outputs (identity.json,
// profile.json and the participant ed25519 private key), fetches a challenge
// from GET <gateway>/federation/challenge, signs the canonical v2 registration
// statement with the participant key, and POSTs the documented five-field body
// to POST <gateway>/federation/register.
//
// Reuse is deliberate: descriptor hashing and record validation come from the
// pinned UIA library, JCS canonicalization and the v2 signing payload come from
// src/canonical.ts and src/admission.ts, profile/identity/key parsing reuses
// src/participantProfile.ts, src/identityPublication.ts and src/joinInit.ts,
// and every refusal code comes from the existing admission refusal vocabulary.
//
// Boundary: participant-side only. No operator token, no gateway signing key,
// no authority claim, and no request or log leaves the two documented endpoints.
// The participant's private key is read/used locally for the signature only and
// is never printed, logged or sent.

import { createPrivateKey, sign as cryptoSign, randomBytes } from "node:crypto";
import type { UiaModule } from "./adapters/uiaAdapter.js";
import {
  ADMISSION_REFUSAL_REASONS,
  type AdmissionAcceptanceRecord,
  type AdmissionRefusalReason,
  admissionRefusalMessage,
  type ResolvedRegistrationRequest,
  resolvedRegistrationSigningPayload,
} from "./admission.js";
import { deriveIdentityPublicationUrl } from "./federationFetch.js";
import {
  checkIdentityBinding,
  extractIdentityProfileRef,
  parseIdentityPublication,
} from "./identityPublication.js";
import { parseEd25519KeyMaterial } from "./joinInit.js";
import {
  canonicalProfileFromBytes,
  containsUnpairedSurrogate,
  decodeStrictUtf8,
  maxDepthOf,
  parseStrictJson,
} from "./participantProfile.js";

export const JOIN_REGISTER_CHALLENGE_PATH = "/federation/challenge";
export const JOIN_REGISTER_PATH = "/federation/register";
export const JOIN_REGISTER_TIMEOUT_MS = 5_000;
export const JOIN_REGISTER_MAX_RESPONSE_BYTES = 64 * 1024;
export const JOIN_REGISTER_MAX_ATTEMPTS = 2;
export const JOIN_REGISTER_RETRY_DELAY_MS = 50;
export const JOIN_REGISTER_MAX_IDEMPOTENCY_KEY_LENGTH = 128;

/** The UIA operations used by S2; the pinned library remains the boundary. */
export type JoinRegisterUia = Pick<
  UiaModule,
  | "validateParticipantRecord"
  | "validateIdentityVersionDescriptor"
  | "descriptorHash"
  | "createLocalAcceptanceRecord"
>;

export interface JoinRegisterRefusal {
  readonly ok: false;
  readonly reason: AdmissionRefusalReason;
  readonly message: string;
}

/**
 * Builds a refusal with a caller-supplied fixed static message. The `reason`
 * is always an existing admission refusal code; no new vocabulary is invented.
 */
export function joinRegisterRefusal(reason: AdmissionRefusalReason, message?: string): JoinRegisterRefusal {
  return { ok: false, reason, message: message ?? admissionRefusalMessage(reason) };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value) as unknown;
  return prototype === Object.prototype || prototype === null;
}

export interface JoinRegisterLocalInput {
  /** Bare DNS home_domain, e.g. `agent.example.com`; normalized lowercase. */
  readonly homeDomain: string;
  /** Bytes of the participant-hosted identity.json publication. */
  readonly identityBytes: Uint8Array;
  /** Bytes of the participant-hosted profile.json document. */
  readonly profileBytes: Uint8Array;
  /** Ed25519 private key material accepted by parseEd25519KeyMaterial. */
  readonly key: string | Uint8Array;
  /** Evaluation instant in epoch milliseconds; defaults to Date.now(). */
  readonly now?: number;
}

export interface PreparedJoinRegistration {
  readonly homeDomain: string;
  readonly participantId: string;
  readonly identityVersionId: string;
  /** UIA §7.1/§7.3 descriptor hash over the validated descriptor. */
  readonly descriptorHash: string;
  readonly profileHashRef: string;
  readonly publicKeyCanonical: string;
  /** Local PKCS#8 PEM private key; never leaves the process or gets printed. */
  readonly privateKeyPem: string;
  readonly descriptor: Record<string, unknown>;
}

export type PreparedJoinRegistrationResult =
  | { readonly ok: true; readonly value: PreparedJoinRegistration }
  | JoinRegisterRefusal;

function credentialMatches(
  descriptor: Record<string, unknown>,
  publicKeyCanonical: string,
  now: number,
): boolean {
  const credentials = Array.isArray(descriptor.public_credentials) ? descriptor.public_credentials : [];
  for (const raw of credentials) {
    if (!isPlainObject(raw)) continue;
    if (typeof raw.algorithm_family !== "string" || raw.algorithm_family.toLowerCase() !== "ed25519") {
      continue;
    }
    const usage = Array.isArray(raw.usage) ? raw.usage : [];
    if (!usage.includes("AUTHENTICATION") && !usage.includes("SIGNING")) continue;
    const notBefore = raw.not_before;
    const notAfter = raw.not_after;
    if (typeof notBefore !== "number" || notBefore > now) continue;
    if (notAfter !== undefined && (typeof notAfter !== "number" || now > notAfter)) continue;
    if (typeof raw.public_key_canonical !== "string") continue;
    // Mirror the verifier's public-key boundary: only SPKI public PEM or raw
    // encodings are credentials; a private PEM is never a public credential.
    if (
      raw.public_key_canonical.startsWith("-----BEGIN ") &&
      !raw.public_key_canonical.startsWith("-----BEGIN PUBLIC KEY-----")
    ) {
      continue;
    }
    const parsed = parseEd25519KeyMaterial(raw.public_key_canonical);
    if (parsed.ok && parsed.value.publicKeyCanonical === publicKeyCanonical) return true;
  }
  return false;
}

/**
 * Validates the local S1 outputs and key before any network I/O. The profile
 * hash, binding rule, descriptor hash and credential checks mirror the gateway's
 * resolved v2 verifier, using the same parser and pinned UIA library.
 */
export function prepareJoinRegistration(
  input: JoinRegisterLocalInput,
  uia: Pick<UiaModule, "validateParticipantRecord" | "validateIdentityVersionDescriptor" | "descriptorHash">,
): PreparedJoinRegistrationResult {
  const now = input.now ?? Date.now();
  if (!Number.isFinite(now) || !Number.isSafeInteger(now)) {
    return joinRegisterRefusal("invalid_request", "The join register timestamp is invalid.");
  }
  const identityUrl = deriveIdentityPublicationUrl(input.homeDomain);
  if (!identityUrl.ok) return joinRegisterRefusal("identity_url_invalid");
  const homeDomain = identityUrl.hostname;

  const publication = parseIdentityPublication(input.identityBytes, uia);
  if (!publication.ok) return joinRegisterRefusal(publication.reason);

  const participantId = `participant:${homeDomain}`;
  const identityVersionId = publication.descriptor.id;
  if (typeof identityVersionId !== "string" || identityVersionId.length === 0) {
    return joinRegisterRefusal("identity_descriptor_invalid");
  }
  const binding = checkIdentityBinding({
    homeDomain,
    participantId,
    identityVersionId,
    participant: publication.participant,
    descriptor: publication.descriptor,
  });
  if (!binding.ok) return joinRegisterRefusal(binding.reason);

  const profileRef = extractIdentityProfileRef(publication.descriptor);
  if (!profileRef.ok) return joinRegisterRefusal(profileRef.reason);
  const canonicalProfile = canonicalProfileFromBytes(input.profileBytes);
  if (!canonicalProfile.ok) return joinRegisterRefusal(canonicalProfile.reason);
  if (canonicalProfile.urn !== profileRef.profileHashRef) {
    return joinRegisterRefusal("profile_hash_mismatch");
  }

  const keyResult = parseEd25519KeyMaterial(input.key);
  if (!keyResult.ok) {
    return joinRegisterRefusal("no_verification_key", "No usable ed25519 key was provided.");
  }
  if (keyResult.value.privateKeyPem === undefined) {
    return joinRegisterRefusal(
      "no_verification_key",
      "The register command requires an ed25519 private key; a public key cannot sign.",
    );
  }
  const { publicKeyCanonical, privateKeyPem } = keyResult.value;
  if (!credentialMatches(publication.descriptor, publicKeyCanonical, now)) {
    return joinRegisterRefusal(
      "no_verification_key",
      "The provided ed25519 key does not match a valid credential in the identity descriptor.",
    );
  }

  return {
    ok: true,
    value: {
      homeDomain,
      participantId,
      identityVersionId,
      descriptorHash: publication.descriptorHash,
      profileHashRef: profileRef.profileHashRef,
      publicKeyCanonical,
      privateKeyPem,
      descriptor: publication.descriptor,
    },
  };
}

/** Signs the canonical v2 statement (RFC 8785 JCS via src/canonical.ts). */
export function signJoinRegistrationStatement(
  privateKeyPem: string,
  request: Omit<ResolvedRegistrationRequest, "signature">,
  descriptorHash: string,
): string {
  const payload = resolvedRegistrationSigningPayload({ ...request, signature: "" }, descriptorHash);
  const privateKey = createPrivateKey(privateKeyPem);
  return cryptoSign(null, Buffer.from(payload), privateKey).toString("base64url");
}

export interface NormalizedJoinGateway {
  readonly origin: string;
  readonly challengeUrl: string;
  readonly registerUrl: string;
}

export type NormalizeJoinGatewayResult =
  | { readonly ok: true; readonly value: NormalizedJoinGateway }
  | JoinRegisterRefusal;

/**
 * Accepts a bare gateway origin (http or https, no credentials, path, query or
 * fragment) so the client can only form the two fixed federation URLs.
 */
export function normalizeJoinGatewayUrl(value: string): NormalizeJoinGatewayResult {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return joinRegisterRefusal("invalid_request", "The gateway URL is invalid.");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return joinRegisterRefusal("invalid_request", "The gateway URL must use http or https.");
  }
  if (url.username !== "" || url.password !== "") {
    return joinRegisterRefusal("invalid_request", "The gateway URL must not contain credentials.");
  }
  if (url.search !== "" || url.hash !== "") {
    return joinRegisterRefusal("invalid_request", "The gateway URL must not contain a query or fragment.");
  }
  if (url.pathname !== "/") {
    return joinRegisterRefusal("invalid_request", "The gateway URL must be an origin with no path.");
  }
  const origin = url.origin;
  return {
    ok: true,
    value: {
      origin,
      challengeUrl: `${origin}${JOIN_REGISTER_CHALLENGE_PATH}`,
      registerUrl: `${origin}${JOIN_REGISTER_PATH}`,
    },
  };
}

export type JoinRegisterFetch = (input: string, init: RequestInit) => Promise<Response>;

export interface JoinRegisterOptions {
  /** Gateway origin, e.g. `https://gateway.zae.life` or a local fake gateway. */
  readonly gatewayUrl: string;
  readonly homeDomain: string;
  readonly identityBytes: Uint8Array;
  readonly profileBytes: Uint8Array;
  readonly key: string | Uint8Array;
  /** Optional caller retry key; defaults to 32 random bytes base64url. */
  readonly idempotencyKey?: string;
  readonly uia: JoinRegisterUia;
  /** Test seam; defaults to global fetch. */
  readonly fetchImpl?: JoinRegisterFetch;
  /** Clock used for credential validity and challenge expiry; defaults to Date.now. */
  readonly now?: () => number;
  /** Test seam for bounded retry backoff. */
  readonly sleep?: (milliseconds: number) => Promise<void>;
  readonly timeoutMs?: number;
  readonly maxAttempts?: number;
  readonly retryDelayMs?: number;
}

export interface JoinRegisterSuccess {
  readonly ok: true;
  readonly gateway: string;
  readonly homeDomain: string;
  readonly participantId: string;
  readonly identityVersionId: string;
  readonly descriptorHash: string;
  readonly record: AdmissionAcceptanceRecord;
}

export type JoinRegisterOutcome = JoinRegisterSuccess | JoinRegisterRefusal;

function normalizeAttempts(value: number | undefined): number {
  if (value === undefined || !Number.isFinite(value)) return JOIN_REGISTER_MAX_ATTEMPTS;
  return Math.max(1, Math.min(3, Math.floor(value)));
}

function normalizeTimeout(value: number | undefined): number {
  if (value === undefined || !Number.isFinite(value)) return JOIN_REGISTER_TIMEOUT_MS;
  return Math.max(1, Math.min(60_000, Math.floor(value)));
}

function normalizeRetryDelay(value: number | undefined): number {
  if (value === undefined || !Number.isFinite(value)) return JOIN_REGISTER_RETRY_DELAY_MS;
  return Math.max(0, Math.min(5_000, Math.floor(value)));
}

function resolveIdempotencyKey(
  value: string | undefined,
): { readonly ok: true; readonly key: string } | JoinRegisterRefusal {
  if (value === undefined) {
    return { ok: true, key: randomBytes(32).toString("base64url") };
  }
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.trim().length === 0 ||
    value.length > JOIN_REGISTER_MAX_IDEMPOTENCY_KEY_LENGTH
  ) {
    return joinRegisterRefusal("invalid_request", "The idempotency key is invalid.");
  }
  return { ok: true, key: value };
}

interface FetchResult {
  readonly ok: true;
  readonly status: number;
  readonly mediaType: string;
  readonly text: string;
}

type FetchFailure = { readonly ok: false; readonly kind: "transport" | "timeout" | "invalid" };

async function readBoundedText(response: Response, maxBytes: number): Promise<string | null> {
  const body = response.body;
  if (body === null) return "";
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value === undefined) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // The bounded refusal is what matters; a failed cancel is not surfaced.
        }
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Lock already released or stream errored.
    }
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return decodeStrictUtf8(bytes);
}

async function boundedFetch(
  fetchImpl: JoinRegisterFetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<FetchResult | FetchFailure> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, {
      ...init,
      signal: controller.signal,
      // Never follow a redirect: the client may contact only the two documented
      // fixed endpoints on the configured gateway origin.
      redirect: "manual",
    });
    const rawContentType = response.headers.get("content-type");
    const mediaType = (rawContentType ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
    const text = await readBoundedText(response, JOIN_REGISTER_MAX_RESPONSE_BYTES);
    if (text === null) return { ok: false, kind: "invalid" };
    return { ok: true, status: response.status, mediaType, text };
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    return { ok: false, kind: name === "AbortError" || name === "TimeoutError" ? "timeout" : "transport" };
  } finally {
    clearTimeout(timer);
  }
}

function parseChallengeBody(
  text: string,
  now: number,
): { readonly ok: true; readonly nonce: string } | JoinRegisterRefusal {
  const parsed = parseStrictJson(text);
  if (!parsed.ok || !isPlainObject(parsed.value)) {
    return joinRegisterRefusal("invalid_request", "The gateway challenge response is invalid.");
  }
  if (containsUnpairedSurrogate(parsed.value) || maxDepthOf(parsed.value, 1) > 4) {
    return joinRegisterRefusal("invalid_request", "The gateway challenge response is invalid.");
  }
  const keys = Object.keys(parsed.value);
  if (keys.length !== 2 || !keys.includes("nonce") || !keys.includes("expiresAt")) {
    return joinRegisterRefusal("invalid_request", "The gateway challenge response is invalid.");
  }
  const { nonce, expiresAt } = parsed.value;
  if (
    typeof nonce !== "string" ||
    nonce.length === 0 ||
    nonce.length > 128 ||
    /\s/.test(nonce) ||
    containsUnpairedSurrogate(nonce)
  ) {
    return joinRegisterRefusal("invalid_request", "The gateway challenge response is invalid.");
  }
  if (typeof expiresAt !== "number" || !Number.isFinite(expiresAt)) {
    return joinRegisterRefusal("invalid_request", "The gateway challenge response is invalid.");
  }
  if (expiresAt <= now) return joinRegisterRefusal("nonce_expired");
  return { ok: true, nonce };
}

function isAdmissionRefusalReason(value: string): value is AdmissionRefusalReason {
  return (ADMISSION_REFUSAL_REASONS as readonly string[]).includes(value);
}

function parseGatewayRefusal(text: string): JoinRegisterRefusal | null {
  const parsed = parseStrictJson(text);
  if (!parsed.ok || !isPlainObject(parsed.value)) return null;
  if (containsUnpairedSurrogate(parsed.value) || maxDepthOf(parsed.value, 1) > 6) return null;
  const error = parsed.value.error;
  if (!isPlainObject(error)) return null;
  const code = error.code;
  if (typeof code !== "string") return null;
  if (code === "invalid_json") {
    return joinRegisterRefusal("invalid_request", "The gateway rejected the registration request body.");
  }
  if (code === "request_too_large") {
    return joinRegisterRefusal(
      "invalid_request",
      "The gateway rejected the registration request as too large.",
    );
  }
  if (!isAdmissionRefusalReason(code)) return null;
  const reasons = error.reasons;
  if (reasons !== undefined) {
    if (
      !Array.isArray(reasons) ||
      reasons.length === 0 ||
      !reasons.every((item) => typeof item === "string" && isAdmissionRefusalReason(item))
    ) {
      return null;
    }
  }
  // Never echo the gateway-supplied message: use the documented static text so
  // no internal detail can reach the participant's terminal.
  return joinRegisterRefusal(code, admissionRefusalMessage(code));
}

function parseAcceptanceRecord(
  text: string,
  expectedSubjectVersionId: string,
  uia: JoinRegisterUia,
): { readonly ok: true; readonly record: AdmissionAcceptanceRecord } | JoinRegisterRefusal {
  const invalid = (): JoinRegisterRefusal =>
    joinRegisterRefusal("invalid_request", "The gateway registration response is invalid.");
  const parsed = parseStrictJson(text);
  if (!parsed.ok || !isPlainObject(parsed.value)) return invalid();
  if (containsUnpairedSurrogate(parsed.value) || maxDepthOf(parsed.value, 1) > 4) return invalid();
  const validated = uia.createLocalAcceptanceRecord(parsed.value);
  if (!validated.ok || !isPlainObject(validated.value)) return invalid();
  const raw = validated.value;
  if (raw.decision !== "ACCEPTED" || raw.subject_version_id !== expectedSubjectVersionId) {
    return invalid();
  }
  const grounding = Array.isArray(raw.grounding_assessments) ? raw.grounding_assessments : [];
  const record: AdmissionAcceptanceRecord = {
    acceptance_id: raw.acceptance_id as string,
    subject_version_id: raw.subject_version_id as string,
    accepting_domain: raw.accepting_domain as string,
    context_scope: raw.context_scope as string,
    grounding_assessments: grounding.map((item) => item as string),
    decision: "ACCEPTED",
    policy_rule_ref: raw.policy_rule_ref as string,
    decided_by_principal: raw.decided_by_principal as string,
    decided_at: raw.decided_at as number,
  };
  return { ok: true, record };
}

async function obtainChallenge(
  fetchImpl: JoinRegisterFetch,
  challengeUrl: string,
  clock: () => number,
  maxAttempts: number,
  timeoutMs: number,
  retryDelayMs: number,
  sleep: (milliseconds: number) => Promise<void>,
): Promise<{ readonly ok: true; readonly nonce: string } | JoinRegisterRefusal> {
  let lastRefusal = joinRegisterRefusal("internal_error", "The gateway challenge could not be obtained.");
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const response = await boundedFetch(
      fetchImpl,
      challengeUrl,
      { method: "GET", headers: { accept: "application/json" } },
      timeoutMs,
    );
    if (!response.ok) {
      if (response.kind === "invalid") {
        return joinRegisterRefusal("invalid_request", "The gateway challenge response is invalid.");
      }
      lastRefusal = joinRegisterRefusal("internal_error", "The gateway challenge could not be obtained.");
    } else if (response.status !== 200) {
      const parsedRefusal = parseGatewayRefusal(response.text);
      if (parsedRefusal !== null) return parsedRefusal;
      if (response.status < 500) {
        return joinRegisterRefusal("invalid_request", "The gateway challenge response is invalid.");
      }
      lastRefusal = joinRegisterRefusal("internal_error", "The gateway challenge could not be obtained.");
    } else if (response.mediaType !== "application/json") {
      return joinRegisterRefusal("invalid_request", "The gateway challenge response is invalid.");
    } else {
      const parsed = parseChallengeBody(response.text, clock());
      if (parsed.ok) return parsed;
      if (parsed.reason !== "nonce_expired" || attempt >= maxAttempts) return parsed;
      lastRefusal = parsed;
    }
    if (attempt < maxAttempts) await sleep(retryDelayMs);
  }
  return lastRefusal;
}

async function submitRegistration(
  fetchImpl: JoinRegisterFetch,
  registerUrl: string,
  body: ResolvedRegistrationRequest,
  expectedSubjectVersionId: string,
  uia: JoinRegisterUia,
  maxAttempts: number,
  timeoutMs: number,
  retryDelayMs: number,
  sleep: (milliseconds: number) => Promise<void>,
): Promise<{ readonly ok: true; readonly record: AdmissionAcceptanceRecord } | JoinRegisterRefusal> {
  const requestBody = JSON.stringify(body);
  let lastRefusal = joinRegisterRefusal("internal_error", "The gateway registration request failed.");
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const response = await boundedFetch(
      fetchImpl,
      registerUrl,
      {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: requestBody,
      },
      timeoutMs,
    );
    if (!response.ok) {
      if (response.kind === "invalid") {
        return joinRegisterRefusal("invalid_request", "The gateway registration response is invalid.");
      }
      lastRefusal = joinRegisterRefusal("internal_error", "The gateway registration request failed.");
    } else if (response.status === 200) {
      if (response.mediaType !== "application/json") {
        return joinRegisterRefusal("invalid_request", "The gateway registration response is invalid.");
      }
      return parseAcceptanceRecord(response.text, expectedSubjectVersionId, uia);
    } else {
      const parsedRefusal = parseGatewayRefusal(response.text);
      if (parsedRefusal !== null) return parsedRefusal;
      if (response.status < 500) {
        return joinRegisterRefusal("invalid_request", "The gateway registration response is invalid.");
      }
      lastRefusal = joinRegisterRefusal("internal_error", "The gateway registration request failed.");
    }
    if (attempt < maxAttempts) await sleep(retryDelayMs);
  }
  return lastRefusal;
}

/**
 * Runs one resolved v2 registration attempt:
 *
 * 1. validate the local identity/profile/key outputs (no network yet);
 * 2. GET the challenge from the configured gateway, bounded and non-redirecting;
 * 3. sign the RFC 8785 JCS v2 statement with the descriptor's UIA hash;
 * 4. POST the exact five-field body; transient transport failures and 5xx
 *    responses without a valid refusal retry the same body (same nonce,
 *    idempotencyKey and signature), so a lost response can return the
 *    already-committed record without creating a second one;
 * 5. return the validated UIA §9.1 LocalAcceptanceRecord or a static refusal.
 */
export async function registerJoin(options: JoinRegisterOptions): Promise<JoinRegisterOutcome> {
  const clock = options.now ?? Date.now;
  const gateway = normalizeJoinGatewayUrl(options.gatewayUrl);
  if (!gateway.ok) return gateway;

  const prepared = prepareJoinRegistration(
    {
      homeDomain: options.homeDomain,
      identityBytes: options.identityBytes,
      profileBytes: options.profileBytes,
      key: options.key,
      now: clock(),
    },
    options.uia,
  );
  if (!prepared.ok) return prepared;

  const idempotency = resolveIdempotencyKey(options.idempotencyKey);
  if (!idempotency.ok) return idempotency;

  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = normalizeTimeout(options.timeoutMs);
  const maxAttempts = normalizeAttempts(options.maxAttempts);
  const retryDelayMs = normalizeRetryDelay(options.retryDelayMs);
  const sleep =
    options.sleep ??
    ((milliseconds: number) => new Promise<void>((resolve) => setTimeout(resolve, milliseconds)));

  const challenge = await obtainChallenge(
    fetchImpl,
    gateway.value.challengeUrl,
    clock,
    maxAttempts,
    timeoutMs,
    retryDelayMs,
    sleep,
  );
  if (!challenge.ok) return challenge;

  const unsignedRequest = {
    participant_id: prepared.value.participantId,
    identity_version_id: prepared.value.identityVersionId,
    nonce: challenge.nonce,
    idempotencyKey: idempotency.key,
  };
  let signature: string;
  try {
    signature = signJoinRegistrationStatement(
      prepared.value.privateKeyPem,
      unsignedRequest,
      prepared.value.descriptorHash,
    );
  } catch {
    return joinRegisterRefusal(
      "no_verification_key",
      "The registration statement could not be signed with the provided key.",
    );
  }
  const request: ResolvedRegistrationRequest = { ...unsignedRequest, signature };

  const submitted = await submitRegistration(
    fetchImpl,
    gateway.value.registerUrl,
    request,
    prepared.value.identityVersionId,
    options.uia,
    maxAttempts,
    timeoutMs,
    retryDelayMs,
    sleep,
  );
  if (!submitted.ok) return submitted;

  return {
    ok: true,
    gateway: gateway.value.origin,
    homeDomain: prepared.value.homeDomain,
    participantId: prepared.value.participantId,
    identityVersionId: prepared.value.identityVersionId,
    descriptorHash: prepared.value.descriptorHash,
    record: submitted.record,
  };
}
