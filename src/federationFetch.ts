// Safe participant-profile retrieval for the admission registry (Issue #87).
//
// The profile is an OPAQUE content-addressed document in this slice: the
// gateway resolves the fixed .well-known path from the participant's home
// domain, rejects anything that could reach a local/metadata target, and
// verifies the fetched bytes hash to the declared reference. It does NOT
// validate the profile schema (that is .github#78).
//
// Fetch safety (all fail closed, each with its own reason code):
// - HTTPS only; the URL is derived from the validated home_domain and fixed
//   path (a URL that is not that URL is refused before any I/O);
// - DNS is resolved first and EVERY resolved address is checked; private,
//   loopback, link-local, multicast, reserved and metadata addresses are
//   rejected;
// - the connection is pinned to one validated address while TLS still verifies
//   the certificate for the original hostname (SNI + Host);
// - redirects are refused (3xx never followed);
// - response size and total time are bounded.

import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";

export const PROFILE_PATH = "/.well-known/agent-federation/profile.json";
export const PROFILE_MAX_BYTES = 64 * 1024;
export const PROFILE_TIMEOUT_MS = 5_000;
export const PROFILE_HASH_PREFIX = "urn:agent-federation:profile:sha256:";
export const MAX_PROFILE_HASH_REF_LENGTH = 128;

export const PROFILE_FETCH_REASONS = [
  "profile_url_not_home_domain",
  "profile_scheme_not_https",
  "profile_redirect",
  "profile_private_address",
  "profile_metadata_address",
  "profile_body_too_large",
  "profile_timeout",
  "profile_fetch_failed",
] as const;

export type ProfileFetchReason = (typeof PROFILE_FETCH_REASONS)[number];

export type ProfileFetchFailure = { readonly ok: false; readonly reason: ProfileFetchReason };

export type ProfileFetchResult =
  | {
      readonly ok: true;
      readonly url: string;
      readonly bytes: Uint8Array;
    }
  | ProfileFetchFailure;

export interface ResolvedAddress {
  readonly address: string;
  readonly family?: number;
}

export interface PinnedRequestParams {
  readonly url: URL;
  readonly address: string;
  readonly family: number;
  readonly timeoutMs: number;
  readonly maxBytes: number;
}

export type PinnedTransportResult =
  | { readonly ok: true; readonly status: number; readonly body: Uint8Array }
  | { readonly ok: false; readonly reason: ProfileFetchReason };

export type PinnedRequest = (params: PinnedRequestParams) => Promise<PinnedTransportResult>;

export type ProfileResolver = (hostname: string) => Promise<readonly ResolvedAddress[]>;

export interface ProfileFetchOptions {
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly now?: () => number;
  readonly resolve?: ProfileResolver;
  readonly request?: PinnedRequest;
}

const HOME_DOMAIN_PATTERN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

class ProfileTimeoutError extends Error {
  constructor() {
    super("profile fetch exceeded its time budget");
    this.name = "ProfileTimeoutError";
  }
}

/** Derives the one allowed profile URL from a participant's home_domain. */
export function deriveProfileUrl(
  homeDomain: string,
): { readonly ok: true; readonly url: URL; readonly hostname: string } | ProfileFetchFailure {
  if (typeof homeDomain !== "string" || homeDomain.trim() !== homeDomain || homeDomain.length === 0) {
    return { ok: false, reason: "profile_url_not_home_domain" };
  }
  const hostname = homeDomain.toLowerCase();
  if (!HOME_DOMAIN_PATTERN.test(hostname)) {
    return { ok: false, reason: "profile_url_not_home_domain" };
  }
  let url: URL;
  try {
    url = new URL(`https://${hostname}${PROFILE_PATH}`);
  } catch {
    return { ok: false, reason: "profile_url_not_home_domain" };
  }
  return { ok: true, url, hostname };
}

/**
 * Validates a candidate URL against the participant's home_domain and the
 * fixed profile path. Anything outside that single derived URL is refused
 * before any resolution or connection happens.
 */
export function validateProfileUrl(candidate: string | URL, homeDomain: string): ProfileFetchFailure | null {
  let url: URL;
  try {
    url = candidate instanceof URL ? candidate : new URL(candidate);
  } catch {
    return { ok: false, reason: "profile_url_not_home_domain" };
  }
  if (url.protocol !== "https:") {
    return { ok: false, reason: "profile_scheme_not_https" };
  }
  const derived = deriveProfileUrl(homeDomain);
  if (!derived.ok) return derived;
  if (
    url.username !== "" ||
    url.password !== "" ||
    url.hostname.toLowerCase() !== derived.hostname ||
    url.port !== "" ||
    url.pathname !== PROFILE_PATH ||
    url.search !== "" ||
    url.hash !== ""
  ) {
    return { ok: false, reason: "profile_url_not_home_domain" };
  }
  return null;
}

/** SHA-256 content reference for profile bytes (#78 experimental convention). */
export function profileHashOf(bytes: Uint8Array): string {
  return `${PROFILE_HASH_PREFIX}${createHash("sha256").update(bytes).digest("hex")}`;
}

export function isProfileHashRef(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= MAX_PROFILE_HASH_REF_LENGTH &&
    /^urn:agent-federation:profile:sha256:[0-9a-f]{64}$/.test(value)
  );
}

export function profileHashMatches(bytes: Uint8Array, reference: string): boolean {
  return isProfileHashRef(reference) && profileHashOf(bytes) === reference;
}

export function profileBytesOf(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function ipv4Bytes(address: string): readonly number[] | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  const bytes: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    bytes.push(value);
  }
  return bytes;
}

function ipv6Bytes(address: string): readonly number[] | null {
  const zone = address.indexOf("%");
  const text = zone >= 0 ? address.slice(0, zone) : address;
  if (text.length === 0) return null;
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const parseHalf = (half: string): readonly number[] | null => {
    if (half.length === 0) return [];
    const tokens = half.split(":");
    const words: number[] = [];
    for (let index = 0; index < tokens.length; index += 1) {
      const token = tokens[index] ?? "";
      if (token.includes(".")) {
        if (index !== tokens.length - 1) return null;
        const embedded = ipv4Bytes(token);
        if (embedded === null) return null;
        words.push(((embedded[0] ?? 0) << 8) | (embedded[1] ?? 0));
        words.push(((embedded[2] ?? 0) << 8) | (embedded[3] ?? 0));
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null;
        words.push(Number.parseInt(token, 16));
      }
    }
    return words;
  };
  if (halves.length === 2) {
    const left = parseHalf(halves[0] ?? "");
    const right = parseHalf(halves[1] ?? "");
    if (left === null || right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    const words = [...left, ...new Array<number>(missing).fill(0), ...right];
    return words.flatMap((word) => [(word >> 8) & 0xff, word & 0xff]);
  }
  const words = parseHalf(text);
  if (words === null || words.length !== 8) return null;
  return words.flatMap((word) => [(word >> 8) & 0xff, word & 0xff]);
}

function classifyIpv4(bytes: readonly number[]): "public" | "private" | "metadata" {
  const [a = 0, b = 0, c = 0, d = 0] = bytes;
  // Cloud metadata endpoints are reported separately from generic private
  // ranges so a refusal tells the operator exactly what was targeted.
  if (a === 169 && b === 254 && c === 169 && d === 254) return "metadata";
  if (a === 169 && b === 254 && c === 170 && d === 2) return "metadata";
  if (a === 100 && b === 100 && c === 100 && d === 200) return "metadata";
  if (a === 0 || a === 10 || a === 127) return "private";
  if (a === 100 && b >= 64 && b <= 127) return "private";
  if (a === 169 && b === 254) return "private";
  if (a === 172 && b >= 16 && b <= 31) return "private";
  if (a === 192 && b === 0 && c === 0) return "private";
  if (a === 192 && b === 0 && c === 2) return "private";
  if (a === 192 && b === 88 && c === 99) return "private";
  if (a === 192 && b === 168) return "private";
  if (a === 198 && (b === 18 || b === 19)) return "private";
  if (a === 198 && b === 51 && c === 100) return "private";
  if (a === 203 && b === 0 && c === 113) return "private";
  if (a >= 224) return "private";
  return "public";
}

function matchesPrefix(bytes: readonly number[], prefix: readonly number[], length: number): boolean {
  for (let index = 0; index < length; index += 1) {
    if (bytes[index] !== prefix[index]) return false;
  }
  return true;
}

export type AddressClass = "public" | "private" | "metadata" | "invalid";

/** Classifies one resolved address; non-public ranges are never contacted. */
export function classifyIpAddress(address: string): AddressClass {
  const zone = address.indexOf("%");
  const text = zone >= 0 ? address.slice(0, zone) : address;
  const version = isIP(text);
  if (version === 4) {
    const bytes = ipv4Bytes(text);
    return bytes === null ? "invalid" : classifyIpv4(bytes);
  }
  if (version !== 6) return "invalid";
  const bytes = ipv6Bytes(text);
  if (bytes === null) return "invalid";
  // IPv4-mapped ::ffff:a.b.c.d and IPv4-compatible ::a.b.c.d.
  const isMapped = bytes.slice(0, 10).every((byte) => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  if (isMapped) return classifyIpv4(bytes.slice(12));
  const isCompatible = bytes.slice(0, 12).every((byte) => byte === 0);
  if (isCompatible) {
    const embedded = bytes.slice(12);
    if (
      (embedded[0] ?? 0) === 0 &&
      (embedded[1] ?? 0) === 0 &&
      (embedded[2] ?? 0) === 0 &&
      (embedded[3] ?? 0) <= 1
    ) {
      return "private";
    }
    return classifyIpv4(embedded);
  }
  // AWS IPv6 instance metadata endpoint.
  if (matchesPrefix(bytes, [0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54], 16)) {
    return "metadata";
  }
  const [b0 = 0, b1 = 0, b2 = 0, b3 = 0] = bytes;
  if ((b0 & 0xfe) === 0xfc) return "private"; // fc00::/7 unique local
  if (b0 === 0xfe && (b1 & 0xc0) === 0x80) return "private"; // fe80::/10 link-local
  if (b0 === 0xff) return "private"; // multicast
  if (b0 === 0x01 && b1 === 0x00) return "private"; // 100::/64 discard
  if (b0 === 0x20 && b1 === 0x01 && b2 === 0x0d && b3 === 0xb8) return "private"; // 2001:db8::/32
  if (b0 === 0x20 && b1 === 0x02) return "private"; // 2002::/16 6to4
  if (b0 === 0x00 && b1 === 0x64) return "private"; // 64:ff9b::/96 NAT64
  return "public";
}

function blockedHostnameReason(hostname: string): ProfileFetchReason | null {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return "profile_private_address";
  if (
    host === "metadata.google.internal" ||
    host.endsWith(".metadata.google.internal") ||
    host === "metadata.goog" ||
    host === "metadata"
  ) {
    return "profile_metadata_address";
  }
  return null;
}

async function raceTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new ProfileTimeoutError()), Math.max(0, timeoutMs));
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function defaultResolve(hostname: string): Promise<readonly ResolvedAddress[]> {
  const addresses = await lookup(hostname, { all: true, verbatim: true });
  return addresses.map((entry) => ({ address: entry.address, family: entry.family }));
}

/**
 * Lookup callback that always returns the already-validated address.
 *
 * Node's `net.connect` may call a custom lookup with `{ all: true }` (as Bun
 * does with autoSelectFamily) and then expects an array of `{ address, family }`;
 * the classic single-address form is supported too. Returning the wrong shape
 * fails the connection before pinning ever happens.
 */
export function createPinnedLookup(
  address: string,
  family: number,
): (hostname: string, options: unknown, callback: (...args: unknown[]) => void) => void {
  return (_hostname, options, callback) => {
    const all =
      typeof options === "object" && options !== null && (options as { readonly all?: unknown }).all === true;
    if (all) callback(null, [{ address, family }]);
    else callback(null, address, family);
  };
}

/** Default transport: a fresh TLS connection pinned to the validated address. */
export const requestPinnedProfile: PinnedRequest = (params) => {
  return new Promise<PinnedTransportResult>((resolvePromise) => {
    let settled = false;
    const finish = (result: PinnedTransportResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise(result);
    };
    let timer: ReturnType<typeof setTimeout> | undefined;
    const request = httpsRequest(
      {
        protocol: "https:",
        hostname: params.url.hostname,
        port: 443,
        path: `${params.url.pathname}${params.url.search}`,
        method: "GET",
        servername: params.url.hostname,
        headers: {
          host: params.url.hostname,
          accept: "application/json",
          "user-agent": "trust-aware-agent-gateway/0.1 (admission profile fetch)",
        },
        // Resolve-then-pin: TLS verifies the certificate for `servername`, while
        // the TCP connection goes only to the already-classified address.
        lookup: createPinnedLookup(params.address, params.family) as never,
        agent: false,
        maxHeaderSize: 16 * 1024,
        rejectUnauthorized: true,
      },
      (response) => {
        const status = response.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          response.resume();
          finish({ ok: false, reason: "profile_redirect" });
          request.destroy();
          return;
        }
        if (status !== 200) {
          response.resume();
          finish({ ok: false, reason: "profile_fetch_failed" });
          return;
        }
        const contentLength = response.headers["content-length"];
        const declared = Array.isArray(contentLength) ? contentLength[0] : contentLength;
        if (declared !== undefined && Number(declared) > params.maxBytes) {
          finish({ ok: false, reason: "profile_body_too_large" });
          request.destroy();
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        response.on("data", (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > params.maxBytes) {
            finish({ ok: false, reason: "profile_body_too_large" });
            request.destroy();
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => {
          finish({ ok: true, status, body: new Uint8Array(Buffer.concat(chunks)) });
        });
        response.on("error", () => finish({ ok: false, reason: "profile_fetch_failed" }));
      },
    );
    request.on("error", () => finish({ ok: false, reason: "profile_fetch_failed" }));
    timer = setTimeout(
      () => {
        request.destroy();
        finish({ ok: false, reason: "profile_timeout" });
      },
      Math.max(0, params.timeoutMs),
    );
    timer.unref?.();
    request.end();
  });
};

/**
 * Fetches the participant profile from its derived fixed URL with the full
 * fetch-safety envelope and bounded size/time. The bytes are returned for the
 * caller to hash-compare; no profile schema is interpreted.
 */
export async function fetchParticipantProfile(
  homeDomain: string,
  options: ProfileFetchOptions = {},
): Promise<ProfileFetchResult> {
  const derived = deriveProfileUrl(homeDomain);
  if (!derived.ok) return derived;
  const invalidUrl = validateProfileUrl(derived.url, homeDomain);
  if (invalidUrl !== null) return invalidUrl;

  const blockedHost = blockedHostnameReason(derived.hostname);
  if (blockedHost !== null) return { ok: false, reason: blockedHost };

  const clock = options.now ?? Date.now;
  const timeoutMs = options.timeoutMs ?? PROFILE_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? PROFILE_MAX_BYTES;
  const deadline = clock() + timeoutMs;
  const remaining = (): number => deadline - clock();

  const resolve = options.resolve ?? defaultResolve;
  const request = options.request ?? requestPinnedProfile;
  const urlString = derived.url.href;

  let addresses: readonly ResolvedAddress[];
  try {
    addresses = await raceTimeout(
      Promise.resolve().then(() => resolve(derived.hostname)),
      timeoutMs,
    );
  } catch (error) {
    return {
      ok: false,
      reason: error instanceof ProfileTimeoutError ? "profile_timeout" : "profile_fetch_failed",
    };
  }
  if (addresses.length === 0) {
    return { ok: false, reason: "profile_fetch_failed" };
  }

  let chosen: { readonly address: string; readonly family: number } | null = null;
  let sawMetadata = false;
  let sawPrivate = false;
  for (const entry of addresses) {
    const classification = classifyIpAddress(entry.address);
    if (classification === "metadata") {
      sawMetadata = true;
      continue;
    }
    if (classification !== "public") {
      sawPrivate = true;
      continue;
    }
    if (chosen === null) {
      const family = entry.family ?? (isIP(entry.address) === 6 ? 6 : 4);
      chosen = { address: entry.address, family };
    }
  }
  if (sawMetadata) return { ok: false, reason: "profile_metadata_address" };
  if (sawPrivate || chosen === null) return { ok: false, reason: "profile_private_address" };

  const left = remaining();
  if (left <= 0) return { ok: false, reason: "profile_timeout" };
  let transport: PinnedTransportResult;
  try {
    transport = await raceTimeout(
      Promise.resolve().then(() =>
        request({
          url: derived.url,
          address: chosen.address,
          family: chosen.family,
          timeoutMs: left,
          maxBytes,
        }),
      ),
      left,
    );
  } catch (error) {
    return {
      ok: false,
      reason: error instanceof ProfileTimeoutError ? "profile_timeout" : "profile_fetch_failed",
    };
  }
  if (!transport.ok) return transport;
  if (transport.status >= 300 && transport.status < 400) {
    return { ok: false, reason: "profile_redirect" };
  }
  if (transport.status !== 200) {
    return { ok: false, reason: "profile_fetch_failed" };
  }
  if (transport.body.byteLength > maxBytes) {
    return { ok: false, reason: "profile_body_too_large" };
  }
  return { ok: true, url: urlString, bytes: transport.body };
}
