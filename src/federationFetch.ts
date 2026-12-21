// Safe participant-profile retrieval for the admission registry (Issue #87).
//
// The gateway resolves the fixed .well-known path from the participant's home
// domain, rejects anything that could reach a local/metadata target, and
// returns the fetched bytes for the strict Participant Profile v0 parser /
// schema / RFC 8785 JCS canonical URN check in src/participantProfile.ts.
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
// - response must be application/json;
// - response size (16,384 bytes per .github#78) and total time are bounded.

import { lookup } from "node:dns/promises";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { PROFILE_MAX_BYTES, PROFILE_MEDIA_TYPE } from "./participantProfile.js";

export { PROFILE_MAX_BYTES, PROFILE_MEDIA_TYPE };
export const PROFILE_PATH = "/.well-known/agent-federation/profile.json";
export const PROFILE_TIMEOUT_MS = 5_000;
export const IDENTITY_PUBLICATION_PATH = "/.well-known/agent-federation/identity.json";
export const IDENTITY_PUBLICATION_MAX_BYTES = 64 * 1024;
export const IDENTITY_PUBLICATION_TIMEOUT_MS = 5_000;

export const PROFILE_FETCH_REASONS = [
  "profile_url_not_home_domain",
  "profile_scheme_not_https",
  "profile_content_type_invalid",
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

/**
 * Identity publication fetch failure reasons. The publication reuses the
 * profile fetch envelope and its distinct safety reasons (redirect, private,
 * metadata, size, timeout, media type); URL derivation and generic network
 * failures use the identity-specific closed reasons from Issue #89/#90.
 */
export const IDENTITY_FETCH_REASONS = [
  "identity_url_invalid",
  "identity_fetch_failed",
  "profile_content_type_invalid",
  "profile_redirect",
  "profile_private_address",
  "profile_metadata_address",
  "profile_body_too_large",
  "profile_timeout",
] as const;

export type IdentityFetchReason = (typeof IDENTITY_FETCH_REASONS)[number];

export type IdentityFetchFailure = { readonly ok: false; readonly reason: IdentityFetchReason };

export type IdentityFetchResult =
  | {
      readonly ok: true;
      readonly url: string;
      readonly bytes: Uint8Array;
    }
  | IdentityFetchFailure;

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
  /**
   * Optional CA bundle for local TLS integration tests. Production calls omit
   * this, so system trust roots apply; certificate/hostname verification is
   * never disabled.
   */
  readonly ca?: string;
}

export type PinnedTransportResult =
  | {
      readonly ok: true;
      readonly status: number;
      readonly body: Uint8Array;
      readonly contentType?: string;
    }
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
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const IPV4_LITERAL_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}$/;

class ProfileTimeoutError extends Error {
  constructor() {
    super("profile fetch exceeded its time budget");
    this.name = "ProfileTimeoutError";
  }
}

type DerivedFixedUrl =
  | { readonly ok: true; readonly url: URL; readonly hostname: string }
  | { readonly ok: false };

function deriveFixedUrl(homeDomain: string, fixedPath: string): DerivedFixedUrl {
  if (typeof homeDomain !== "string" || homeDomain.trim() !== homeDomain || homeDomain.length === 0) {
    return { ok: false };
  }
  const hostname = homeDomain.toLowerCase();
  if (!HOME_DOMAIN_PATTERN.test(hostname)) return { ok: false };
  if (hostname.endsWith(".")) return { ok: false };
  const labels = hostname.split(".");
  const lastLabel = labels[labels.length - 1] ?? "";
  if (/^[0-9]+$/.test(lastLabel) || IPV4_LITERAL_PATTERN.test(hostname)) {
    return { ok: false };
  }
  let url: URL;
  try {
    url = new URL(`https://${hostname}${fixedPath}`);
  } catch {
    return { ok: false };
  }
  if (url.hostname !== hostname) return { ok: false };
  return { ok: true, url, hostname };
}

function validateFixedUrl(
  candidate: string | URL,
  homeDomain: string,
  fixedPath: string,
): "scheme" | "host" | null {
  let url: URL;
  try {
    url = candidate instanceof URL ? candidate : new URL(candidate);
  } catch {
    return "host";
  }
  if (url.protocol !== "https:") return "scheme";
  const derived = deriveFixedUrl(homeDomain, fixedPath);
  if (!derived.ok) return "host";
  if (
    url.username !== "" ||
    url.password !== "" ||
    url.hostname.toLowerCase() !== derived.hostname ||
    url.port !== "" ||
    url.pathname !== fixedPath ||
    url.search !== "" ||
    url.hash !== ""
  ) {
    return "host";
  }
  return null;
}

/** Derives the one allowed profile URL from a participant's home_domain. */
export function deriveProfileUrl(
  homeDomain: string,
): { readonly ok: true; readonly url: URL; readonly hostname: string } | ProfileFetchFailure {
  const derived = deriveFixedUrl(homeDomain, PROFILE_PATH);
  if (!derived.ok) return { ok: false, reason: "profile_url_not_home_domain" };
  return derived;
}

/** Derives the fixed identity publication URL from a participant's home_domain. */
export function deriveIdentityPublicationUrl(
  homeDomain: string,
):
  | { readonly ok: true; readonly url: URL; readonly hostname: string }
  | { readonly ok: false; readonly reason: "identity_url_invalid" } {
  const derived = deriveFixedUrl(homeDomain, IDENTITY_PUBLICATION_PATH);
  if (!derived.ok) return { ok: false, reason: "identity_url_invalid" };
  return derived;
}

/**
 * Validates a candidate URL against the participant's home_domain and the
 * fixed profile path. Anything outside that single derived URL is refused
 * before any resolution or connection happens.
 */
export function validateProfileUrl(candidate: string | URL, homeDomain: string): ProfileFetchFailure | null {
  const problem = validateFixedUrl(candidate, homeDomain, PROFILE_PATH);
  if (problem === "scheme") return { ok: false, reason: "profile_scheme_not_https" };
  if (problem === "host") return { ok: false, reason: "profile_url_not_home_domain" };
  return null;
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
  return classifyIpv6(bytes);
}

/**
 * IPv6 classification against the IANA IPv6 Special-Purpose Address Registry
 * plus multicast/reserved space, failing closed for every unclassified range.
 *
 * Only global unicast space (`2000::/3`) is eligible to be public, and
 * special-purpose allocations inside it are removed below. `64:ff9b::/96`
 * (well-known NAT64) carries an embedded IPv4 destination and is classified by
 * that destination; the local-use `64:ff9b:1::/48` is not globally reachable
 * and is always refused. Network-specific NAT64 prefixes outside the IANA
 * blocks look like ordinary global unicast and remain a local routing-policy
 * concern, stated in docs/FEDERATION-ADMISSION.md.
 */
function classifyIpv6(bytes: readonly number[]): "public" | "private" | "metadata" {
  const [b0 = 0, b1 = 0, b2 = 0, b3 = 0, b4 = 0, b5 = 0] = bytes;
  // AWS IPv6 instance metadata endpoint.
  if (matchesPrefix(bytes, [0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54], 16)) {
    return "metadata";
  }
  // Well-known NAT64 prefix 64:ff9b::/96: classify the embedded IPv4 target.
  if (matchesPrefix(bytes, [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0], 12)) {
    return classifyIpv4(bytes.slice(12));
  }
  // Local-use NAT64 64:ff9b:1::/48: special-purpose, not globally reachable.
  if (b0 === 0x00 && b1 === 0x64 && b2 === 0xff && b3 === 0x9b && b4 === 0x00 && b5 === 0x01) {
    return "private";
  }
  // IPv4-mapped ::ffff:0:0/96 is a special-purpose registry row (not globally
  // reachable); preserve metadata reporting but never treat it as public.
  const isMapped = bytes.slice(0, 10).every((byte) => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  if (isMapped) {
    return classifyIpv4(bytes.slice(12)) === "metadata" ? "metadata" : "private";
  }
  // IPv4-compatible ::/96 (including :: and ::1) is not global unicast.
  if (bytes.slice(0, 12).every((byte) => byte === 0)) return "private";

  // Fail closed: only global unicast 2000::/3 can be public.
  if (b0 < 0x20 || b0 > 0x3f) return "private";

  // 2001::/23 IETF Protocol Assignments (covers Teredo 2001::/32,
  // benchmarking 2001:2::/48, ORCHID 2001:10::/28, ORCHIDv2 2001:20::/28,
  // DETs 2001:30::/28 and other special-purpose assignments).
  if (b0 === 0x20 && b1 === 0x01 && (b2 === 0x00 || b2 === 0x01)) return "private";
  // 2001:db8::/32 documentation.
  if (b0 === 0x20 && b1 === 0x01 && b2 === 0x0d && b3 === 0xb8) return "private";
  // 2002::/16 6to4 (embedded IPv4; special-purpose registry row).
  if (b0 === 0x20 && b1 === 0x02) return "private";
  // 3fff::/20 documentation.
  if (b0 === 0x3f && b1 === 0xff && (b2 & 0xf0) === 0x00) return "private";
  // 5f00::/16 Segment Routing (SRv6) SIDs (not globally reachable).
  if (b0 === 0x5f && b1 === 0x00) return "private";
  // 2620:4f:8000::/48 Direct Delegation AS112 Service (special-purpose row).
  if (b0 === 0x26 && b1 === 0x20 && b2 === 0x00 && b3 === 0x4f && b4 === 0x80 && b5 === 0x00) {
    return "private";
  }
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
    const port = params.url.port === "" ? 443 : Number(params.url.port);
    const request = httpsRequest(
      {
        protocol: "https:",
        hostname: params.url.hostname,
        port,
        path: `${params.url.pathname}${params.url.search}`,
        method: "GET",
        servername: params.url.hostname,
        headers: {
          host: params.url.host,
          accept: "application/json",
          "user-agent": "trust-aware-agent-gateway/0.1 (admission profile fetch)",
        },
        ...(params.ca === undefined ? {} : { ca: params.ca }),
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
        const rawContentType = response.headers["content-type"];
        const contentTypeHeader = Array.isArray(rawContentType) ? rawContentType[0] : rawContentType;
        const mediaType = (contentTypeHeader ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
        if (mediaType !== PROFILE_MEDIA_TYPE) {
          response.resume();
          finish({ ok: false, reason: "profile_content_type_invalid" });
          request.destroy();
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
          finish({
            ok: true,
            status,
            body: new Uint8Array(Buffer.concat(chunks)),
            contentType: mediaType,
          });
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

interface WellKnownFetchConfig {
  readonly path: string;
  readonly maxBytes: number;
  readonly timeoutMs: number;
  readonly invalidUrlReason: ProfileFetchReason | IdentityFetchReason;
  readonly genericFailureReason: ProfileFetchReason | IdentityFetchReason;
  readonly mediaTypeReason: ProfileFetchReason | IdentityFetchReason;
  readonly tooLargeReason: ProfileFetchReason | IdentityFetchReason;
  readonly timeoutReason: ProfileFetchReason | IdentityFetchReason;
  readonly redirectReason: ProfileFetchReason | IdentityFetchReason;
  readonly privateReason: ProfileFetchReason | IdentityFetchReason;
  readonly metadataReason: ProfileFetchReason | IdentityFetchReason;
}

type WellKnownFetchResult =
  | { readonly ok: true; readonly url: string; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: ProfileFetchReason | IdentityFetchReason };

function mapFetchFailure(
  reason: ProfileFetchReason,
  config: WellKnownFetchConfig,
): IdentityFetchReason | ProfileFetchReason {
  if (reason === "profile_fetch_failed") return config.genericFailureReason;
  return reason;
}

/**
 * Shared fetch-safety envelope for participant-profile and identity-publication
 * retrieval: HTTPS only, derived fixed URL, resolve-then-pin, every resolved
 * address classified, no redirects, application/json, bounded size and time.
 */
async function fetchWellKnown(
  homeDomain: string,
  options: ProfileFetchOptions,
  config: WellKnownFetchConfig,
): Promise<WellKnownFetchResult> {
  const derived = deriveFixedUrl(homeDomain, config.path);
  if (!derived.ok) return { ok: false, reason: config.invalidUrlReason };
  if (validateFixedUrl(derived.url, homeDomain, config.path) !== null) {
    return { ok: false, reason: config.invalidUrlReason };
  }

  const blockedHost = blockedHostnameReason(derived.hostname);
  if (blockedHost !== null) {
    const mapped = blockedHost === "profile_metadata_address" ? config.metadataReason : config.privateReason;
    return { ok: false, reason: mapped };
  }

  const clock = options.now ?? Date.now;
  const timeoutMs = options.timeoutMs ?? config.timeoutMs;
  const maxBytes = options.maxBytes ?? config.maxBytes;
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
      reason: error instanceof ProfileTimeoutError ? config.timeoutReason : config.genericFailureReason,
    };
  }
  if (addresses.length === 0) {
    return { ok: false, reason: config.genericFailureReason };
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
  if (sawMetadata) return { ok: false, reason: config.metadataReason };
  if (sawPrivate || chosen === null) return { ok: false, reason: config.privateReason };

  const left = remaining();
  if (left <= 0) return { ok: false, reason: config.timeoutReason };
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
      reason: error instanceof ProfileTimeoutError ? config.timeoutReason : config.genericFailureReason,
    };
  }
  if (!transport.ok) {
    return {
      ok: false,
      reason: mapFetchFailure(transport.reason, config) as IdentityFetchReason | ProfileFetchReason,
    };
  }
  if (transport.status >= 300 && transport.status < 400) {
    return { ok: false, reason: config.redirectReason };
  }
  if (transport.status !== 200) {
    return { ok: false, reason: config.genericFailureReason };
  }
  const mediaType = (transport.contentType ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
  if (mediaType !== PROFILE_MEDIA_TYPE) {
    return { ok: false, reason: config.mediaTypeReason };
  }
  if (transport.body.byteLength > maxBytes) {
    return { ok: false, reason: config.tooLargeReason };
  }
  return { ok: true, url: urlString, bytes: transport.body };
}

const PROFILE_FETCH_CONFIG: WellKnownFetchConfig = {
  path: PROFILE_PATH,
  maxBytes: PROFILE_MAX_BYTES,
  timeoutMs: PROFILE_TIMEOUT_MS,
  invalidUrlReason: "profile_url_not_home_domain",
  genericFailureReason: "profile_fetch_failed",
  mediaTypeReason: "profile_content_type_invalid",
  tooLargeReason: "profile_body_too_large",
  timeoutReason: "profile_timeout",
  redirectReason: "profile_redirect",
  privateReason: "profile_private_address",
  metadataReason: "profile_metadata_address",
};

const IDENTITY_FETCH_CONFIG: WellKnownFetchConfig = {
  path: IDENTITY_PUBLICATION_PATH,
  maxBytes: IDENTITY_PUBLICATION_MAX_BYTES,
  timeoutMs: IDENTITY_PUBLICATION_TIMEOUT_MS,
  invalidUrlReason: "identity_url_invalid",
  genericFailureReason: "identity_fetch_failed",
  mediaTypeReason: "profile_content_type_invalid",
  tooLargeReason: "profile_body_too_large",
  timeoutReason: "profile_timeout",
  redirectReason: "profile_redirect",
  privateReason: "profile_private_address",
  metadataReason: "profile_metadata_address",
};

/**
 * Fetches the participant profile from its derived fixed URL with the full
 * fetch-safety envelope, bounded size/time and JSON media-type check. The
 * bytes are returned for strict Participant Profile v0 parsing, schema
 * validation and canonical JCS URN comparison in src/participantProfile.ts.
 */
export async function fetchParticipantProfile(
  homeDomain: string,
  options: ProfileFetchOptions = {},
): Promise<ProfileFetchResult> {
  const result = await fetchWellKnown(homeDomain, options, PROFILE_FETCH_CONFIG);
  if (result.ok) return result;
  return { ok: false, reason: result.reason as ProfileFetchReason };
}

/**
 * Fetches the participant's identity publication from
 * `https://<home_domain>/.well-known/agent-federation/identity.json` with the
 * same fetch-safety envelope as the profile path, bounded to 64 KiB and 5 s.
 * The bytes are returned for strict envelope/UIA validation and binding in
 * src/identityPublication.ts.
 */
export async function fetchIdentityPublication(
  homeDomain: string,
  options: ProfileFetchOptions = {},
): Promise<IdentityFetchResult> {
  const result = await fetchWellKnown(homeDomain, options, IDENTITY_FETCH_CONFIG);
  if (result.ok) return result;
  return { ok: false, reason: result.reason as IdentityFetchReason };
}
