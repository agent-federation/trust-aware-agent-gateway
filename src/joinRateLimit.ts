// Bounded fixed-window rate limiter shared by the hosted join routes (Issue
// #147) and the admission request budget (Issue #161).
//
// A small fixed-window bucket per key keeps unauthenticated surfaces from being
// an unbounded CPU or request amplifier. The table is bounded (`maxSources`)
// and evicts expired/least-recently-used buckets, so a caller rotating keys
// cannot grow memory without bound and an active/limited key is not evicted
// ahead of an inactive one. `/join/*` and `/federation/*` use separate
// instances with their own configuration; the bucket is conservative and never
// grants anything.
//
// Trust boundary: the X-Forwarded-For preference assumes a trusted reverse
// proxy sets/overwrites that header (Caddy in the hosted deployment). It is a
// resource-guard key, not identity or authority; a direct-exposure deployment
// must not trust arbitrary caller-supplied XFF and should strip it or key by
// the connecting peer address instead.

export const JOIN_RATE_LIMIT_CAPACITY = 30;
export const JOIN_RATE_LIMIT_WINDOW_MS = 60_000;
export const JOIN_RATE_LIMIT_MAX_SOURCES = 1024;
export const JOIN_RATE_LIMIT_UNKNOWN_SOURCE = "unknown";
export const JOIN_RATE_LIMIT_SOURCE_MAX_LENGTH = 128;

export interface JoinRateLimiterOptions {
  /** Requests allowed per source inside one window (default 30). */
  readonly capacity?: number;
  /** Fixed window length in milliseconds (default 60,000). */
  readonly windowMs?: number;
  /** Maximum retained source buckets (default 1,024). */
  readonly maxSources?: number;
  /**
   * Maximum retained key length in characters (default 128). Admission
   * participant quotas pass a larger bound so full participant ids are kept
   * distinct.
   */
  readonly keyMaxLength?: number;
  /** Clock injection for deterministic tests. */
  readonly now?: () => number;
}

export type JoinRateLimitDecision =
  | {
      readonly allowed: true;
      readonly limit: number;
      readonly remaining: number;
    }
  | {
      readonly allowed: false;
      readonly limit: number;
      readonly remaining: 0;
      readonly retryAfterSeconds: number;
    };

interface Bucket {
  readonly windowStart: number;
  count: number;
}

function positiveInteger(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isFinite(value) || value < 1) return fallback;
  return Math.floor(value);
}

function normalizeSource(source: string, maxLength: number = JOIN_RATE_LIMIT_SOURCE_MAX_LENGTH): string {
  const trimmed = source.trim().slice(0, maxLength);
  return trimmed.length > 0 ? trimmed : JOIN_RATE_LIMIT_UNKNOWN_SOURCE;
}

/**
 * First `X-Forwarded-For` address when the trusted reverse proxy supplied one.
 * Caddy in the hosted deployment sets this header for the real client; an
 * absent or blank header returns null so the caller can fall back to the peer.
 */
export function forwardedJoinSourceKey(request: Request): string | null {
  const forwarded = request.headers.get("x-forwarded-for");
  if (forwarded === null) return null;
  const first = forwarded.split(",")[0]?.trim() ?? "";
  return first.length > 0 ? normalizeSource(first) : null;
}

/**
 * Resolves the per-source key: the proxy-supplied `X-Forwarded-For` address
 * first, else the given connecting peer address, else one shared `unknown`
 * bucket. This is a resource-guard key, not an identity or authority claim;
 * absence of both fails closed by sharing a bucket. Only trust the header when
 * a trusted reverse proxy sets/overwrites it; direct exposure must not trust
 * arbitrary client-supplied XFF.
 */
export function joinSourceKeyFrom(request: Request, peerAddress?: string): string {
  const forwarded = forwardedJoinSourceKey(request);
  if (forwarded !== null) return forwarded;
  return normalizeSource(peerAddress ?? "");
}

/** Default handler/test source key (proxy header only; no peer address available). */
export function defaultJoinSourceKey(request: Request): string {
  return joinSourceKeyFrom(request);
}

export class JoinRateLimiter {
  private readonly capacity: number;
  private readonly windowMs: number;
  private readonly maxSources: number;
  private readonly keyMaxLength: number;
  private readonly now: () => number;
  private readonly buckets = new Map<string, Bucket>();

  constructor(options: JoinRateLimiterOptions = {}) {
    this.capacity = positiveInteger(options.capacity, JOIN_RATE_LIMIT_CAPACITY);
    this.windowMs = positiveInteger(options.windowMs, JOIN_RATE_LIMIT_WINDOW_MS);
    this.maxSources = positiveInteger(options.maxSources, JOIN_RATE_LIMIT_MAX_SOURCES);
    this.keyMaxLength = positiveInteger(options.keyMaxLength, JOIN_RATE_LIMIT_SOURCE_MAX_LENGTH);
    this.now = options.now ?? Date.now;
  }

  /** Number of retained source buckets (bounded by `maxSources`). */
  get size(): number {
    return this.buckets.size;
  }

  /** Takes one request slot for `source` inside the current window. */
  take(source: string): JoinRateLimitDecision {
    const now = this.now();
    const key = normalizeSource(source, this.keyMaxLength);
    let bucket = this.buckets.get(key);
    if (bucket !== undefined && now - bucket.windowStart >= this.windowMs) {
      this.buckets.delete(key);
      bucket = undefined;
    }
    if (bucket === undefined) {
      this.evictFor(now);
      bucket = { windowStart: now, count: 0 };
      this.buckets.set(key, bucket);
    } else {
      // Refresh insertion order on every access (including a denied request) so
      // eviction is least-recently-used and cannot reset an active source's
      // bucket by filling the table with other sources.
      this.buckets.delete(key);
      this.buckets.set(key, bucket);
    }
    if (bucket.count >= this.capacity) {
      const remainingMs = Math.max(1, bucket.windowStart + this.windowMs - now);
      return {
        allowed: false,
        limit: this.capacity,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil(remainingMs / 1000)),
      };
    }
    bucket.count += 1;
    return {
      allowed: true,
      limit: this.capacity,
      remaining: this.capacity - bucket.count,
    };
  }

  private evictFor(now: number): void {
    if (this.buckets.size < this.maxSources) return;
    for (const [key, bucket] of this.buckets) {
      if (now - bucket.windowStart >= this.windowMs) this.buckets.delete(key);
    }
    while (this.buckets.size >= this.maxSources) {
      const oldest = this.buckets.keys().next().value;
      if (oldest === undefined) break;
      this.buckets.delete(oldest);
    }
  }
}

export function createJoinRateLimiter(options: JoinRateLimiterOptions = {}): JoinRateLimiter {
  return new JoinRateLimiter(options);
}

/** Generic factory for the shared bounded fixed-window limiter (Issue #161). */
export function createFixedWindowRateLimiter(options: JoinRateLimiterOptions = {}): JoinRateLimiter {
  return new JoinRateLimiter(options);
}
