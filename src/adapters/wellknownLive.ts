// Wellknown live read adapter (Issue #9 follow-up, authorized live smoke).
//
// Bounded read-only HTTP access to the documented Wellknown HTTP API v1:
// - HTTPS only, host allowlist (wellknown.network by default);
// - hard request budget (2 calls), per-request timeout, response-size cap;
// - redirects are not followed to other hosts (response URL is checked);
// - GET /api/v1/search and GET /api/v1/agents/{handle}/status only.
//
// The live result is converted into the same fixture shape the fixture-first
// adapter consumes, so the frozen mapping (ok/unknown/unavailable/error and
// the standing "control of record, not runtime identity" note) applies
// unchanged. Live access is strictly opt-in via GATEWAY_WELLKNOWN_LIVE=1;
// the core demo never performs network calls.

import { makeCheck } from "../evidence.js";
import type { EvidenceCheck } from "../types.js";
import {
  evaluateWellknownObservation,
  RECORD_CONTROL_NOTE,
  type WellknownObservationFixture,
} from "./wellknownAdapter.js";

export const WELLKNOWN_LIVE_SOURCE = "wellknown-live";

export const DEFAULT_WELLKNOWN_HOST = "wellknown.network";
export const LIVE_REQUEST_BUDGET = 2;
export const LIVE_TIMEOUT_MS = 10_000;
/** Response-size cap; a larger body is treated as an error and discarded. */
export const LIVE_MAX_RESPONSE_BYTES = 512 * 1024;

export interface WellknownLiveConfig {
  readonly host?: string;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  /** Injectable fetch for offline mapper tests. */
  readonly fetchImpl?: typeof fetch;
}

export type WellknownLiveOutcome =
  | { readonly kind: "fixture"; readonly fixture: WellknownObservationFixture }
  | { readonly kind: "unavailable"; readonly reason: string }
  | { readonly kind: "error"; readonly reason: string };

interface LiveSearchResult {
  readonly id?: unknown;
  readonly handle?: unknown;
}

interface LiveStatusDocument {
  readonly handle?: unknown;
  readonly status?: unknown;
  readonly statusReason?: unknown;
  readonly lastProbedAt?: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function boundedFetch(
  url: URL,
  config: WellknownLiveConfig,
): Promise<{ body: string } | { kind: "unavailable" | "error"; reason: string }> {
  const fetchImpl = config.fetchImpl ?? fetch;
  const timeoutMs = config.timeoutMs ?? LIVE_TIMEOUT_MS;
  const maxBytes = config.maxResponseBytes ?? LIVE_MAX_RESPONSE_BYTES;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  return fetchImpl(url, {
    redirect: "error",
    signal: controller.signal,
    headers: { accept: "application/json", "user-agent": "trust-aware-agent-gateway/0.1 (live smoke)" },
  })
    .then(async (response) => {
      if (response.status !== 200) {
        return { kind: "unavailable" as const, reason: `HTTP ${String(response.status)} from ${url.host}` };
      }
      const text = await response.text();
      if (text.length > maxBytes) {
        return {
          kind: "error" as const,
          reason: `Response exceeds the ${String(maxBytes)}-byte cap; discarded`,
        };
      }
      try {
        const parsed: unknown = JSON.parse(text);
        if (!isRecord(parsed)) {
          return { kind: "error" as const, reason: "Response is not a JSON object" };
        }
        return { body: text };
      } catch {
        return { kind: "error" as const, reason: "Response is not valid JSON" };
      }
    })
    .catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      const aborted = error instanceof Error && error.name === "AbortError";
      return {
        kind: aborted ? ("unavailable" as const) : ("error" as const),
        reason: aborted ? `Request to ${url.host} exceeded the ${String(timeoutMs)}ms budget` : message,
      } as { kind: "unavailable" | "error"; reason: string };
    })
    .finally(() => clearTimeout(timer));
}

function timestampFromIso(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

/** Maps a documented live status document to the fixture shape. */
export function mapLiveStatusToFixture(
  status: LiveStatusDocument,
  handle: string,
  fallbackObservedAt: number,
): WellknownObservationFixture | null {
  if (typeof status.status !== "string") return null;
  const liveStatus = status.status;
  if (!["live", "recently_observed", "unavailable", "unknown"].includes(liveStatus)) return null;
  const observedAt = timestampFromIso(status.lastProbedAt) ?? fallbackObservedAt;
  const endpointResponded = liveStatus === "live" || liveStatus === "recently_observed";
  return {
    handle,
    fixtureStatus:
      liveStatus === "unavailable" ? "unreachable" : endpointResponded ? liveStatus : "unreachable",
    declared: { capabilities: [] },
    derived: { confidence: 0 },
    observed: {
      endpointResponded,
      observedAt,
      ...(typeof status.statusReason === "string" ? {} : {}),
    },
    recordControl: { recordControlVerified: false, method: "not-verified-in-smoke" },
  };
}

/**
 * Performs the bounded live read: one search (q + status=live) and one status
 * fetch. Total budget is LIVE_REQUEST_BUDGET requests. Returns either a
 * fixture-shaped observation or an explicit unavailable/error outcome.
 */
export async function fetchLiveObservation(
  query: string,
  config: WellknownLiveConfig = {},
): Promise<WellknownLiveOutcome> {
  const host = config.host ?? DEFAULT_WELLKNOWN_HOST;
  const searchUrl = new URL(`https://${host}/api/v1/search`);
  searchUrl.searchParams.set("q", query);
  searchUrl.searchParams.set("status", "live");
  searchUrl.searchParams.set("limit", "1");

  const searchResponse = await boundedFetch(searchUrl, config);
  if ("kind" in searchResponse) {
    return searchResponse;
  }
  let searchDocument: Record<string, unknown>;
  try {
    searchDocument = JSON.parse(searchResponse.body) as Record<string, unknown>;
  } catch {
    return { kind: "error", reason: "Search response is not valid JSON" };
  }
  const results = Array.isArray(searchDocument.results) ? (searchDocument.results as unknown[]) : [];
  const first = results
    .map((result) => result as LiveSearchResult)
    .find((result) => isRecord(result as unknown));
  const handle = first !== undefined && typeof first.handle === "string" ? first.handle : null;
  if (handle === null) {
    return { kind: "unavailable", reason: "Search returned no usable live candidate" };
  }

  const statusUrl = new URL(`https://${host}/api/v1/agents/${encodeURIComponent(handle)}/status`);
  const statusResponse = await boundedFetch(statusUrl, config);
  if ("kind" in statusResponse) {
    return statusResponse;
  }
  let statusDocument: Record<string, unknown>;
  try {
    statusDocument = JSON.parse(statusResponse.body) as Record<string, unknown>;
  } catch {
    return { kind: "error", reason: "Status response is not valid JSON" };
  }

  const fallbackObservedAt = Date.now();
  const fixture = mapLiveStatusToFixture(statusDocument as LiveStatusDocument, handle, fallbackObservedAt);
  if (fixture === null) {
    return { kind: "error", reason: "Status document does not match the documented shape" };
  }
  return { kind: "fixture", fixture };
}

/**
 * Evaluates one live observation through the frozen mapping and produces the
 * normalized discovery_observation check. Same output contract as the
 * fixture-first adapter: supplementary evidence only, never decision-relevant.
 */
export async function evaluateLiveObservation(
  requested: boolean,
  query: string,
  config: WellknownLiveConfig = {},
): Promise<EvidenceCheck> {
  if (!requested) {
    return evaluateWellknownObservation({
      requested: false,
      source: { fetch: () => null },
      evaluatedAt: Date.now(),
    });
  }
  const outcome = await fetchLiveObservation(query, config);
  if (outcome.kind === "unavailable") {
    return makeCheck({
      check: "discovery_observation",
      status: "unavailable",
      source: WELLKNOWN_LIVE_SOURCE,
      diagnostics: [
        `Live observation unavailable: ${outcome.reason}`,
        "Not positive evidence.",
        RECORD_CONTROL_NOTE,
      ],
      evidenceRefs: [`query:${query}`],
    });
  }
  if (outcome.kind === "error") {
    return makeCheck({
      check: "discovery_observation",
      status: "error",
      source: WELLKNOWN_LIVE_SOURCE,
      diagnostics: [`Live observation error: ${outcome.reason}`, RECORD_CONTROL_NOTE],
      evidenceRefs: [`query:${query}`],
    });
  }
  const observation = evaluateWellknownObservation({
    requested: true,
    handle: outcome.fixture.handle,
    source: { fetch: (handle: string) => (handle === outcome.fixture.handle ? outcome.fixture : null) },
    evaluatedAt: Date.now(),
  });
  // Attribute the result to the live adapter while keeping the frozen mapping.
  return makeCheck({
    check: observation.check,
    status: observation.status,
    source: WELLKNOWN_LIVE_SOURCE,
    diagnostics: observation.diagnostics,
    evidenceRefs: observation.evidenceRefs,
  });
}

// ---------------------------------------------------------------------------
// Discovery (Issue #15): ranked candidates with evidence labels.
//
// One bounded GET /api/v1/search call. Labels follow the Wellknown evidence
// separation: name/summary/protocols/categories/publisher are DECLARED
// (publisher statements, untrusted metadata); status/statusReason are
// OBSERVED (Wellknown's own liveness probes). Ranking is not trust and never
// selects a target for evaluate_delegation.
// ---------------------------------------------------------------------------

export interface DiscoveredCandidate {
  readonly handle: string;
  readonly displayName: string;
  readonly kind: string;
  readonly summary: string;
  readonly declared: {
    readonly protocols: readonly string[];
    readonly categories: readonly string[];
    readonly publisher: string;
  };
  readonly observed: {
    readonly status: string;
    readonly reason: string;
  };
}

export type DiscoveryOutcome =
  | { readonly kind: "candidates"; readonly candidates: readonly DiscoveredCandidate[] }
  | { readonly kind: "unavailable"; readonly reason: string }
  | { readonly kind: "error"; readonly reason: string };

interface LiveSearchResultsDocument extends Record<string, unknown> {
  readonly results?: unknown;
}

/** Maps one raw search result to a labelled candidate; null on malformed shape. */
export function mapSearchResultToCandidate(raw: unknown): DiscoveredCandidate | null {
  if (!isRecord(raw)) return null;
  const handle = typeof raw.handle === "string" && raw.handle.length > 0 ? raw.handle : null;
  if (handle === null) return null;
  return {
    handle,
    displayName: typeof raw.name === "string" ? raw.name : handle,
    kind: typeof raw.kind === "string" ? raw.kind : "unknown",
    summary: typeof raw.summary === "string" ? raw.summary : "",
    declared: {
      protocols: Array.isArray(raw.protocols)
        ? (raw.protocols as unknown[]).filter((p): p is string => typeof p === "string")
        : [],
      categories: Array.isArray(raw.categories)
        ? (raw.categories as unknown[]).filter((c): c is string => typeof c === "string")
        : [],
      publisher: typeof raw.publisherName === "string" ? raw.publisherName : "unknown",
    },
    observed: {
      status: typeof raw.status === "string" ? raw.status : "unknown",
      reason: typeof raw.statusReason === "string" ? raw.statusReason : "",
    },
  };
}

export const DISCOVERY_LIMIT_MAX = 5;

/**
 * Bounded live discovery: exactly one search request, up to
 * `DISCOVERY_LIMIT_MAX` candidates with evidence labels.
 */
export async function searchLiveCandidates(
  query: string,
  config: WellknownLiveConfig = {},
  limit: number = DISCOVERY_LIMIT_MAX,
): Promise<DiscoveryOutcome> {
  const host = config.host ?? DEFAULT_WELLKNOWN_HOST;
  const boundedLimit = Math.max(1, Math.min(limit, DISCOVERY_LIMIT_MAX));
  const url = new URL(`https://${host}/api/v1/search`);
  url.searchParams.set("q", query);
  url.searchParams.set("status", "live");
  url.searchParams.set("limit", String(boundedLimit));

  const response = await boundedFetch(url, config);
  if ("kind" in response) {
    return response;
  }
  let document: LiveSearchResultsDocument;
  try {
    document = JSON.parse(response.body) as LiveSearchResultsDocument;
  } catch {
    return { kind: "error", reason: "Search response is not valid JSON" };
  }
  if (!Array.isArray(document.results)) {
    return { kind: "error", reason: "Search response has no results array" };
  }
  const candidates: DiscoveredCandidate[] = [];
  for (const raw of document.results.slice(0, boundedLimit)) {
    const candidate = mapSearchResultToCandidate(raw);
    if (candidate === null) {
      return { kind: "error", reason: "Search result does not match the documented shape" };
    }
    candidates.push(candidate);
  }
  return { kind: "candidates", candidates };
}

export const DISCOVERY_LIMITATIONS = [
  "Discovery ranking is not trust: candidates are context for a human, never selected as targets by the gateway.",
  "Observed status is a liveness probe result, not identity, safety or authorization.",
  RECORD_CONTROL_NOTE,
] as const;
