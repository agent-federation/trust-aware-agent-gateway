// Live Wellknown candidates in the hosted demo (separate from the core demo).
//
// The core demo is network-free by design: the three delegation scenarios run on
// the fixture bundle, so a judge on bad wifi sees the same decisions as one on a
// good connection. That promise is kept here by putting live discovery on its own
// route, behind its own switch, and never letting it reach the evaluation path.
//
// WHAT THIS SHOWS, AND WHAT IT DOES NOT
// `discover_agents` returns ranked, evidence-labelled candidates from the real
// Wellknown index: `declared` is what the publisher claims, `observed` is what
// Wellknown actually saw. Ranking is not trust and discovery never selects a
// target — the page says so next to the data, because a list of agents with green
// status dots invites exactly the wrong reading.
//
// FAILURE IS A STATE, NOT AN ERROR
// If the service is slow, rate-limited or unreachable, the route reports
// `unavailable` with the reason. It never falls back to cached or invented data,
// and it never turns a network problem into a finding about an agent.

import {
  type DiscoveredCandidate,
  type DiscoveryOutcome,
  searchLiveCandidates,
} from "./adapters/wellknownLive.js";

/** Switch for live discovery in the hosted demo. Off unless set explicitly. */
export const LIVE_DISCOVERY_FLAG = "GATEWAY_WELLKNOWN_LIVE";

/**
 * Second switch, required only by the hosted demo's startup check.
 *
 * It exists so "the core demo is network-free" stays a decision someone made
 * rather than a default: enabling a live index next to deterministic scenarios
 * is a deliberate act, and the acknowledgement is where that happens.
 */
export const LIVE_DISCOVERY_ACK_FLAG = "GATEWAY_WELLKNOWN_LIVE_ACK";

/** Enabled only when explicitly opted in; anything else is off. */
export function liveDiscoveryEnabled(env: Record<string, string | undefined> = process.env): boolean {
  return env[LIVE_DISCOVERY_FLAG] === "1";
}

/**
 * The shaped payload the page renders.
 *
 * Deliberately flat and JSON-safe: the browser must not have to know about the
 * adapter's types, and the field names are the ones a reader can act on.
 */
export interface LiveCandidateView {
  readonly handle: string;
  readonly name: string;
  readonly kind: string;
  /** What the publisher says about itself. Claims, not facts. */
  readonly declared: {
    readonly publisher: string;
    readonly protocols: readonly string[];
    readonly categories: readonly string[];
  };
  /** What Wellknown observed. Liveness is an observation about reachability. */
  readonly observed: {
    readonly status: string;
    readonly reason: string;
  };
  readonly summary: string;
}

export interface LiveCandidatesPayload {
  readonly outcome: DiscoveryOutcome["kind"];
  /** Present when `outcome === "candidates"`. */
  readonly candidates?: readonly LiveCandidateView[];
  /** Present when discovery did not produce candidates. */
  readonly reason?: string;
  /** Always present: the limits a reader must apply to this data. */
  readonly limitations: readonly string[];
  /** Always present: which index answered. */
  readonly source: string;
  /** ISO instant the read happened. Informational, not evidence. */
  readonly readAt: string;
}

/**
 * The limits of this data, stated in the payload rather than only in docs.
 *
 * These are not boilerplate: a list of agents ranked by a search index is the
 * easiest thing in this project to misread as an endorsement, and the payload
 * travels without the README.
 */
export const LIVE_LIMITATIONS: readonly string[] = Object.freeze([
  "Ranking is not trust. The index orders by relevance and observed liveness; it does not vouch for any agent.",
  "Discovery never selects a target. `evaluate_delegation` takes an explicit targetRef and does not read this list.",
  "`declared` is publisher metadata: whatever the agent says about itself, unverified unless noted.",
  "`observed.status: live` means Wellknown last saw it respond, not that it will respond now.",
  "This list comes from a public index over the network; it is independent of the gateway's evaluation evidence.",
]);

function toView(candidate: DiscoveredCandidate): LiveCandidateView {
  return {
    handle: candidate.handle,
    name: candidate.displayName,
    kind: candidate.kind,
    declared: {
      publisher: candidate.declared.publisher,
      protocols: [...candidate.declared.protocols],
      categories: [...candidate.declared.categories],
    },
    observed: {
      status: candidate.observed.status,
      reason: candidate.observed.reason,
    },
    summary: candidate.summary,
  };
}

/**
 * Runs a live search and shapes the result for the page.
 *
 * Exactly one network read per request, bounded by the adapter's own timeout and
 * response-size cap. No caching: a cached "live" status is precisely the kind of
 * stale claim this feature exists to show honestly.
 */
export async function liveCandidates(
  query: string,
  limit: number,
  search: (query: string, config: object, limit: number) => Promise<DiscoveryOutcome> = defaultSearch(),
  now: () => number = Date.now,
): Promise<LiveCandidatesPayload> {
  const readAt = new Date(now()).toISOString();
  const outcome = await search(query, {}, limit);

  if (outcome.kind !== "candidates") {
    return {
      outcome: outcome.kind,
      reason: outcome.reason,
      limitations: LIVE_LIMITATIONS,
      source: "wellknown.network (public index)",
      readAt,
    };
  }
  return {
    outcome: "candidates",
    candidates: outcome.candidates.map(toView),
    limitations: LIVE_LIMITATIONS,
    source: "wellknown.network (public index)",
    readAt,
  };
}

/** The real client. This module is loaded only by the live route. */
function defaultSearch(): typeof searchLiveCandidates {
  return searchLiveCandidates;
}
