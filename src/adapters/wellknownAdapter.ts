// Wellknown fixture adapter (Issue #9, Slice 4).
//
// Fixture-first only: no network in this slice. A Wellknown observation is
// optional supplementary discovery/observation evidence. It never satisfies
// UIA identity/provenance requirements and never affects the decision.
//
// Frozen mapping (Issue #9):
// - not requested                                   -> not_requested
// - fresh live observation                          -> ok (supplementary)
// - stale observation (outside freshness window)    -> unknown
// - malformed fixture                               -> error
// - rate-limited / unreachable fixture source       -> unavailable
//
// Naming is deliberately neutral: `record_control_verified` means control of
// the record was proven, not runtime identity. Every produced check carries
// that caveat in its diagnostics.

import { makeCheck } from "../evidence.js";
import type { EvidenceCheck } from "../types.js";

export const WELLKNOWN_SOURCE = "wellknown-fixture";

/** Observation is fresh for this many milliseconds after observed_at. */
export const FRESHNESS_WINDOW_MS = 10 * 60 * 1000;

export const RECORD_CONTROL_NOTE = "record_control_verified means control of record, not runtime identity";

export type WellknownFixtureStatus = "live" | "recently_observed" | "rate_limited" | "unreachable";

export interface WellknownObservationFixture {
  readonly handle: string;
  readonly fixtureStatus: WellknownFixtureStatus | "malformed";
  /** Declared — publisher/upstream statements; untrusted metadata. */
  readonly declared: { readonly capabilities: readonly string[] };
  /** Derived — Wellknown capability mapping/confidence; untrusted metadata. */
  readonly derived: { readonly confidence: number };
  /** Observed — Wellknown measurements, with observation time. */
  readonly observed: {
    readonly endpointResponded: boolean;
    readonly latencyMs?: number;
    readonly observedAt: number;
  };
  /** Verification — publisher control of the record, not runtime identity. */
  readonly recordControl: { readonly recordControlVerified: boolean; readonly method: string };
}

export interface WellknownFixtureSource {
  /** Returns the fixture for a handle, or null when the source has none. */
  readonly fetch: (handle: string) => WellknownObservationFixture | null;
  /** True when the fixture source itself reported rate limiting / unreachability. */
  readonly unavailable?: boolean;
}

export interface WellknownEvaluationInput {
  /** Whether the request asked for discovery/observation context at all. */
  readonly requested: boolean;
  /** Optional Wellknown handle from the target registry entry. */
  readonly handle?: string;
  /** Deterministic fixture source (tests/demo); never the network in this slice. */
  readonly source: WellknownFixtureSource;
  /** Evaluation instant used for freshness, in milliseconds since epoch. */
  readonly evaluatedAt: number;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isWellknownFixture(value: unknown): value is WellknownObservationFixture {
  if (value === null || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  if (typeof record.handle !== "string" || record.handle.length === 0) return false;
  if (
    !["live", "recently_observed", "rate_limited", "unreachable", "malformed"].includes(
      String(record.fixtureStatus),
    )
  ) {
    return false;
  }
  const declared = record.declared as Record<string, unknown> | undefined;
  if (declared === undefined || !Array.isArray(declared.capabilities)) return false;
  const derived = record.derived as Record<string, unknown> | undefined;
  if (derived === undefined || !isFiniteNumber(derived.confidence)) return false;
  const observed = record.observed as Record<string, unknown> | undefined;
  if (
    observed === undefined ||
    typeof observed.endpointResponded !== "boolean" ||
    !isFiniteNumber(observed.observedAt)
  ) {
    return false;
  }
  const control = record.recordControl as Record<string, unknown> | undefined;
  return (
    control !== undefined &&
    typeof control.recordControlVerified === "boolean" &&
    typeof control.method === "string"
  );
}

/**
 * Maps one fixture-backed Wellknown evaluation to the normalized
 * discovery_observation check. Deterministic and network-free.
 */
export function evaluateWellknownObservation(input: WellknownEvaluationInput): EvidenceCheck {
  if (!input.requested || input.handle === undefined) {
    return makeCheck({
      check: "discovery_observation",
      status: "not_requested",
      source: WELLKNOWN_SOURCE,
      diagnostics: ["Discovery/observation context was not requested."],
    });
  }
  if (input.source.unavailable === true) {
    return makeCheck({
      check: "discovery_observation",
      status: "unavailable",
      source: WELLKNOWN_SOURCE,
      diagnostics: [
        "Fixture source is rate-limited or unreachable; observation is not positive evidence.",
        RECORD_CONTROL_NOTE,
      ],
      evidenceRefs: [`handle:${input.handle}`],
    });
  }
  const fixture = input.source.fetch(input.handle);
  if (fixture === null) {
    return makeCheck({
      check: "discovery_observation",
      status: "unknown",
      source: WELLKNOWN_SOURCE,
      diagnostics: [`No fixture record for handle ${input.handle}.`, RECORD_CONTROL_NOTE],
      evidenceRefs: [`handle:${input.handle}`],
    });
  }
  if (!isWellknownFixture(fixture)) {
    return makeCheck({
      check: "discovery_observation",
      status: "error",
      source: WELLKNOWN_SOURCE,
      diagnostics: ["Fixture record is malformed; it cannot be interpreted safely.", RECORD_CONTROL_NOTE],
      evidenceRefs: [`handle:${input.handle}`],
    });
  }
  const stale = input.evaluatedAt - fixture.observed.observedAt > FRESHNESS_WINDOW_MS;
  const observedNote =
    fixture.fixtureStatus === "live" || fixture.fixtureStatus === "recently_observed"
      ? `Endpoint responded under the observation method${fixture.observed.latencyMs === undefined ? "" : ` (${String(fixture.observed.latencyMs)} ms)`}.`
      : `Fixture observation state: ${fixture.fixtureStatus}; no usable endpoint observation.`;
  const metadataNote = `declared capabilities are untrusted metadata: [${fixture.declared.capabilities.join(", ")}]; derived confidence ${String(fixture.derived.confidence)} is not trust.`;
  if (stale) {
    return makeCheck({
      check: "discovery_observation",
      status: "unknown",
      source: WELLKNOWN_SOURCE,
      diagnostics: ["Observation is stale; it is not positive evidence.", observedNote, RECORD_CONTROL_NOTE],
      evidenceRefs: [`handle:${input.handle}`, `observedAt:${String(fixture.observed.observedAt)}`],
    });
  }
  if (fixture.fixtureStatus === "rate_limited" || fixture.fixtureStatus === "unreachable") {
    return makeCheck({
      check: "discovery_observation",
      status: "unavailable",
      source: WELLKNOWN_SOURCE,
      diagnostics: [observedNote, RECORD_CONTROL_NOTE],
      evidenceRefs: [`handle:${input.handle}`],
    });
  }
  if (fixture.fixtureStatus === "malformed") {
    return makeCheck({
      check: "discovery_observation",
      status: "error",
      source: WELLKNOWN_SOURCE,
      diagnostics: ["Fixture record is malformed; it cannot be interpreted safely.", RECORD_CONTROL_NOTE],
      evidenceRefs: [`handle:${input.handle}`],
    });
  }
  return makeCheck({
    check: "discovery_observation",
    status: "ok",
    source: WELLKNOWN_SOURCE,
    diagnostics: [
      observedNote,
      metadataNote,
      `record_control_verified=${String(fixture.recordControl.recordControlVerified)} via ${fixture.recordControl.method}`,
      RECORD_CONTROL_NOTE,
    ],
    evidenceRefs: [`handle:${input.handle}`, `observedAt:${String(fixture.observed.observedAt)}`],
  });
}
