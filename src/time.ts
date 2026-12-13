// Strict ISO 8601 UTC instants.
//
// One validator, used by every signed document that carries a timestamp
// (assessor verdicts, trust-config snapshots). It is deliberately strict:
//
//   exactly `YYYY-MM-DDTHH:MM:SS.sssZ`
//
// A lenient date parser accepts `2026-02-30` and rolls it into March; a
// timestamp that silently means a different moment is a timestamp that binds
// nothing reproducible. UTC only, and only the `Z` form: an offset like
// `+03:00` denotes the same instant but is a different string, and two
// implementations writing "the same" time differently would produce different
// signed bytes.
//
// FUTURE TIMESTAMPS ARE ALLOWED by this validator. It validates FORM, not
// trustworthiness of the instant: there is no trusted-time authority here, so
// refusing a future timestamp would only punish clock skew. A caller that has
// an evaluation instant (the trust snapshot) compares against it separately.

/**
 * True when `value` is a strict ISO 8601 UTC instant with milliseconds.
 */
export function isValidUtcInstant(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return false;
  // Round-trip: `Date.parse` accepts impossible calendar dates by rolling them
  // over, so the only reliable check is that the exact string comes back.
  return new Date(parsed).toISOString() === value;
}
