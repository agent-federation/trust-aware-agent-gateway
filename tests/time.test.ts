// `src/time.ts` — strict ISO 8601 UTC instants.
//
// This module existed without a test, and the repository-invariant check
// (Issue #74) is what noticed: `AGENTS.md` says `tests/` mirrors `src/`, and an
// untested module is the ordinary way an invariant quietly stops being enforced.
//
// The validator is small and looks obviously right, which is exactly why it
// deserves tests: a lenient date parser accepts `2026-02-30` and rolls it into
// March, and a timestamp that silently means a different moment binds nothing
// reproducible in a signed document.

import { describe, expect, test } from "bun:test";
import { isValidUtcInstant } from "../src/time.js";

describe("isValidUtcInstant", () => {
  test("accepts a canonical UTC instant", () => {
    expect(isValidUtcInstant("2026-12-13T00:00:00.000Z")).toBe(true);
  });

  test("accepts a future instant on purpose", () => {
    // The module documents this: it validates FORM, not trustworthiness of the
    // instant. There is no trusted-time authority here, so refusing a future
    // timestamp would only punish clock skew.
    expect(isValidUtcInstant("2099-01-01T00:00:00.000Z")).toBe(true);
  });

  test("refuses an impossible calendar date instead of rolling it over", () => {
    // `Date.parse("2026-02-30T…")` returns a March date; the round-trip check is
    // what turns that into a refusal.
    expect(isValidUtcInstant("2026-02-30T00:00:00.000Z")).toBe(false);
    expect(isValidUtcInstant("2026-13-01T00:00:00.000Z")).toBe(false);
  });

  test("refuses anything that is not exactly the canonical form", () => {
    for (const value of [
      "2026-12-13T00:00:00Z", // no milliseconds
      "2026-12-13T00:00:00.000+03:00", // offset: same instant, different bytes
      "2026-12-13 00:00:00.000Z", // space instead of T
      "2026-12-13T00:00:00.000", // no zone
      "",
      "not a date",
    ]) {
      expect(isValidUtcInstant(value), value).toBe(false);
    }
  });

  test("refuses a timestamp whose fields are out of range", () => {
    expect(isValidUtcInstant("2026-12-13T25:00:00.000Z")).toBe(false);
    expect(isValidUtcInstant("2026-12-13T00:60:00.000Z")).toBe(false);
    expect(isValidUtcInstant("2026-12-13T00:00:61.000Z")).toBe(false);
  });
});
