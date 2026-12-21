// Participant Profile v0 strict parsing, schema and canonical URN tests
// (agent-federation/.github#78 parity for Issue #87).
//
// Fixtures under fixtures/profile/ are copied from the merged control-plane
// spec known answers (agent-federation/.github commit 239e48f:
// specs/profile/fixtures/known-answers.json and the three referenced profiles).
// The positive cases prove the gateway computes the same URN from the
// pretty-printed published bytes, not from a raw-byte digest.

import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import {
  canonicalProfileFromBytes,
  findDuplicateJsonKey,
  hashProfileDocument,
  isProfileHashRef,
  PROFILE_CONTENT_REASONS,
  PROFILE_HASH_PREFIX,
  PROFILE_MAX_BYTES,
  PROFILE_MAX_DEPTH,
  PROFILE_MAX_HASH_REF_LENGTH,
  PROFILE_MEDIA_TYPE,
  PROFILE_VERSION,
  parseStrictJson,
  profileBytesOf,
  validateProfileDocument,
} from "../src/participantProfile.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const FIXTURE_DIR = path.join(REPO_ROOT, "fixtures", "profile");

const FIXTURE_FILES: Record<string, string> = {
  minimal: "minimal.json",
  "it-start": "it-start.json",
  "superagent-agent-federation": "superagent-agent-federation.profile.json",
};

interface KnownAnswer {
  readonly id: string;
  readonly file: string;
  readonly canonical: string;
  readonly sha256: string;
  readonly urn: string;
}

function readKnownAnswers(): {
  readonly profile_version: string;
  readonly canonicalization: string;
  readonly hash_algorithm: string;
  readonly urn_prefix: string;
  readonly fixtures: readonly KnownAnswer[];
} {
  return JSON.parse(readFileSync(path.join(FIXTURE_DIR, "known-answers.json"), "utf8")) as {
    profile_version: string;
    canonicalization: string;
    hash_algorithm: string;
    urn_prefix: string;
    fixtures: KnownAnswer[];
  };
}

function minimalDocument(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    profile_version: "0.1.0",
    role: "worker",
    capabilities: [],
    interfaces: [],
    constraints: {},
    ...overrides,
  };
}

function bytesOf(value: unknown, pretty = false): Uint8Array {
  return profileBytesOf(JSON.stringify(value, null, pretty ? 2 : undefined));
}

describe("profile v0 constants and reference validation", () => {
  test("limits and media type match the merged spec", () => {
    expect(PROFILE_VERSION).toBe("0.1.0");
    expect(PROFILE_MEDIA_TYPE).toBe("application/json");
    expect(PROFILE_HASH_PREFIX).toBe("urn:agent-federation:profile:sha256:");
    expect(PROFILE_MAX_BYTES).toBe(16_384);
    expect(PROFILE_MAX_DEPTH).toBe(8);
    expect(PROFILE_MAX_HASH_REF_LENGTH).toBeGreaterThanOrEqual(PROFILE_HASH_PREFIX.length + 64);
    expect(PROFILE_CONTENT_REASONS).toContain("profile_invalid_encoding");
    expect(PROFILE_CONTENT_REASONS).toContain("profile_invalid_json");
    expect(PROFILE_CONTENT_REASONS).toContain("profile_content_type_invalid");
  });

  test("profile hash references are strict lowercase sha256 URNs", () => {
    const digest = createHash("sha256").update("x").digest("hex");
    const good = `${PROFILE_HASH_PREFIX}${digest}`;
    expect(isProfileHashRef(good)).toBe(true);
    for (const bad of [
      good.toUpperCase(),
      good.replace("sha256:", "sha512:"),
      good.slice(0, -1),
      `${good}0`,
      "not-a-urn",
      "",
      42,
      null,
    ]) {
      expect(isProfileHashRef(bad), String(bad)).toBe(false);
    }
  });
});

describe("profile v0 known-answer parity (.github#78)", () => {
  test("metadata matches the merged known-answer manifest", () => {
    const known = readKnownAnswers();
    expect(known.profile_version).toBe("0.1.0");
    expect(known.canonicalization).toBe("RFC8785-JCS");
    expect(known.hash_algorithm).toBe("sha256");
    expect(known.urn_prefix).toBe(PROFILE_HASH_PREFIX);
    expect(known.fixtures.map((fixture) => fixture.id).sort()).toEqual(
      ["it-start", "minimal", "superagent-agent-federation"].sort(),
    );
  });

  test("pretty-printed published bytes reproduce canonical string, SHA-256 and URN", () => {
    const known = readKnownAnswers();
    for (const fixture of known.fixtures) {
      const fileName = FIXTURE_FILES[fixture.id];
      expect(fileName, fixture.id).toBeDefined();
      if (fileName === undefined) continue;
      const raw = readFileSync(path.join(FIXTURE_DIR, fileName));
      const result = canonicalProfileFromBytes(new Uint8Array(raw));
      expect(result.ok, fixture.id).toBe(true);
      if (!result.ok) continue;
      expect(result.canonical).toBe(fixture.canonical);
      expect(result.sha256).toBe(fixture.sha256);
      expect(result.urn).toBe(fixture.urn);
      expect(createHash("sha256").update(result.canonicalBytes).digest("hex")).toBe(fixture.sha256);
      // The raw served bytes are pretty-printed and must NOT be what is hashed.
      expect(createHash("sha256").update(raw).digest("hex")).not.toBe(fixture.sha256);
      expect(isProfileHashRef(result.urn)).toBe(true);
    }
  });

  test("whitespace and property order do not change the URN", () => {
    const pretty = bytesOf(minimalDocument(), true);
    const compactReordered = profileBytesOf(
      '{"constraints":{},"interfaces":[],"capabilities":[],"role":"worker","profile_version":"0.1.0"}',
    );
    const left = canonicalProfileFromBytes(pretty);
    const right = canonicalProfileFromBytes(compactReordered);
    expect(left.ok).toBe(true);
    expect(right.ok).toBe(true);
    if (left.ok && right.ok) expect(left.urn).toBe(right.urn);
    const digest = hashProfileDocument(minimalDocument());
    expect(digest.urn).toBe(
      "urn:agent-federation:profile:sha256:0254711ef2e041a83b99cde262cd4d9f5d86251c268dee04877abda823ff5b78",
    );
  });
});

describe("strict JSON boundary", () => {
  test("detects duplicate member names including escape-equivalent names", () => {
    expect(findDuplicateJsonKey('{"a":1,"a":2}')).toContain("duplicate");
    expect(findDuplicateJsonKey('{"a":1,"\\u0061":2}')).toContain("duplicate");
    expect(findDuplicateJsonKey('{"a":{"b":1,"b":2}}')).toContain("duplicate");
    expect(findDuplicateJsonKey('{"a":[1,2],"b":{"c":3}}')).toBeUndefined();
    expect(parseStrictJson('{"a":1,"a":2}').ok).toBe(false);
    expect(parseStrictJson("{").ok).toBe(false);
    expect(parseStrictJson('{"a":1}').ok).toBe(true);
  });

  test("rejects BOM, invalid UTF-8, duplicate keys and malformed JSON", () => {
    const bomBytes = new Uint8Array([0xef, 0xbb, 0xbf, ...profileBytesOf(JSON.stringify(minimalDocument()))]);
    expect(canonicalProfileFromBytes(bomBytes)).toEqual({
      ok: false,
      reason: "profile_invalid_encoding",
    });
    expect(canonicalProfileFromBytes(new Uint8Array([0xff, 0xfe, 0x7b, 0x7d]))).toEqual({
      ok: false,
      reason: "profile_invalid_encoding",
    });
    expect(
      canonicalProfileFromBytes(
        profileBytesOf(
          '{"profile_version":"0.1.0","role":"worker","role":"gateway","capabilities":[],"interfaces":[],"constraints":{}}',
        ),
      ),
    ).toEqual({ ok: false, reason: "profile_invalid_json" });
    expect(canonicalProfileFromBytes(profileBytesOf("{not json"))).toEqual({
      ok: false,
      reason: "profile_invalid_json",
    });
    expect(canonicalProfileFromBytes(profileBytesOf('{"a":"\\ud800"}'))).toEqual({
      ok: false,
      reason: "profile_invalid_json",
    });
  });

  test("rejects oversized documents and excessive nesting depth", () => {
    const oversized = new Uint8Array(PROFILE_MAX_BYTES + 1);
    oversized.fill(0x20);
    expect(canonicalProfileFromBytes(oversized)).toEqual({
      ok: false,
      reason: "profile_body_too_large",
    });

    let nested: unknown = "x";
    for (let depth = 0; depth < PROFILE_MAX_DEPTH; depth += 1) nested = [nested];
    const deepBytes = bytesOf(minimalDocument({ description: nested }));
    expect(canonicalProfileFromBytes(deepBytes).ok).toBe(false);
    const deep = canonicalProfileFromBytes(deepBytes);
    if (!deep.ok) expect(["profile_too_deep", "profile_schema_invalid"]).toContain(deep.reason);
  });
});

describe("profile v0 schema and declaration boundary", () => {
  test("accepts a valid minimal document", () => {
    expect(validateProfileDocument(minimalDocument())).toEqual([]);
    expect(canonicalProfileFromBytes(bytesOf(minimalDocument())).ok).toBe(true);
  });

  test("rejects unknown fields, wrong version and forbidden declaration content", () => {
    expect(validateProfileDocument(minimalDocument({ unexpected: true })).length).toBeGreaterThan(0);
    expect(validateProfileDocument(minimalDocument({ profile_version: "0.2.0" })).length).toBeGreaterThan(0);
    for (const field of ["participant_id", "public_key", "credentials", "authority", "acceptance"]) {
      expect(validateProfileDocument(minimalDocument({ [field]: "x" })).length, field).toBeGreaterThan(0);
    }
    expect(
      validateProfileDocument(
        minimalDocument({ description: "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----" }),
      ).length,
    ).toBeGreaterThan(0);
    expect(canonicalProfileFromBytes(bytesOf(minimalDocument({ unexpected: true })))).toEqual({
      ok: false,
      reason: "profile_schema_invalid",
    });
  });

  test("enforces capability/interface/constraint semantics", () => {
    const badCases: Record<string, unknown>[] = [
      minimalDocument({ role: "admin" }),
      minimalDocument({ capabilities: [{ id: "UPPER", description: "x" }] }),
      minimalDocument({
        capabilities: [
          { id: "dup", description: "a" },
          { id: "dup", description: "b" },
        ],
      }),
      minimalDocument({ capabilities: [{ id: "ok", description: "" }] }),
      minimalDocument({ interfaces: [{ protocol: "1bad", endpoint: "https://x" }] }),
      minimalDocument({ interfaces: [{ protocol: "MCP", endpoint: "ftp://x" }] }),
      minimalDocument({
        interfaces: [
          { protocol: "MCP", endpoint: "https://x" },
          { protocol: "mcp", endpoint: "https://x" },
        ],
      }),
      minimalDocument({ constraints: { max_concurrency: -1 } }),
      minimalDocument({ constraints: { max_concurrency: 1.5 } }),
      minimalDocument({ constraints: { data_classes: ["a", "a"] } }),
      minimalDocument({ constraints: { regions: [""] } }),
      minimalDocument({ constraints: { unknown_limit: 1 } }),
    ];
    for (const [index, document] of badCases.entries()) {
      expect(validateProfileDocument(document).length, `case ${String(index)}`).toBeGreaterThan(0);
    }
    const good = minimalDocument({
      name: "full",
      description: "valid declaration",
      capabilities: [{ id: "cap.one:two", description: "x", contract_ref: "spec#1" }],
      interfaces: [{ protocol: "MCP", endpoint: "https://gateway.example/mcp", version: "1" }],
      constraints: {
        max_concurrency: 2,
        data_classes: ["public"],
        regions: ["eu-west-1"],
        rate_limit_hint: "advisory",
      },
    });
    expect(validateProfileDocument(good)).toEqual([]);
  });
});
