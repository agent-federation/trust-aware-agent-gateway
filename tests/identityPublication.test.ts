// Identity publication v0 parsing, binding and profile-reference tests
// (Issue #89/#90, Slice 2).

import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import path from "node:path";
import { defaultUiaRoot, loadUia, type UiaModule } from "../src/adapters/uiaAdapter.js";
import { canonicalizeToBytes } from "../src/canonical.js";
import { IDENTITY_PUBLICATION_PATH } from "../src/federationFetch.js";
import {
  checkIdentityBinding,
  deriveIdentityHomeDomain,
  extractIdentityProfileRef,
  homeDomainFromPublicationUrl,
  IDENTITY_PUBLICATION_FORMAT,
  IDENTITY_PUBLICATION_MAX_BYTES,
  type IdentityPublicationFailureReason,
  parseIdentityPublication,
} from "../src/identityPublication.js";
import { profileBytesOf } from "../src/participantProfile.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const UIA_ROOT_STRING = typeof UIA_ROOT === "string" ? UIA_ROOT : null;
const UIA_AVAILABLE =
  UIA_ROOT_STRING !== null && (await Bun.file(path.join(UIA_ROOT_STRING, "src", "index.ts")).exists());
const uia: UiaModule | null = UIA_AVAILABLE ? await loadUia(REPO_ROOT, { uiaRoot: UIA_ROOT_STRING }) : null;
const uiaTest = test.skipIf(!UIA_AVAILABLE);

const BASE_TIME = 1_800_000_000_000;
const HOME_DOMAIN = "participant.example";
const PARTICIPANT_ID = `participant:${HOME_DOMAIN}`;
const VERSION_ID = "idv:participant.example@1";
const PROFILE_REF = `urn:agent-federation:profile:sha256:${"a".repeat(64)}`;

function requireUia(): UiaModule {
  if (uia === null) throw new Error("UIA checkout unavailable");
  return uia;
}

function participantRecord(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: PARTICIPANT_ID,
    kind: "AGENT",
    home_domain: HOME_DOMAIN,
    registered_at: BASE_TIME - 60_000,
    ...overrides,
  };
}

function descriptor(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: VERSION_ID,
    participant_id: PARTICIPANT_ID,
    version_label: "1.0.0",
    version_scheme: "SEMVER_2",
    declared_protocols: ["mcp", PROFILE_REF],
    public_credentials: [
      {
        credential_id: "cred:identity-publication-test",
        issuer_domain: `domain:${HOME_DOMAIN}`,
        usage: ["AUTHENTICATION"],
        algorithm_family: "ed25519",
        public_key_canonical: Buffer.alloc(32, 7).toString("base64url"),
        not_before: BASE_TIME - 60_000,
      },
    ],
    lineage: [],
    published_at: BASE_TIME - 60_000,
    ...overrides,
  };
}

function publicationEnvelope(
  participant: Record<string, unknown> = participantRecord(),
  version: Record<string, unknown> = descriptor(),
): Record<string, unknown> {
  return {
    format: IDENTITY_PUBLICATION_FORMAT,
    participant_record: participant,
    identity_version_descriptor: version,
  };
}

function publicationBytes(value: unknown = publicationEnvelope()): Uint8Array {
  return profileBytesOf(JSON.stringify(value));
}

describe("identity publication URL and home_domain derivation", () => {
  test("derives participant:<home_domain> and validates the home_domain hostname", () => {
    expect(deriveIdentityHomeDomain("participant:participant.example")).toEqual({
      ok: true,
      homeDomain: "participant.example",
      publicationUrl: `https://participant.example${IDENTITY_PUBLICATION_PATH}`,
    });
    for (const candidate of [
      "",
      "participant:",
      "participants:participant.example",
      "participant:https://participant.example",
      "participant:participant.example/path",
      "participant:participant.example:443",
      "participant:user@participant.example",
      "participant:localhost",
      "participant:127.0.0.1",
      "participant:bad..example",
    ]) {
      expect(deriveIdentityHomeDomain(candidate), candidate).toEqual({
        ok: false,
        reason: "identity_url_invalid",
      });
    }
  });

  test("publication URL must be the fixed HTTPS URL on the fetched host", () => {
    expect(homeDomainFromPublicationUrl(`https://participant.example${IDENTITY_PUBLICATION_PATH}`)).toEqual({
      ok: true,
      homeDomain: "participant.example",
      publicationUrl: `https://participant.example${IDENTITY_PUBLICATION_PATH}`,
    });
    for (const candidate of [
      `http://participant.example${IDENTITY_PUBLICATION_PATH}`,
      `https://participant.example/.well-known/agent-federation/other.json`,
      `https://participant.example${IDENTITY_PUBLICATION_PATH}?x=1`,
      `https://participant.example${IDENTITY_PUBLICATION_PATH}#x`,
      `https://user:pass@participant.example${IDENTITY_PUBLICATION_PATH}`,
      `https://participant.example:8443${IDENTITY_PUBLICATION_PATH}`,
      "not a url",
    ]) {
      expect(homeDomainFromPublicationUrl(candidate), candidate).toEqual({
        ok: false,
        reason: "identity_url_invalid",
      });
    }
  });
});

describe("identity publication strict parsing", () => {
  uiaTest("valid envelope yields validated records, UIA §7.1 descriptorHash and canonical digest", () => {
    const participant = participantRecord();
    const version = descriptor();
    const bytes = publicationBytes(publicationEnvelope(participant, version));
    const parsed = parseIdentityPublication(bytes, requireUia());
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.format).toBe(IDENTITY_PUBLICATION_FORMAT);
    expect(parsed.participant.id).toBe(PARTICIPANT_ID);
    expect(parsed.descriptor.id).toBe(VERSION_ID);
    expect(parsed.descriptorHash).toBe(requireUia().descriptorHash(version));
    const expectedHex = createHash("sha256")
      .update(
        canonicalizeToBytes({
          format: IDENTITY_PUBLICATION_FORMAT,
          participant_record: participant,
          identity_version_descriptor: version,
        }),
      )
      .digest("hex");
    expect(parsed.publicationDigest).toBe(`urn:hash:sha256:${expectedHex}`);
  });

  uiaTest("unknown fields, bad format, duplicate keys, depth, encoding and size are refused", () => {
    const library = requireUia();
    const cases: readonly {
      readonly label: string;
      readonly bytes: Uint8Array;
      readonly reason: IdentityPublicationFailureReason;
    }[] = [
      {
        label: "unknown envelope field",
        bytes: publicationBytes({ ...publicationEnvelope(), extra: true }),
        reason: "identity_publication_invalid",
      },
      {
        label: "wrong format",
        bytes: publicationBytes({
          ...publicationEnvelope(),
          format: "agent-federation/identity-publication/v9",
        }),
        reason: "identity_publication_invalid",
      },
      {
        label: "missing records",
        bytes: publicationBytes({ format: IDENTITY_PUBLICATION_FORMAT }),
        reason: "identity_publication_invalid",
      },
      {
        label: "invalid json",
        bytes: publicationBytes("not json"),
        reason: "identity_publication_invalid",
      },
      {
        label: "duplicate key",
        bytes: profileBytesOf(
          `{"format":"${IDENTITY_PUBLICATION_FORMAT}","format":"${IDENTITY_PUBLICATION_FORMAT}","participant_record":{"id":"x"},"identity_version_descriptor":{"id":"y"}}`,
        ),
        reason: "identity_publication_invalid",
      },
      {
        label: "BOM",
        bytes: profileBytesOf(`\uFEFF${JSON.stringify(publicationEnvelope())}`),
        reason: "identity_publication_invalid",
      },
      {
        label: "invalid utf8",
        bytes: new Uint8Array([0xff, 0xfe]),
        reason: "identity_publication_invalid",
      },
      {
        label: "too deep",
        bytes: publicationBytes({
          ...publicationEnvelope(),
          participant_record: {
            ...participantRecord(),
            extra: { a: { b: { c: { d: { e: { f: { g: 1 } } } } } } },
          },
        }),
        reason: "identity_publication_invalid",
      },
      {
        label: "oversized",
        bytes: new Uint8Array(IDENTITY_PUBLICATION_MAX_BYTES + 1),
        reason: "identity_publication_invalid",
      },
      {
        label: "unknown participant record field",
        bytes: publicationBytes(publicationEnvelope(participantRecord({ extra: true }), descriptor())),
        reason: "participant_record_invalid",
      },
      {
        label: "invalid descriptor field",
        bytes: publicationBytes(
          publicationEnvelope(participantRecord(), descriptor({ public_credentials: "not-an-array" })),
        ),
        reason: "identity_descriptor_invalid",
      },
    ];
    for (const item of cases) {
      expect(parseIdentityPublication(item.bytes, library), item.label).toEqual({
        ok: false,
        reason: item.reason,
      });
    }
  });
});

describe("identity binding rule", () => {
  const base = {
    homeDomain: HOME_DOMAIN,
    participantId: PARTICIPANT_ID,
    identityVersionId: VERSION_ID,
    participant: participantRecord(),
    descriptor: descriptor(),
  };

  test("accepts the exact pilot binding", () => {
    expect(checkIdentityBinding(base)).toEqual({ ok: true });
  });

  test("rejects host/home_domain, participant_id, participant id and descriptor owner mismatch", () => {
    expect(
      checkIdentityBinding({
        ...base,
        participant: participantRecord({ home_domain: "attacker.example" }),
      }),
    ).toEqual({ ok: false, reason: "identity_domain_mismatch" });
    expect(
      checkIdentityBinding({
        ...base,
        participantId: "participant:victim.example",
      }),
    ).toEqual({ ok: false, reason: "identity_domain_mismatch" });
    expect(
      checkIdentityBinding({
        ...base,
        participant: participantRecord({ id: "participant:victim.example" }),
      }),
    ).toEqual({ ok: false, reason: "identity_domain_mismatch" });
    expect(
      checkIdentityBinding({
        ...base,
        descriptor: descriptor({ participant_id: "participant:victim.example" }),
      }),
    ).toEqual({ ok: false, reason: "identity_domain_mismatch" });
    expect(
      checkIdentityBinding({
        ...base,
        participantId: `participant:${HOME_DOMAIN.toUpperCase()}`,
      }),
    ).toEqual({ ok: false, reason: "identity_domain_mismatch" });
  });

  test("rejects a descriptor id that does not match the requested identity_version_id", () => {
    expect(
      checkIdentityBinding({
        ...base,
        identityVersionId: "idv:participant.example@2",
      }),
    ).toEqual({ ok: false, reason: "identity_version_mismatch" });
  });
});

describe("identity descriptor profile reference", () => {
  test("requires exactly one well-formed profile hash reference in declared_protocols", () => {
    expect(extractIdentityProfileRef(["mcp", PROFILE_REF])).toEqual({
      ok: true,
      profileHashRef: PROFILE_REF,
    });
    expect(extractIdentityProfileRef(["mcp"])).toEqual({
      ok: false,
      reason: "identity_profile_ref_missing",
    });
    expect(
      extractIdentityProfileRef([PROFILE_REF, `urn:agent-federation:profile:sha256:${"b".repeat(64)}`]),
    ).toEqual({ ok: false, reason: "identity_profile_ref_ambiguous" });
    expect(extractIdentityProfileRef([PROFILE_REF, PROFILE_REF])).toEqual({
      ok: false,
      reason: "identity_profile_ref_ambiguous",
    });
    expect(extractIdentityProfileRef(["urn:agent-federation:profile:sha256:not-hex"])).toEqual({
      ok: false,
      reason: "profile_ref_invalid",
    });
  });
});
