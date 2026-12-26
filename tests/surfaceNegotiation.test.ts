// Agent-readable member surfaces (Issue #135, slice A): content negotiation and
// the markdown renderings derived from the directory/declarations page models.

import { describe, expect, test } from "bun:test";
import {
  renderParticipantDeclarationsText,
  renderParticipantDirectoryText,
  serializeParticipantDeclarationsText,
  serializeParticipantDirectoryText,
} from "../src/memberSurfaceText.js";
import type { ParticipantDeclarationsPage } from "../src/participantDeclarations.js";
import type { ParticipantDirectoryPage, ParticipantDirectoryRow } from "../src/participantDirectory.js";
import {
  acceptQuality,
  chooseSurfaceRepresentation,
  MEMBERS_ALTERNATE_LINK,
  strongEtag,
  TEXT_MARKDOWN_CONTENT_TYPE,
  VARY_ACCEPT,
} from "../src/surfaceNegotiation.js";

function directoryRow(overrides: {
  readonly acceptanceId: string;
  readonly participantId: string;
  readonly homeDomain: string;
  readonly subjectVersionId: string;
  readonly acceptedAt: number;
  readonly identityResolvedAt?: number;
}): ParticipantDirectoryRow {
  return {
    acceptanceId: overrides.acceptanceId,
    participantId: overrides.participantId,
    homeDomain: overrides.homeDomain,
    subjectVersionId: overrides.subjectVersionId,
    acceptedAt: overrides.acceptedAt,
    lifecycleState: "ACTIVE",
    identityBasis: "resolved",
    profileUrl: `https://${overrides.homeDomain}/.well-known/agent-federation/profile.json`,
    identityPublicationUrl: `https://${overrides.homeDomain}/.well-known/agent-federation/identity.json`,
    identityPublicationDigest: `urn:hash:sha256:${"a".repeat(64)}`,
    ...(overrides.identityResolvedAt === undefined
      ? {}
      : { identityResolvedAt: overrides.identityResolvedAt }),
  };
}

function directoryPage(): ParticipantDirectoryPage {
  return {
    schemaVersion: "agent-federation/participant-directory/v0",
    snapshot: { acceptances: 3, participants: 2, latestDecidedAt: 1_800_000_000_000 },
    acceptingDomain: "domain:demo.gateway",
    totalAcceptances: 3,
    totalParticipants: 2,
    participants: [
      directoryRow({
        acceptanceId: "acceptance:newest-b",
        participantId: "participant:b.example",
        homeDomain: "b.example",
        subjectVersionId: "idv:b.example@1",
        acceptedAt: 1_800_000_000_000,
        identityResolvedAt: 1_800_000_000_000,
      }),
      directoryRow({
        acceptanceId: "acceptance:middle-a",
        participantId: "participant:a.example",
        homeDomain: "a.example",
        subjectVersionId: "idv:a.example@2",
        acceptedAt: 1_799_999_999_000,
      }),
      directoryRow({
        acceptanceId: "acceptance:oldest-b",
        participantId: "participant:b.example",
        homeDomain: "b.example",
        subjectVersionId: "idv:b.example@1",
        acceptedAt: 1_799_999_998_000,
      }),
    ],
    nextCursor: "next-cursor-token",
    limitations: [
      "One gateway's local view: these are local acceptance records, not a federation-wide registry.",
      "A row is an acceptance, not a person: a participant with two active identity versions appears twice and no version is marked current.",
    ],
  };
}

function declarationsPage(): ParticipantDeclarationsPage {
  return {
    schemaVersion: "agent-federation/participant-declarations/v0",
    snapshot: { acceptances: 2, participants: 1, latestDecidedAt: 1_800_000_000_000 },
    totalAcceptances: 2,
    declarations: [
      {
        acceptanceId: "acceptance:v2",
        participantId: "participant:agents.example",
        subjectVersionId: "idv:agents.example@2",
        homeDomain: "agents.example",
        binding: "identity-publication",
        declared: true,
        role: "worker",
        capabilities: ["b.capability", "a.capability"],
        interfaces: [
          { protocol: "mcp", endpoint: "https://agents.example/mcp", version: "1.0.0" },
          { protocol: "http", endpoint: "https://agents.example/api" },
        ],
        profileDigest: `urn:agent-federation:profile:sha256:${"b".repeat(64)}`,
        resolvedAt: 1_800_000_000_000,
        declarationUnavailable: null,
      },
      {
        acceptanceId: "acceptance:v1",
        participantId: "participant:agents.example",
        subjectVersionId: "idv:agents.example@1",
        homeDomain: "agents.example",
        binding: null,
        declared: false,
        declarationUnavailable: "identity_publication_mismatch",
      },
    ],
    nextCursor: "cursor-2",
    limitations: [
      "A declaration is resolved from the participant's own publications at request time and bound to the accepted identity version; it is a claim, not a guarantee.",
      "declarationUnavailable means this gateway could not establish the declaration; it never means the capability is absent.",
    ],
  };
}

describe("member surface negotiation constants", () => {
  test("names the markdown media type, Vary value and /members alternate link", () => {
    expect(TEXT_MARKDOWN_CONTENT_TYPE).toBe("text/markdown; charset=utf-8");
    expect(VARY_ACCEPT).toBe("Accept");
    expect(MEMBERS_ALTERNATE_LINK).toBe(
      '</federation/participants>; rel="alternate"; type="application/json"',
    );
  });
});

describe("member surface negotiation: Accept q-values and specificity", () => {
  test("no header or a non-matching header is not acceptable", () => {
    expect(acceptQuality(null, "text/markdown")).toBe(0);
    expect(acceptQuality("", "text/markdown")).toBe(0);
    expect(acceptQuality("application/json", "text/markdown")).toBe(0);
  });

  test("explicit type and q-values are honoured, including q=0", () => {
    expect(acceptQuality("text/markdown", "text/markdown")).toBe(1);
    expect(acceptQuality("text/markdown; q=0.8", "text/markdown")).toBe(0.8);
    expect(acceptQuality("text/markdown;q=0", "text/markdown")).toBe(0);
    expect(acceptQuality("text/markdown;q=2", "text/markdown")).toBe(0);
    expect(acceptQuality("TEXT/MARKDOWN;Q=0.5", "text/markdown")).toBe(0.5);
  });

  test("specific ranges override wildcards and q=0 is unacceptable even with */*", () => {
    expect(acceptQuality("text/markdown;q=0, */*", "text/markdown")).toBe(0);
    expect(acceptQuality("text/markdown;q=0, */*", "text/html")).toBe(1);
    expect(acceptQuality("text/markdown;q=0, */*", "application/json")).toBe(1);
    expect(acceptQuality("text/markdown;q=0.9, text/*;q=0.5, */*;q=0.2", "text/markdown")).toBe(0.9);
    expect(acceptQuality("text/*;q=0.5, */*;q=0.2", "text/html")).toBe(0.5);
    expect(acceptQuality("*/*;q=0.2", "application/json")).toBe(0.2);
    expect(acceptQuality("text/markdown;q=0.4, text/markdown;q=0.7", "text/markdown")).toBe(0.7);
  });
});

describe("member surface negotiation: chooseSurfaceRepresentation", () => {
  const params = (query = "") => new URLSearchParams(query);

  test("explicit format=text wins over Accept and q=0", () => {
    expect(
      chooseSurfaceRepresentation(params("format=text"), "application/json", "application/json"),
    ).toEqual({
      ok: true,
      representation: "text",
    });
    expect(chooseSurfaceRepresentation(params("format=text"), "text/markdown;q=0", "text/html")).toEqual({
      ok: true,
      representation: "text",
    });
  });

  test("unknown format values are invalid rather than silently ignored", () => {
    for (const query of ["format=json", "format=", "format=text&format=json"]) {
      const choice = chooseSurfaceRepresentation(params(query), "text/markdown", "application/json");
      expect(choice).toEqual({ ok: false, message: '"format" must be "text".' });
    }
  });

  test("wildcard keeps the route default; explicit markdown negotiates only when it wins", () => {
    expect(chooseSurfaceRepresentation(params(), "*/*", "text/html")).toEqual({
      ok: true,
      representation: "default",
    });
    expect(chooseSurfaceRepresentation(params(), "*/*", "application/json")).toEqual({
      ok: true,
      representation: "default",
    });
    expect(chooseSurfaceRepresentation(params(), "text/markdown", "text/html")).toEqual({
      ok: true,
      representation: "text",
    });
    expect(chooseSurfaceRepresentation(params(), "text/markdown", "application/json")).toEqual({
      ok: true,
      representation: "text",
    });
    expect(chooseSurfaceRepresentation(params(), "text/markdown;q=0", "text/html")).toEqual({
      ok: true,
      representation: "default",
    });
    expect(chooseSurfaceRepresentation(params(), "text/markdown;q=0, */*", "application/json")).toEqual({
      ok: true,
      representation: "default",
    });
    expect(chooseSurfaceRepresentation(params(), "text/markdown, text/html;q=0.9", "text/html")).toEqual({
      ok: true,
      representation: "text",
    });
    expect(chooseSurfaceRepresentation(params(), "text/html, text/markdown;q=0.9", "text/html")).toEqual({
      ok: true,
      representation: "default",
    });
    expect(
      chooseSurfaceRepresentation(params(), "text/markdown, application/json;q=0.9", "application/json"),
    ).toEqual({ ok: true, representation: "text" });
    expect(
      chooseSurfaceRepresentation(params(), "text/markdown, application/json", "application/json"),
    ).toEqual({ ok: true, representation: "default" });
    expect(chooseSurfaceRepresentation(params(), "text/markdown, */*", "text/html")).toEqual({
      ok: true,
      representation: "text",
    });
    expect(chooseSurfaceRepresentation(params(), "text/markdown, */*", "application/json")).toEqual({
      ok: true,
      representation: "text",
    });
    expect(chooseSurfaceRepresentation(params(), "text/markdown, text/html", "text/html")).toEqual({
      ok: true,
      representation: "default",
    });
    expect(
      chooseSurfaceRepresentation(params(), "text/markdown, application/json", "application/json"),
    ).toEqual({ ok: true, representation: "default" });
    expect(chooseSurfaceRepresentation(params(), "text/*", "text/html")).toEqual({
      ok: true,
      representation: "default",
    });
    expect(chooseSurfaceRepresentation(params(), "text/*", "application/json")).toEqual({
      ok: true,
      representation: "text",
    });
    expect(chooseSurfaceRepresentation(params(), "text/markdown;q=0.5, */*;q=0.9", "text/html")).toEqual({
      ok: true,
      representation: "default",
    });
  });
});

describe("member surface negotiation: deterministic text ETags", () => {
  test("strongEtag is quoted SHA-256 over the exact UTF-8 bytes", () => {
    const body = "two rows";
    const etag = strongEtag(body);
    expect(etag).toMatch(/^"[0-9a-f]{64}"$/);
    expect(etag).toBe(strongEtag(new TextEncoder().encode(body)));
    expect(etag).toBe(strongEtag("two rows"));
    expect(strongEtag("two rows!")).not.toBe(etag);
  });
});

describe("member surface text: directory parity", () => {
  test("keeps page rows, API order, nextCursor and limitations, and carries the row facts", () => {
    const page = directoryPage();
    const text = renderParticipantDirectoryText(page);

    const positions = page.participants.map((row) => text.indexOf(`- acceptanceId: \`${row.acceptanceId}\``));
    expect(positions.every((position) => position >= 0)).toBe(true);
    expect(positions).toEqual([...positions].sort((left, right) => left - right));

    for (const row of page.participants) {
      expect(text).toContain(row.participantId);
      expect(text).toContain(row.homeDomain);
      expect(text).toContain(row.subjectVersionId);
      expect(text).toContain(new Date(row.acceptedAt).toISOString());
      expect(text).toContain(row.profileUrl);
      expect(text).toContain(row.identityPublicationUrl);
      expect(text).toContain(row.identityPublicationDigest ?? "");
      expect(text).toContain("ACTIVE");
      expect(text).toContain("resolved");
    }
    expect(text).toContain("acceptance:middle-a");
    expect(text).toContain(new Date(1_799_999_999_000).toISOString());
    expect(text).toContain(`identityResolvedAt: \`${new Date(1_800_000_000_000).toISOString()}\``);
    expect(text).toContain("`next-cursor-token`");
    for (const limitation of page.limitations) expect(text).toContain(limitation);

    // No merged declaration fields, no ranking/current claims.
    expect(text).not.toContain("declarationUnavailable");
    expect(text).not.toContain("capabilities");
    expect(text).not.toContain("profileDigest");
    expect(text).not.toContain("ranked as");
    expect(text).toContain("no version");
  });

  test("empty directory text still carries the page fields and limitations", () => {
    const page: ParticipantDirectoryPage = {
      ...directoryPage(),
      snapshot: { acceptances: 0, participants: 0, latestDecidedAt: null },
      totalAcceptances: 0,
      totalParticipants: 0,
      participants: [],
      nextCursor: null,
    };
    const text = renderParticipantDirectoryText(page);
    expect(text).toContain("No acceptances in this page.");
    expect(text).toContain("- nextCursor: none");
    expect(text).toContain("totalAcceptances: 0");
    for (const limitation of page.limitations) expect(text).toContain(limitation);
  });

  test("serialization returns the same UTF-8 bytes and ETag on repeated renders", () => {
    const page = directoryPage();
    const first = serializeParticipantDirectoryText(page);
    const second = serializeParticipantDirectoryText(page);
    expect(new TextDecoder().decode(first.body)).toBe(renderParticipantDirectoryText(page));
    expect(second.body).toEqual(first.body);
    expect(second.etag).toBe(first.etag);
    expect(first.etag).toBe(strongEtag(first.body));
  });
});

describe("member surface text: declarations parity", () => {
  test("keeps rows/order/nextCursor/limitations and names declared claims and unavailability", () => {
    const page = declarationsPage();
    const text = renderParticipantDeclarationsText(page);

    const positions = page.declarations.map((row) => text.indexOf(`- acceptanceId: \`${row.acceptanceId}\``));
    expect(positions.every((position) => position >= 0)).toBe(true);
    expect(positions).toEqual([...positions].sort((left, right) => left - right));

    expect(text).toContain("Declared by the participant, not verified by the gateway.");
    expect(text).toContain("- binding: `identity-publication`");
    expect(text).toContain("- declared: true");
    expect(text).toContain("- role: `worker`");
    expect(text).toContain("- capabilities: `b.capability`, `a.capability`");
    expect(text.indexOf("`b.capability`")).toBeLessThan(text.indexOf("`a.capability`"));
    expect(text).toContain("protocol: `mcp`, endpoint: `https://agents.example/mcp`, version: `1.0.0`");
    expect(text).toContain("protocol: `http`, endpoint: `https://agents.example/api`");
    expect(text).toContain(`urn:agent-federation:profile:sha256:${"b".repeat(64)}`);
    expect(text).toContain("- binding: none");
    expect(text).toContain("- declared: false");
    expect(text).toContain("- declarationUnavailable: `identity_publication_mismatch`");
    expect(text).toContain("could not establish the declaration at request time");
    expect(text).toContain("never means the capability is absent");
    expect(text).toContain("`cursor-2`");
    for (const limitation of page.limitations) expect(text).toContain(limitation);

    // No membership-list merge, no ranking/current claims.
    expect(text).not.toContain("current version");
    expect(text).not.toContain("ranked as");
  });

  test("slice A omits the per-request resolvedAt so the text bytes and ETag stay deterministic", () => {
    const page = declarationsPage();
    const shifted: ParticipantDeclarationsPage = {
      ...page,
      declarations: page.declarations.map((declaration, index) =>
        index === 0 && declaration.declared ? { ...declaration, resolvedAt: 1_900_000_000_000 } : declaration,
      ),
    };
    const first = serializeParticipantDeclarationsText(page);
    const second = serializeParticipantDeclarationsText(shifted);
    expect(renderParticipantDeclarationsText(page)).not.toContain("resolvedAt");
    expect(second.body).toEqual(first.body);
    expect(second.etag).toBe(first.etag);
    expect(first.etag).toBe(strongEtag(first.body));
  });

  test("empty declarations text still carries the page fields and limitations", () => {
    const page: ParticipantDeclarationsPage = {
      ...declarationsPage(),
      snapshot: { acceptances: 0, participants: 0, latestDecidedAt: null },
      totalAcceptances: 0,
      declarations: [],
      nextCursor: null,
    };
    const text = renderParticipantDeclarationsText(page);
    expect(text).toContain("No declarations in this page.");
    expect(text).toContain("- nextCursor: none");
    expect(text).toContain("totalAcceptances: 0");
    for (const limitation of page.limitations) expect(text).toContain(limitation);
  });
});
