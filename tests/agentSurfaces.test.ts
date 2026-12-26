// Agent surfaces — Issue #135: text/markdown negotiation, Link alternates,
// llms.txt map and HEAD.
//
// These tests pin the two things that make a negotiated surface safe: the text
// rendering is the *same page model* (same rows, order, nextCursor and
// limitations verbatim), and only an explicit request selects it — a wildcard
// Accept never does.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  type AcceptanceProjection,
  type AdmissionAcceptanceRecord,
  type AdmissionStore,
  MemoryAdmissionStore,
} from "../src/admission.js";
import {
  RepresentationError,
  selectApiRepresentation,
  selectPageRepresentation,
} from "../src/contentNegotiation.js";
import { createHandler } from "../src/demoServer.js";
import {
  PARTICIPANT_DECLARATIONS_SCHEMA_VERSION,
  type ParticipantDeclarationResolver,
  type ParticipantDeclarationsPage,
  renderParticipantDeclarationsText,
} from "../src/participantDeclarations.js";
import {
  PARTICIPANT_DIRECTORY_TEXT_MEDIA_TYPE,
  renderParticipantDirectoryText,
} from "../src/participantDirectory.js";

const ACCEPTING_DOMAIN = "domain:demo.gateway";
const HOST = "agents.zae.life";
const V1 = 1_797_934_939_695;
const V2 = 1_797_934_985_214;

const temporaryDirs: string[] = [];
afterEach(() => {
  while (temporaryDirs.length > 0) {
    const dir = temporaryDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function record(id: string, version: string, decidedAt: number): AdmissionAcceptanceRecord {
  return {
    acceptance_id: id,
    subject_version_id: `idv:${HOST}@${version}`,
    accepting_domain: ACCEPTING_DOMAIN,
    context_scope: "probation",
    grounding_assessments: [],
    decision: "ACCEPTED",
    policy_rule_ref: "federation:admission:probation:v0.1",
    decided_by_principal: "gateway:admission-verifier",
    decided_at: decidedAt,
  };
}

function projection(id: string, version: string): AcceptanceProjection {
  return {
    acceptance_id: id,
    identity_basis: "resolved",
    identity_publication_url: `https://${HOST}/.well-known/agent-federation/identity.json`,
    identity_publication_digest: `urn:hash:sha256:${version === "2" ? "b" : "a".repeat(64)}`,
    identity_resolved_at: version === "2" ? V2 : V1,
  };
}

function seededStore(): MemoryAdmissionStore {
  const store = new MemoryAdmissionStore();
  store.commit({ record: record("acceptance:v1", "1", V1), projection: projection("acceptance:v1", "1") });
  store.commit({ record: record("acceptance:v2", "2", V2), projection: projection("acceptance:v2", "2") });
  return store;
}

const declarationsPage: ParticipantDeclarationsPage = {
  schemaVersion: PARTICIPANT_DECLARATIONS_SCHEMA_VERSION,
  snapshot: { acceptances: 2, participants: 1, latestDecidedAt: V2 },
  totalAcceptances: 2,
  declarations: [
    {
      acceptanceId: "acceptance:v2",
      participantId: `participant:${HOST}`,
      subjectVersionId: `idv:${HOST}@2`,
      homeDomain: HOST,
      binding: "identity-publication",
      declared: true,
      role: "worker",
      capabilities: ["demo.analysis"],
      interfaces: [{ protocol: "mcp", endpoint: `https://${HOST}/mcp`, version: "1" }],
      profileDigest: `urn:agent-federation:profile:sha256:${"c".repeat(64)}`,
      resolvedAt: V2,
      declarationUnavailable: null,
    },
    {
      acceptanceId: "acceptance:v1",
      participantId: `participant:${HOST}`,
      subjectVersionId: `idv:${HOST}@1`,
      homeDomain: HOST,
      binding: null,
      declared: false,
      declarationUnavailable: "identity_publication_mismatch",
    },
  ],
  nextCursor: null,
  limitations: ["One gateway's local view.", "declarationUnavailable means could not establish."],
  limitationIds: ["one_gateway_local_view", "declaration_is_claim_not_guarantee"] as const,
};

const fakeResolver = {
  page: async () => declarationsPage,
} as unknown as ParticipantDeclarationResolver;

function options() {
  const dir = mkdtempSync(path.join(tmpdir(), "tagw-ax-"));
  temporaryDirs.push(dir);
  return {
    cbRepoRoot: "/pins/contract-builder",
    uiaRoot: "/pins/uia",
    auditLedgerPath: path.join(dir, "audit-demo.jsonl"),
    admissionStoreDir: path.join(dir, "admission"),
  };
}

function handler(store: AdmissionStore = seededStore()) {
  return createHandler(options(), { admissionStore: store, declarationResolver: fakeResolver });
}

function request(pathname: string, init: RequestInit = {}): Request {
  return new Request(`http://localhost:8080${pathname}`, init);
}

describe("negotiation", () => {
  test("only an explicit text/markdown wins over JSON or HTML", () => {
    const params = new URLSearchParams();
    expect(selectApiRepresentation(params, null)).toBe("json");
    expect(selectApiRepresentation(params, "*/*")).toBe("json");
    expect(selectApiRepresentation(params, "application/json")).toBe("json");
    expect(selectApiRepresentation(params, "text/markdown")).toBe("markdown");
    expect(selectApiRepresentation(params, "text/markdown;q=1, application/json;q=0.9")).toBe("markdown");
    expect(selectApiRepresentation(params, "text/markdown;q=0")).toBe("json");
    expect(selectPageRepresentation(params, "*/*")).toBe("html");
    expect(selectPageRepresentation(params, "text/markdown")).toBe("markdown");
  });

  test("an explicit format wins over Accept, and an unknown format is refused", () => {
    expect(selectApiRepresentation(new URLSearchParams("format=text"), "application/json")).toBe("markdown");
    expect(selectApiRepresentation(new URLSearchParams("format=json"), "text/markdown")).toBe("json");
    expect(selectPageRepresentation(new URLSearchParams("format=json"), "text/html")).toBe("json");
    expect(selectPageRepresentation(new URLSearchParams("format=html"), "text/markdown")).toBe("html");
    for (const bad of ["format=yaml", "format=", "format=JSONP"]) {
      const fn =
        bad === "format=JSONP"
          ? () => selectPageRepresentation(new URLSearchParams(bad), null)
          : () => selectApiRepresentation(new URLSearchParams(bad), null);
      expect(fn).toThrow(RepresentationError);
    }
  });
});

describe("directory: text rendering and HEAD", () => {
  test("?format=text returns markdown with the same rows in API order", async () => {
    const serve = handler();
    const response = await serve(request("/federation/participants?format=text"));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe(
      `${PARTICIPANT_DIRECTORY_TEXT_MEDIA_TYPE}; charset=utf-8`,
    );
    expect(response.headers.get("vary")).toBe("accept");
    const text = await response.text();
    expect(text.indexOf("idv:agents.zae.life@2")).toBeGreaterThan(-1);
    expect(text.indexOf("idv:agents.zae.life@2")).toBeLessThan(text.indexOf("idv:agents.zae.life@1"));
    expect(text).toContain("acceptance:v2");
    expect(text).toContain("## Limitations");
    expect(text).not.toContain("capabilities:");
    expect(text).not.toContain("declarationUnavailable");
  });

  test("the text ETag is its own, and If-None-Match answers 304", async () => {
    const serve = handler();
    const first = await serve(request("/federation/participants?format=text"));
    const etag = first.headers.get("etag");
    expect(etag).toMatch(/^"[0-9a-f]{64}"$/);
    const json = await serve(request("/federation/participants"));
    expect(json.headers.get("etag")).not.toBe(etag);
    const second = await serve(
      request("/federation/participants?format=text", { headers: { "if-none-match": etag ?? "" } }),
    );
    expect(second.status).toBe(304);
    expect(await second.text()).toBe("");
  });

  test("HEAD returns the GET headers and no body, for JSON and text", async () => {
    const serve = handler();
    for (const pathname of ["/federation/participants", "/federation/participants?format=text"]) {
      const get = await serve(request(pathname));
      const head = await serve(request(pathname, { method: "HEAD" }));
      expect(head.status).toBe(200);
      expect(await head.text()).toBe("");
      expect(head.headers.get("etag")).toBe(get.headers.get("etag"));
      expect(head.headers.get("content-type")).toBe(get.headers.get("content-type"));
    }
  });

  test("unknown formats and non-GET/HEAD methods fail closed", async () => {
    const serve = handler();
    const bad = await serve(request("/federation/participants?format=yaml"));
    expect(bad.status).toBe(400);
    expect(((await bad.json()) as { error: { code: string } }).error.code).toBe("invalid_request");
    const post = await serve(request("/federation/participants", { method: "POST" }));
    expect(post.status).toBe(405);
  });

  test("Accept negotiation works without the query parameter", async () => {
    const serve = handler();
    const response = await serve(
      request("/federation/participants", { headers: { accept: "text/markdown" } }),
    );
    expect(response.headers.get("content-type")).toContain("text/markdown");
    const text = await response.text();
    expect(text).toContain("idv:agents.zae.life@2");
  });
});

describe("human page: alternates and negotiated views", () => {
  test("HTML carries the Link header and the head alternates", async () => {
    const serve = handler();
    const response = await serve(request("/members"));
    expect(response.status).toBe(200);
    expect(response.headers.get("link")).toContain('rel="alternate"; type="application/json"');
    expect(response.headers.get("vary")).toBe("accept");
    const html = await response.text();
    expect(html).toContain('<link rel="alternate" type="application/json" href="/federation/participants"');
    expect(html).toContain('type="text/markdown"');
  });

  test("/members?format=text is byte-identical to the directory text rendering", async () => {
    const serve = handler();
    const page = await serve(request("/members?format=text"));
    const directory = await serve(request("/federation/participants?format=text"));
    expect(page.headers.get("content-type")).toContain("text/markdown");
    expect(await page.text()).toBe(await directory.text());
    expect(page.headers.get("etag")).toBe(directory.headers.get("etag"));
  });

  test("/members?format=json serves the directory JSON, never a copy", async () => {
    const serve = handler();
    const page = await serve(request("/members?format=json"));
    const directory = await serve(request("/federation/participants"));
    expect(await page.text()).toBe(await directory.text());
    expect(page.headers.get("etag")).toBe(directory.headers.get("etag"));
  });
});

describe("declarations: text rendering", () => {
  test("renders bound and unavailable rows without merging the directory", async () => {
    const serve = handler();
    const response = await serve(request("/federation/participants/declarations?format=text"));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/markdown");
    const text = await response.text();
    expect(text).toContain("declared: true");
    expect(text).toContain("binding: identity-publication");
    expect(text).toContain("role: worker");
    expect(text).toContain("capabilities: demo.analysis");
    expect(text).toContain("declarationUnavailable: identity_publication_mismatch");
    expect(text).toContain("## Limitations");
    expect(text).not.toContain("totalParticipants");
  });

  test("the JSON view is unchanged and still negotiates Vary", async () => {
    const serve = handler();
    const response = await serve(request("/federation/participants/declarations"));
    expect(response.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(response.headers.get("vary")).toBe("accept");
    expect(((await response.json()) as { schemaVersion: string }).schemaVersion).toBe(
      PARTICIPANT_DECLARATIONS_SCHEMA_VERSION,
    );
    const head = await serve(request("/federation/participants/declarations", { method: "HEAD" }));
    expect(head.status).toBe(200);
    expect(await head.text()).toBe("");
  });
});

describe("llms.txt map", () => {
  test("names both member surfaces and the registration recipe", async () => {
    const serve = handler();
    const response = await serve(request("/llms.txt"));
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(text).toContain("Live member surfaces");
    expect(text).toContain("https://gateway.zae.life/federation/participants");
    expect(text).toContain("https://gateway.zae.life/federation/participants/declarations");
    expect(text).toContain("## Registration recipe");
    expect(text).toContain("idempotencyKey");
    expect(text).toContain("declarationUnavailable");
    expect(text).toContain("declared by the participant");
  });
});

describe("text renderers are pure and deterministic", () => {
  test("the same page renders the same bytes", () => {
    const page = {
      schemaVersion: "agent-federation/participant-directory/v0",
      snapshot: { acceptances: 1, participants: 1, latestDecidedAt: V2 },
      acceptingDomain: ACCEPTING_DOMAIN,
      totalAcceptances: 1,
      totalParticipants: 1,
      nextCursor: null,
      participants: [
        {
          participantId: `participant:${HOST}`,
          homeDomain: HOST,
          subjectVersionId: `idv:${HOST}@2`,
          acceptanceId: "acceptance:v2",
          acceptedAt: V2,
          lifecycleState: "ACTIVE" as const,
          identityBasis: "resolved" as const,
          profileUrl: `https://${HOST}/.well-known/agent-federation/profile.json`,
          identityPublicationUrl: `https://${HOST}/.well-known/agent-federation/identity.json`,
        },
      ],
      limitations: ["limitation one"],
      limitationIds: ["one_gateway_local_view"] as const,
    };
    expect(renderParticipantDirectoryText(page)).toBe(renderParticipantDirectoryText(page));
    expect(renderParticipantDeclarationsText(declarationsPage)).toBe(
      renderParticipantDeclarationsText(declarationsPage),
    );
  });
});
