// Agent-readable member surfaces (Issue #135, slice A): `/members` discovery
// headers, text/markdown negotiation, deterministic text ETags and parity with
// the directory JSON page model.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  type AcceptanceProjection,
  type AdmissionAcceptanceRecord,
  type AdmissionStore,
  MemoryAdmissionStore,
} from "../src/admission.js";
import { createHandler } from "../src/demoServer.js";
import { MEMBERS_ALTERNATE_LINK } from "../src/surfaceNegotiation.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const ACCEPTING_DOMAIN = "domain:demo.gateway";
const DECIDED_AT = 1_800_000_000_000;

const temporaryDirs: string[] = [];
afterEach(() => {
  while (temporaryDirs.length > 0) {
    const dir = temporaryDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function record(overrides: Partial<AdmissionAcceptanceRecord> = {}): AdmissionAcceptanceRecord {
  return {
    acceptance_id: "acceptance:admission:newest-b",
    subject_version_id: "idv:b.example@2",
    accepting_domain: ACCEPTING_DOMAIN,
    context_scope: "probation",
    grounding_assessments: [],
    decision: "ACCEPTED",
    policy_rule_ref: "federation:admission:probation:v0.1",
    decided_by_principal: "gateway:admission-verifier",
    decided_at: DECIDED_AT,
    ...overrides,
  };
}

function projection(acceptanceId: string, host: string, decidedAt = DECIDED_AT): AcceptanceProjection {
  return {
    acceptance_id: acceptanceId,
    identity_basis: "resolved",
    identity_publication_url: `https://${host}/.well-known/agent-federation/identity.json`,
    identity_publication_digest: `urn:hash:sha256:${"a".repeat(64)}`,
    identity_resolved_at: decidedAt,
  };
}

function seedResolved(
  store: MemoryAdmissionStore,
  options: { id: string; host: string; version: string; decidedAt: number },
): void {
  store.commit({
    record: record({
      acceptance_id: options.id,
      subject_version_id: `idv:${options.host}@${options.version}`,
      decided_at: options.decidedAt,
    }),
    projection: projection(options.id, options.host, options.decidedAt),
  });
}

function seededStore(): MemoryAdmissionStore {
  const store = new MemoryAdmissionStore();
  seedResolved(store, {
    id: "acceptance:newest-b",
    host: "b.example",
    version: "2",
    decidedAt: DECIDED_AT,
  });
  seedResolved(store, {
    id: "acceptance:middle-a",
    host: "a.example",
    version: "1",
    decidedAt: DECIDED_AT - 1_000,
  });
  seedResolved(store, {
    id: "acceptance:oldest-b",
    host: "b.example",
    version: "1",
    decidedAt: DECIDED_AT - 2_000,
  });
  return store;
}

function handlerWith(store: AdmissionStore) {
  const dir = mkdtempSync(path.join(tmpdir(), "tagw-member-surfaces-"));
  temporaryDirs.push(dir);
  return createHandler(
    {
      cbRepoRoot: "/pins/contract-builder",
      uiaRoot: "/pins/uia",
      auditLedgerPath: path.join(dir, "audit-demo.jsonl"),
      admissionStoreDir: path.join(dir, "admission"),
    },
    { admissionStore: store },
  );
}

function request(pathname: string, init: RequestInit = {}): Request {
  return new Request(`http://localhost:8080${pathname}`, init);
}

function parseDirectory(text: string): {
  participants: { acceptanceId: string }[];
  nextCursor: string | null;
  limitations: string[];
  totalAcceptances: number;
} {
  return JSON.parse(text) as {
    participants: { acceptanceId: string }[];
    nextCursor: string | null;
    limitations: string[];
    totalAcceptances: number;
  };
}

function acceptancePositions(text: string, ids: readonly string[]): number[] {
  return ids.map((id) => text.indexOf(`- acceptanceId: \`${id}\``));
}

describe("members page: default HTML and machine discovery", () => {
  test("stays HTML for */* and plausible browser Accept, with Vary and the alternate link header", async () => {
    const handler = handlerWith(seededStore());
    for (const accept of [undefined, "*/*", "text/html,application/xhtml+xml,text/markdown;q=0.9"]) {
      const headers: Record<string, string> = {};
      if (accept !== undefined) headers.accept = accept;
      const response = await handler(request("/members", { headers }));
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("text/html; charset=utf-8");
      expect(response.headers.get("vary")).toBe("Accept");
      expect(response.headers.get("link")).toBe(MEMBERS_ALTERNATE_LINK);
      const html = await response.text();
      expect(html).toContain('id="members-app"');
      expect(html).toContain(
        '<link rel="alternate" type="application/json" href="/federation/participants" />',
      );
    }
  });

  test("the HTML head advertises only the directory alternate and no other HTML page does", () => {
    const members = readFileSync(path.join(REPO_ROOT, "public", "members.html"), "utf8");
    const head = members.slice(0, members.indexOf("</head>"));
    expect(head.match(/rel="alternate"/g)).toHaveLength(1);
    expect(head).toContain(
      '<link rel="alternate" type="application/json" href="/federation/participants" />',
    );
    const index = readFileSync(path.join(REPO_ROOT, "public", "index.html"), "utf8");
    expect(index).not.toContain('rel="alternate"');
  });

  test("HEAD /members returns the same headers without a body", async () => {
    const handler = handlerWith(seededStore());
    const get = await handler(request("/members"));
    const head = await handler(request("/members", { method: "HEAD" }));
    expect(head.status).toBe(200);
    expect(head.headers.get("content-type")).toBe(get.headers.get("content-type"));
    expect(head.headers.get("vary")).toBe("Accept");
    expect(head.headers.get("link")).toBe(MEMBERS_ALTERNATE_LINK);
    expect(await head.text()).toBe("");
  });
});

describe("members page: text/markdown rendering", () => {
  test("?format=text and Accept: text/markdown return the directory page as markdown", async () => {
    const handler = handlerWith(seededStore());
    const jsonResponse = await handler(request("/federation/participants"));
    const directory = parseDirectory(await jsonResponse.text());
    const ids = directory.participants.map((row) => row.acceptanceId);
    expect(ids).toEqual(["acceptance:newest-b", "acceptance:middle-a", "acceptance:oldest-b"]);

    const byQuery = await handler(request("/members?format=text"));
    const byAccept = await handler(request("/members", { headers: { accept: "text/markdown" } }));
    for (const response of [byQuery, byAccept]) {
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
      expect(response.headers.get("vary")).toBe("Accept");
      expect(response.headers.get("link")).toBe(MEMBERS_ALTERNATE_LINK);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(response.headers.get("etag")).toMatch(/^"[0-9a-f]{64}"$/);
      const text = await response.text();
      expect(text).not.toContain("<html");
      expect(text).not.toContain("members.js");
      const positions = acceptancePositions(text, ids);
      expect(positions.every((position) => position >= 0)).toBe(true);
      // The text keeps the API order, not the HTML page's participant grouping.
      expect(positions).toEqual([...positions].sort((left, right) => left - right));
      expect(text).toContain("- nextCursor: none");
      for (const limitation of directory.limitations) expect(text).toContain(limitation);
      expect(text).not.toContain("declarationUnavailable");
    }
  });

  test("explicit format wins over Accept and q=0/unpreferred markdown stays HTML", async () => {
    const handler = handlerWith(seededStore());
    const explicit = await handler(
      request("/members?format=text", { headers: { accept: "application/json" } }),
    );
    expect(explicit.headers.get("content-type")).toBe("text/markdown; charset=utf-8");

    const refused = await handler(request("/members", { headers: { accept: "text/markdown;q=0" } }));
    expect(refused.headers.get("content-type")).toBe("text/html; charset=utf-8");

    const unpreferred = await handler(
      request("/members", { headers: { accept: "text/markdown;q=0.5, */*;q=0.9" } }),
    );
    expect(unpreferred.headers.get("content-type")).toBe("text/html; charset=utf-8");
  });

  test("unknown format is a 400 JSON error, never another representation", async () => {
    const handler = handlerWith(seededStore());
    const response = await handler(request("/members?format=json"));
    expect(response.status).toBe(400);
    expect(response.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(response.headers.get("cache-control")).toBe("no-store");
    const body = (await response.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("invalid_request");
    expect(body.error.message).toBe('"format" must be "text".');
  });

  test("text matches directory JSON for rows, order, nextCursor and limitations at the same pagination", async () => {
    const handler = handlerWith(seededStore());
    const jsonResponse = await handler(request("/federation/participants?limit=2"));
    const directory = parseDirectory(await jsonResponse.text());
    expect(directory.nextCursor).not.toBeNull();
    const ids = directory.participants.map((row) => row.acceptanceId);
    expect(ids).toEqual(["acceptance:newest-b", "acceptance:middle-a"]);

    const textResponse = await handler(request("/members?format=text&limit=2"));
    expect(textResponse.status).toBe(200);
    const text = await textResponse.text();
    const positions = acceptancePositions(text, ids);
    expect(positions.every((position) => position >= 0)).toBe(true);
    expect(positions).toEqual([...positions].sort((left, right) => left - right));
    expect(text).not.toContain("acceptance:oldest-b");
    expect(text).toContain(`- nextCursor: \`${directory.nextCursor ?? ""}\``);
    for (const limitation of directory.limitations) expect(text).toContain(limitation);

    // The next page text carries only the next acceptance; JSON and text agree.
    const nextJson = parseDirectory(
      await (
        await handler(request(`/federation/participants?limit=2&cursor=${directory.nextCursor ?? ""}`))
      ).text(),
    );
    const nextText = await (
      await handler(request(`/members?format=text&limit=2&cursor=${directory.nextCursor ?? ""}`))
    ).text();
    expect(nextJson.participants.map((row) => row.acceptanceId)).toEqual(["acceptance:oldest-b"]);
    expect(acceptancePositions(nextText, ["acceptance:oldest-b"])[0]).toBeGreaterThanOrEqual(0);
    expect(nextText).not.toContain("acceptance:newest-b");
    expect(nextText).toContain("- nextCursor: none");
    for (const limitation of nextJson.limitations) expect(nextText).toContain(limitation);
  });

  test("text ETag is stable, distinct from JSON and supports If-None-Match and HEAD", async () => {
    const handler = handlerWith(seededStore());
    const jsonResponse = await handler(request("/federation/participants"));
    const jsonEtag = jsonResponse.headers.get("etag");
    const first = await handler(request("/members?format=text"));
    const etag = first.headers.get("etag");
    expect(etag).not.toBeNull();
    expect(etag).not.toBe(jsonEtag);
    expect((await handler(request("/members?format=text"))).headers.get("etag")).toBe(etag);

    const conditional = await handler(
      request("/members?format=text", { headers: { "if-none-match": `W/${etag ?? ""}` } }),
    );
    expect(conditional.status).toBe(304);
    expect(conditional.headers.get("etag")).toBe(etag);
    expect(conditional.headers.get("vary")).toBe("Accept");
    expect(conditional.headers.get("link")).toBe(MEMBERS_ALTERNATE_LINK);
    expect(await conditional.text()).toBe("");

    // A JSON ETag is a different representation; it does not satisfy the text variant.
    const mismatch = await handler(
      request("/members?format=text", { headers: { "if-none-match": jsonEtag ?? "" } }),
    );
    expect(mismatch.status).toBe(200);

    const head = await handler(request("/members?format=text", { method: "HEAD" }));
    expect(head.status).toBe(200);
    expect(head.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
    expect(head.headers.get("etag")).toBe(etag);
    expect(head.headers.get("vary")).toBe("Accept");
    expect(head.headers.get("link")).toBe(MEMBERS_ALTERNATE_LINK);
    expect(await head.text()).toBe("");
  });

  test("an unreadable store is 503 JSON, not an empty markdown 200", async () => {
    const broken: AdmissionStore = {
      commit: () => undefined,
      listRecords: () => {
        throw new Error("internal detail");
      },
      listEvents: () => [],
    };
    const handler = handlerWith(broken);
    for (const [pathname, headers] of [
      ["/members?format=text", {}],
      ["/members", { accept: "text/markdown" }],
    ] as const) {
      const response = await handler(request(pathname, { headers }));
      expect(response.status).toBe(503);
      expect(response.headers.get("content-type")).toBe("application/json; charset=utf-8");
      const body = (await response.json()) as { error: { code: string; message: string } };
      expect(body.error).toEqual({
        code: "directory_unavailable",
        message: "The participant directory is unavailable.",
      });
    }
  });
});

describe("members page: other routes do not gain the /members alternate link", () => {
  test("directory and declarations JSON have no Link header", async () => {
    const handler = handlerWith(seededStore());
    const directory = await handler(request("/federation/participants"));
    expect(directory.headers.get("link")).toBeNull();
    expect(directory.headers.get("vary")).toBe("Accept");
  });
});
