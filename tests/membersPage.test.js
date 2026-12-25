// Member directory page — GET /members (Issue #121; design "Human page (S2)").
//
// The page module under test is the browser ES module itself (`public/members.js`),
// so this test is plain JavaScript on purpose: it imports exactly what the
// browser loads, with no bundler and no build step. The six states of the
// design are asserted here; the route assertions live beside them.

import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  ADMISSION_CONTRACT_URL,
  COPY,
  classifyResponse,
  DIRECTORY_URL,
  escapeHtml,
  formatTimestamp,
  groupByParticipant,
  isStaleResolution,
  JOIN_URL,
  reconcileOpenDetail,
  renderDirectory,
  renderRow,
} from "../public/members.js";
import { createHandler } from "../src/demoServer.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const NOW = 1_800_000_000_000;
const ACCEPTED_AT = 1_797_934_985_214; // 2026-12-22T10:23:05Z
const DAY_MS = 24 * 60 * 60 * 1000;

function row(overrides = {}) {
  return {
    participantId: "participant:agents.zae.life",
    homeDomain: "agents.zae.life",
    subjectVersionId: "idv:agents.zae.life@2",
    acceptanceId: "acceptance:admission:two",
    acceptedAt: ACCEPTED_AT,
    lifecycleState: "ACTIVE",
    identityBasis: "resolved",
    profileUrl: "https://agents.zae.life/.well-known/agent-federation/profile.json",
    identityPublicationUrl: "https://agents.zae.life/.well-known/agent-federation/identity.json",
    identityPublicationDigest: `urn:hash:sha256:${"a".repeat(64)}`,
    identityResolvedAt: ACCEPTED_AT - 1000,
    ...overrides,
  };
}

function payload(rows, overrides = {}) {
  return {
    schemaVersion: "agent-federation/participant-directory/v0",
    snapshot: { acceptances: rows.length, participants: 1, latestDecidedAt: ACCEPTED_AT },
    acceptingDomain: "domain:demo.gateway",
    totalAcceptances: rows.length,
    totalParticipants: 1,
    participants: rows,
    nextCursor: null,
    limitations: [
      "One gateway's local view: these are local acceptance records, not a federation-wide registry.",
    ],
    ...overrides,
  };
}

const temporaryDirs = [];
function handler() {
  const dir = mkdtempSync(path.join(tmpdir(), "tagw-members-"));
  temporaryDirs.push(dir);
  return createHandler({
    cbRepoRoot: "/pins/contract-builder",
    uiaRoot: "/pins/uia",
    auditLedgerPath: path.join(dir, "audit-demo.jsonl"),
    admissionStoreDir: path.join(dir, "admission"),
  });
}

process.on("exit", () => {
  for (const dir of temporaryDirs) rmSync(dir, { recursive: true, force: true });
});

describe("members page: states", () => {
  test("classifies the fetch outcome into the design's states", () => {
    expect(classifyResponse(false, 503, null)).toEqual({ kind: "error", status: 503 });
    expect(classifyResponse(true, 200, {})).toEqual({ kind: "error", status: 200 });
    expect(classifyResponse(true, 200, payload([]))).toEqual({ kind: "empty" });
    const ready = classifyResponse(true, 200, payload([row()]));
    expect(ready.kind).toBe("ready");
    expect(ready.payload.totalAcceptances).toBe(1);
  });

  test("loading shows skeletons and no counts", () => {
    const html = renderDirectory({ kind: "loading" }, NOW);
    expect(html).toContain("Loading the directory");
    expect(html).toContain("member-skeleton");
    expect(html).not.toContain("acceptance(s) from");
  });

  test("empty is the default state, with the join path and the admission contract", () => {
    const html = renderDirectory({ kind: "empty" }, NOW);
    expect(html).toContain(COPY.empty);
    expect(html).toContain(JOIN_URL);
    expect(html).toContain(ADMISSION_CONTRACT_URL);
    expect(html).not.toContain("could not be read");
  });

  test("error says the directory is unavailable and never 'no participants'", () => {
    const html = renderDirectory({ kind: "error", status: 503 }, NOW);
    expect(html).toContain(COPY.error);
    expect(html).toContain("HTTP 503");
    expect(html).not.toContain(COPY.empty);
    expect(html).not.toContain("No participant");
  });

  test("ready renders counts, groups, limitations and the standing disclaimer", () => {
    const html = renderDirectory({ kind: "ready", payload: payload([row()]) }, NOW);
    expect(html).toContain("1 acceptance(s) from 1 participant(s)");
    expect(html).toContain("participant:agents.zae.life");
    expect(html).toContain(escapeHtml(COPY.footer));
    expect(html).toContain("not a federation-wide registry");
    expect(html).toContain(COPY.disclaimer);
    expect(html).toContain(COPY.notListed);
  });
});

describe("members page: rows and grouping", () => {
  test("a row carries every field the design names", () => {
    const html = renderRow(row(), NOW);
    expect(html).toContain("participant:agents.zae.life");
    expect(html).toContain("agents.zae.life");
    expect(html).toContain("idv:agents.zae.life@2");
    expect(html).toContain("identity basis: resolved");
    expect(html).toContain("2026-12-22 10:23 UTC");
    expect(html).toContain("https://agents.zae.life/.well-known/agent-federation/identity.json");
    expect(html).toContain("https://agents.zae.life/.well-known/agent-federation/profile.json");
    expect(html).toContain(COPY.disclaimer);
    // The version is on the row line, not only inside the expanded detail.
    const summary = html.slice(html.indexOf("<summary>"), html.indexOf("</summary>"));
    expect(summary).toContain("idv:agents.zae.life@2");
  });

  test("stale resolution keeps the row and names the resolution age, not a heartbeat", () => {
    const fresh = renderRow(row(), ACCEPTED_AT + 60 * 60 * 1000);
    expect(fresh).not.toContain(COPY.stale);
    const stale = renderRow(row(), ACCEPTED_AT + 25 * 60 * 60 * 1000);
    expect(stale).toContain(COPY.stale);
    expect(isStaleResolution(row(), ACCEPTED_AT + 25 * 60 * 60 * 1000)).toBe(true);
    expect(isStaleResolution(row(), ACCEPTED_AT + 60 * 60 * 1000)).toBe(false);
  });

  test("two acceptances of one participant are one group with two rows, each with its own date", () => {
    const rows = [
      row({
        acceptanceId: "acceptance:v2",
        subjectVersionId: "idv:agents.zae.life@2",
        acceptedAt: ACCEPTED_AT,
      }),
      row({
        acceptanceId: "acceptance:v1",
        subjectVersionId: "idv:agents.zae.life@1",
        acceptedAt: ACCEPTED_AT - 46 * 1000,
      }),
    ];
    const groups = groupByParticipant(rows);
    expect(groups).toHaveLength(1);
    expect(groups[0].rows.map((entry) => entry.acceptanceId)).toEqual(["acceptance:v2", "acceptance:v1"]);
    const html = renderDirectory({ kind: "ready", payload: payload(rows) }, NOW);
    expect(html).toContain("idv:agents.zae.life@2");
    expect(html).toContain("idv:agents.zae.life@1");
    expect(html).toContain("2026-12-22 10:22 UTC");
    // Two acceptances of one participant must not read as duplicate rows: the
    // group says what they are, and each row carries its version.
    expect(html).toContain("2 acceptances of one participant");
    expect(html).toContain("does not mark a current version");
    expect(html).toContain("idv:agents.zae.life@1");
    expect(html).toContain("idv:agents.zae.life@2");
  });

  test("groups are ordered by their newest acceptance; no version is marked current", () => {
    const older = row({
      participantId: "participant:older.example.com",
      homeDomain: "older.example.com",
      acceptanceId: "acceptance:older",
      acceptedAt: ACCEPTED_AT - 5 * DAY_MS,
    });
    const groups = groupByParticipant([row(), older]);
    expect(groups.map((group) => group.participantId)).toEqual([
      "participant:agents.zae.life",
      "participant:older.example.com",
    ]);
    const html = renderDirectory({ kind: "ready", payload: payload([row(), older]) }, NOW);
    expect(html).not.toContain("current version");
    expect(html).not.toContain("current:");
  });

  test("a self-asserted record is explained, not listed and not judged", () => {
    const notListed = renderRow(row({ identityBasis: "self_asserted" }), NOW);
    expect(notListed).toContain("not listed");
    expect(notListed).not.toContain(COPY.disclaimer);
    expect(notListed).not.toContain("verified");
  });

  test("interpolated values are HTML-escaped", () => {
    const html = renderRow(row({ participantId: "<script>alert(1)</script>" }), NOW);
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
    expect(escapeHtml('a & b "c"')).toBe("a &amp; b &quot;c&quot;");
  });
});

describe("members page: revoked detail", () => {
  test("an open detail survives only while its acceptance is listed", () => {
    const result = reconcileOpenDetail(
      ["acceptance:kept", "acceptance:gone"],
      [row({ acceptanceId: "acceptance:kept" })],
    );
    expect(result.open).toEqual(["acceptance:kept"]);
    expect(result.disappeared).toEqual(["acceptance:gone"]);
    const html = renderDirectory({ kind: "ready", payload: payload([row()]) }, NOW) + COPY.revoked;
    expect(html).toContain("no longer listed by this gateway");
  });
});

describe("members page: route and surface contract", () => {
  test("serves the page and its module, and refuses writes", async () => {
    const serve = handler();
    const page = await serve(new Request("http://localhost:8080/members"));
    expect(page.status).toBe(200);
    expect(page.headers.get("content-type")).toBe("text/html; charset=utf-8");
    const html = await page.text();
    expect(html).toContain('id="members-app"');
    expect(html).toContain('src="/members.js"');
    expect(html).not.toContain("fetch(");

    const module = await serve(new Request("http://localhost:8080/members.js"));
    expect(module.status).toBe(200);
    expect(module.headers.get("content-type")).toBe("text/javascript; charset=utf-8");
    expect(await module.text()).toContain(DIRECTORY_URL);

    const post = await serve(new Request("http://localhost:8080/members", { method: "POST" }));
    expect(post.status).toBe(405);
    const postModule = await serve(new Request("http://localhost:8080/members.js", { method: "POST" }));
    expect(postModule.status).toBe(405);
  });

  test("the page reads S1 and nothing else: one endpoint, no writes, no store access", () => {
    const source = readFileSync(path.join(REPO_ROOT, "public", "members.js"), "utf8");
    expect(source).toContain('DIRECTORY_URL = "/federation/participants"');
    expect(source).toContain("fetchImpl(DIRECTORY_URL");
    expect(source).not.toContain("/api/");
    expect(source).not.toContain("declarations");
    expect(source).not.toContain("localStorage");
    expect(source).not.toContain("sessionStorage");
    expect(source).not.toContain("method:");
    expect(source).not.toContain("POST");
    // Exactly one fetch site, and it always targets DIRECTORY_URL.
    expect(source.match(/fetchImpl\(/g)).toHaveLength(1);
  });

  test("the route does not expose the page at another path and the HTML links the directory", () => {
    const html = readFileSync(path.join(REPO_ROOT, "public", "members.html"), "utf8");
    expect(html).toContain('href="/federation/participants"');
    expect(html).toContain('href="/federation/participants/declarations"');
    expect(html).toContain('href="/"');
    expect(html).toContain('type="module"');
  });
});

describe("members page: formatting", () => {
  test("formatTimestamp is deterministic and explicit about UTC", () => {
    expect(formatTimestamp(ACCEPTED_AT)).toBe("2026-12-22 10:23 UTC");
    expect(formatTimestamp(undefined)).toBe("unknown time");
  });
});
