// Join recipe surface (Issue #146): GET/HEAD /join, strong ETag/304, 405,
// one markdown representation for every Accept, and one checked-in recipe
// synced with the llms.txt join section's stable markers.

import { afterAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { JOIN_RECIPE_CACHE_CONTROL, JOIN_RECIPE_ETAG } from "../src/demoServer.js";
import { createTestDemoServer } from "./support/demoServer.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const RECIPE_PATH = path.join(REPO_ROOT, "docs", "join-recipe.md");
const LLMS_PATH = path.join(REPO_ROOT, "llms.txt");
const RECIPE = readFileSync(RECIPE_PATH, "utf8");

const SHARED_MARKERS = [
  "GET https://gateway.zae.life/join",
  "agent-federation:registration:v2",
  "participant:<home_domain>",
  "idv:<home_domain>@1",
  "docs/FEDERATION-ADMISSION.md",
  "https://github.com/agent-federation/.github/blob/main/docs/federation/join.md",
  "POST https://gateway.zae.life/join/init",
  "No private key, ever",
] as const;

const { handler, cleanUp } = createTestDemoServer();
afterAll(cleanUp);

function get(headers: Record<string, string> = {}): Request {
  return new Request("http://localhost:8080/join", { headers });
}

function request(pathname: string, init: RequestInit = {}): Request {
  return new Request(`http://localhost:8080${pathname}`, init);
}

describe("join recipe: GET /join", () => {
  test("serves the checked-in recipe as text/markdown with a strong ETag over its bytes", async () => {
    const serve = handler;
    const first = await serve(get());
    expect(first.status).toBe(200);
    expect(first.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
    expect(first.headers.get("cache-control")).toBe(JOIN_RECIPE_CACHE_CONTROL);
    expect(JOIN_RECIPE_CACHE_CONTROL).toBe("public, max-age=300");
    expect(first.headers.get("vary")).toBeNull();

    const body = await first.text();
    expect(body).toBe(RECIPE);
    const expectedEtag = `"${createHash("sha256").update(body, "utf8").digest("hex")}"`;
    expect(first.headers.get("etag")).toBe(expectedEtag);
    expect(first.headers.get("etag")).toBe(JOIN_RECIPE_ETAG);
    expect(expectedEtag).toMatch(/^"[0-9a-f]{64}"$/);

    const second = await serve(get());
    expect(second.status).toBe(200);
    expect(await second.text()).toBe(body);
  });

  test("every Accept — including a bare wildcard — gets the same markdown representation", async () => {
    const serve = handler;
    const accepts: readonly (string | null)[] = [
      null,
      "*/*",
      "text/markdown",
      "text/html",
      "application/json",
      "text/plain;q=0.9, */*;q=0.1",
    ];
    for (const accept of accepts) {
      const headers: Record<string, string> = accept === null ? {} : { accept };
      const response = await serve(get(headers));
      expect(response.status, `Accept: ${String(accept)}`).toBe(200);
      expect(response.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
      expect(response.headers.get("etag")).toBe(JOIN_RECIPE_ETAG);
      expect(await response.text()).toBe(RECIPE);
    }
  });
});

describe("join recipe: HEAD /join and method handling", () => {
  test("HEAD returns the same headers as GET and no body", async () => {
    const serve = handler;
    const getResponse = await serve(get());
    const headResponse = await serve(request("/join", { method: "HEAD", headers: { accept: "*/*" } }));
    expect(headResponse.status).toBe(200);
    expect(await headResponse.text()).toBe("");

    const headersExceptRequestId = (response: Response): Record<string, string> =>
      Object.fromEntries(
        [...response.headers.entries()]
          .filter(([name]) => name !== "x-request-id")
          .sort(([a], [b]) => a.localeCompare(b)),
      );
    expect(headersExceptRequestId(headResponse)).toEqual(headersExceptRequestId(getResponse));
    expect(headResponse.headers.get("etag")).toBe(JOIN_RECIPE_ETAG);
    expect(headResponse.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
    expect(headResponse.headers.get("cache-control")).toBe(JOIN_RECIPE_CACHE_CONTROL);
    expect(headResponse.headers.get("content-length")).toBe(String(Buffer.byteLength(RECIPE, "utf8")));
  });

  test("other methods are 405 and never return the recipe", async () => {
    const serve = handler;
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      const response = await serve(request("/join", { method }));
      expect(response.status, method).toBe(405);
      const payload = (await response.json()) as { error: { code: string } };
      expect(payload.error.code).toBe("method_not_allowed");
    }
  });
});

describe("join recipe: conditional requests", () => {
  test("If-None-Match with the current ETag returns 304 with no body", async () => {
    const serve = handler;
    for (const ifNoneMatch of [
      JOIN_RECIPE_ETAG,
      `W/${JOIN_RECIPE_ETAG}`,
      `"other", ${JOIN_RECIPE_ETAG}`,
      "*",
    ]) {
      const response = await serve(get({ "if-none-match": ifNoneMatch }));
      expect(response.status, ifNoneMatch).toBe(304);
      expect(await response.text()).toBe("");
      expect(response.headers.get("etag")).toBe(JOIN_RECIPE_ETAG);
      expect(response.headers.get("cache-control")).toBe(JOIN_RECIPE_CACHE_CONTROL);
    }

    const head = await serve(
      request("/join", { method: "HEAD", headers: { "if-none-match": JOIN_RECIPE_ETAG } }),
    );
    expect(head.status).toBe(304);
    expect(await head.text()).toBe("");
  });

  test("a non-matching If-None-Match still returns the document", async () => {
    const serve = handler;
    const response = await serve(get({ "if-none-match": '"not-the-current-etag"' }));
    expect(response.status).toBe(200);
    expect(await response.text()).toBe(RECIPE);
  });
});

describe("join recipe: content and llms.txt source of truth", () => {
  test("the recipe carries the exact v2 signing payload, conventions, warnings and links", () => {
    const payloadMatch = RECIPE.match(
      /```json\n(\{\n {2}"type": "agent-federation:registration:v2"[\s\S]*?\n\})\n```/,
    );
    if (payloadMatch?.[1] === undefined) throw new Error("signing payload example not found");
    const payload = JSON.parse(payloadMatch[1]) as Record<string, string>;
    expect(Object.keys(payload)).toEqual([
      "type",
      "participant_id",
      "identity_version_id",
      "nonce",
      "idempotencyKey",
      "descriptor_hash",
    ]);
    expect(payload.type).toBe("agent-federation:registration:v2");
    expect(payload.participant_id).toBe("participant:<home_domain>");
    expect(payload.identity_version_id).toBe("idv:<home_domain>@1");

    const recipeProse = RECIPE.replace(/^\s*>\s?/gm, "").replace(/\s+/g, " ");
    expect(recipeProse).toContain("Never send, store, or commit your private key");
    expect(recipeProse).toContain("Fixed identity version id");
    expect(recipeProse).toContain("re-uses that same version id");
    expect(recipeProse).toContain("Do not overwrite an already-published identity version");
    expect(RECIPE).toContain("https://gateway.zae.life/federation/challenge");
    expect(RECIPE).toContain("https://gateway.zae.life/federation/register");
    expect(RECIPE).toContain("https://gateway.zae.life/federation/participants");
    expect(RECIPE).toContain("https://github.com/agent-federation/.github/issues/new?template=join.yml");
  });

  test("llms.txt names GET /join and its join section shares stable markers with the recipe", async () => {
    const serve = handler;
    const response = await serve(request("/llms.txt"));
    expect(response.status).toBe(200);
    const llms = await response.text();
    expect(llms).toBe(readFileSync(LLMS_PATH, "utf8"));

    const surfaceStart = llms.indexOf("## Live surfaces");
    const surfaceEnd = llms.indexOf("## Participant admission");
    const joinStart = llms.indexOf("## Participant admission");
    const joinEnd = llms.indexOf("## Live member surfaces");
    expect(surfaceStart).toBeGreaterThan(-1);
    expect(surfaceEnd).toBeGreaterThan(surfaceStart);
    expect(joinStart).toBeGreaterThan(surfaceEnd - 1);
    expect(joinEnd).toBeGreaterThan(joinStart);

    const surfaces = llms.slice(surfaceStart, surfaceEnd);
    const joinSection = llms.slice(joinStart, joinEnd);
    expect(surfaces).toContain("GET https://gateway.zae.life/join");
    expect(joinSection).toContain("GET https://gateway.zae.life/join");
    expect(joinSection).not.toContain("```");

    for (const marker of SHARED_MARKERS) {
      expect(RECIPE, `recipe missing stable marker: ${marker}`).toContain(marker);
      expect(joinSection, `llms.txt join section missing stable marker: ${marker}`).toContain(marker);
    }
  });
});
