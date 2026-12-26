// Discovery surfaces (Issue #96): /llms.txt, /.well-known/agent-federation.json
// and the gateway's own Participant Profile. These are read-only checked-in
// documents served by the hosted demo; the agent-card side of the same issue is
// covered in tests/agentCard.test.ts.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createHandler } from "../src/demoServer.js";
import { canonicalProfileFromBytes, validateProfileDocument } from "../src/participantProfile.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const temporaryDirs: string[] = [];

afterEach(() => {
  while (temporaryDirs.length > 0) {
    const dir = temporaryDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function handler(): (request: Request) => Promise<Response> {
  const dir = mkdtempSync(path.join(tmpdir(), "tagw-discovery-surfaces-"));
  temporaryDirs.push(dir);
  return createHandler(
    {
      cbRepoRoot: "/pins/contract-builder",
      uiaRoot: "/pins/uia",
      auditLedgerPath: path.join(dir, "audit.jsonl"),
      admissionStoreDir: path.join(dir, "admission"),
    },
    { logger: () => undefined },
  );
}

function get(pathname: string): Request {
  return new Request(`http://localhost:8080${pathname}`);
}

function post(pathname: string): Request {
  return new Request(`http://localhost:8080${pathname}`, { method: "POST" });
}

describe("discovery: GET /llms.txt", () => {
  test("serves the checked-in machine-readable index with admission endpoints and join path", async () => {
    const response = await handler()(get("/llms.txt"));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    const text = await response.text();
    expect(text).toBe(readFileSync(path.join(REPO_ROOT, "llms.txt"), "utf8"));

    expect(text).toContain("GET https://gateway.zae.life/federation/challenge");
    expect(text).toContain("POST https://gateway.zae.life/federation/register");
    expect(text).toContain("https://github.com/agent-federation/.github/blob/main/docs/federation/join.md");
    expect(text).toContain("docs/FEDERATION-ADMISSION.md");
    expect(text).toContain("https://gateway.zae.life/.well-known/agent-federation.json");
    expect(text).toContain("demonstration deployment");
    expect(text).toContain("not a trust anchor");
  });

  test("rejects non-GET methods", async () => {
    const response = await handler()(post("/llms.txt"));
    expect(response.status).toBe(405);
  });

  test("names the live member surfaces and the full registration recipe", () => {
    const text = readFileSync(path.join(REPO_ROOT, "llms.txt"), "utf8");
    expect(text).toContain("## Live member surfaces");
    expect(text).toContain("https://gateway.zae.life/federation/participants");
    expect(text).toContain("https://gateway.zae.life/federation/participants/declarations");
    expect(text).toContain("https://gateway.zae.life/members");
    expect(text).toContain("Accept: text/markdown");
    expect(text).toContain("?format=text");
    expect(text).toContain('Link: </federation/participants>; rel="alternate"; type="application/json"');
    expect(text).toContain("If-None-Match");
    expect(text).toContain("HEAD");
    expect(text).toContain("agent-federation:registration:v2");
    expect(text).toContain("descriptor_hash");
    expect(text).toContain("idempotencyKey");
    expect(text).toContain("idempotency_conflict");
    expect(text).toContain("identity.json");
    expect(text).toContain("profile.json");
    expect(text).toContain("decided_at DESC, acceptance_id DESC");
    expect(text).toContain("declarationUnavailable");
  });
});

describe("discovery: GET /.well-known/agent-federation.json", () => {
  test("serves the checked-in manifest with profile URL, admission endpoints and demo caveat", async () => {
    const response = await handler()(get("/.well-known/agent-federation.json"));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
    const text = await response.text();
    expect(text).toBe(readFileSync(path.join(REPO_ROOT, ".well-known", "agent-federation.json"), "utf8"));
    const manifest = JSON.parse(text) as {
      federation: string;
      specVersion: string;
      node: { id: string; role: string; origin: string; repository: string };
      pinnedContracts: {
        compatSpecDigest: string;
        engine: string;
        identityCore: string;
        assuranceFormat: string;
      };
      surfaces: { mcp: string; agentCard: string; llmsTxt: string; registry: string };
      participantProfile: string;
      admission: {
        challenge: string;
        challengeMethod: string;
        register: string;
        registerMethod: string;
        contract: string;
        joinPath: string;
      };
      demoCaveat: string;
      epistemicBoundary: { selfAsserted: boolean; grantsAuthority: boolean; verificationNote: string };
    };

    // Control-plane manifest v0.1.0 core fields.
    expect(manifest.federation).toBe("agent-federation");
    expect(manifest.specVersion).toBe("0.1.0");
    expect(manifest.node).toEqual({
      id: "node:gateway",
      role: "runtime-enforcement",
      origin: "https://gateway.zae.life",
      repository: "agent-federation/trust-aware-agent-gateway",
    });
    expect(manifest.surfaces.mcp).toBe("https://gateway.zae.life/mcp");
    expect(manifest.surfaces.agentCard).toBe("https://gateway.zae.life/.well-known/agent-card.json");
    expect(manifest.surfaces.llmsTxt).toBe("https://gateway.zae.life/llms.txt");
    expect(manifest.epistemicBoundary.selfAsserted).toBe(true);
    expect(manifest.epistemicBoundary.grantsAuthority).toBe(false);
    expect(manifest.epistemicBoundary.verificationNote.length).toBeGreaterThan(0);

    // Issue #96 discovery fields.
    expect(manifest.participantProfile).toBe(
      "https://gateway.zae.life/.well-known/agent-federation/profile.json",
    );
    expect(manifest.admission.challenge).toBe("https://gateway.zae.life/federation/challenge");
    expect(manifest.admission.challengeMethod).toBe("GET");
    expect(manifest.admission.register).toBe("https://gateway.zae.life/federation/register");
    expect(manifest.admission.registerMethod).toBe("POST");
    expect(manifest.admission.contract).toContain("docs/FEDERATION-ADMISSION.md");
    expect(manifest.admission.joinPath).toContain("docs/federation/join.md");
    expect(manifest.demoCaveat).toContain("demo");
    expect(manifest.demoCaveat).toContain("local acceptance");
    expect(manifest.demoCaveat).toContain("not authority");
  });

  test("pins agree with docs/pins.json and the compat-spec digest is well formed", () => {
    const manifest = JSON.parse(
      readFileSync(path.join(REPO_ROOT, ".well-known", "agent-federation.json"), "utf8"),
    ) as { pinnedContracts: { compatSpecDigest: string; engine: string; identityCore: string } };
    const pins = JSON.parse(readFileSync(path.join(REPO_ROOT, "docs", "pins.json"), "utf8")) as {
      "contract-builder": { sha: string };
      uia: { revision: string };
    };
    expect(manifest.pinnedContracts.compatSpecDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(manifest.pinnedContracts.engine).toContain(pins["contract-builder"].sha);
    expect(manifest.pinnedContracts.identityCore).toBe(`UIA-CORE-001@${pins.uia.revision}`);
  });

  test("the advertised participant profile route answers 200 and is a valid Participant Profile v0", async () => {
    const manifest = JSON.parse(
      readFileSync(path.join(REPO_ROOT, ".well-known", "agent-federation.json"), "utf8"),
    ) as { participantProfile: string };
    const response = await handler()(get(new URL(manifest.participantProfile).pathname));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
    const text = await response.text();
    const profile = JSON.parse(text) as Record<string, unknown>;
    expect(validateProfileDocument(profile)).toEqual([]);
    expect(canonicalProfileFromBytes(new TextEncoder().encode(text)).ok).toBe(true);
    expect(profile.role).toBe("gateway");
  });

  test("rejects non-GET methods for the manifest and profile", async () => {
    const h = handler();
    expect((await h(post("/.well-known/agent-federation.json"))).status).toBe(405);
    expect((await h(post("/.well-known/agent-federation/profile.json"))).status).toBe(405);
  });
});

describe("discovery: cold start from the agent card reaches the challenge call", () => {
  test("the challenge endpoint named by the agent card answers 200 with a nonce", async () => {
    const card = JSON.parse(readFileSync(path.join(REPO_ROOT, ".well-known", "agent-card.json"), "utf8")) as {
      registration: { challenge: string; register: string };
    };
    const challenge = await handler()(get(new URL(card.registration.challenge).pathname));
    expect(challenge.status).toBe(200);
    const body = (await challenge.json()) as { nonce: string; expiresAt: number };
    expect(typeof body.nonce).toBe("string");
    expect(body.nonce.length).toBeGreaterThan(0);
    expect(typeof body.expiresAt).toBe("number");
    // The register endpoint is a POST route and is present on the same origin.
    expect(new URL(card.registration.register).origin).toBe(new URL(card.registration.challenge).origin);
  });
});
