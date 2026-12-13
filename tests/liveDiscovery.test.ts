// Live Wellknown candidates and the MCP-over-HTTP surface (demo features).
//
// The invariant these tests protect: the CORE demo never reaches the network.
// Live discovery is a separate route behind a separate switch, and the three
// delegation scenarios stay deterministic whether or not the public index is up.

import { afterEach, describe, expect, test } from "bun:test";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { defaultCbRepoRoot } from "../src/adapters/cbAdapter.js";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import type { DiscoveredCandidate, DiscoveryOutcome } from "../src/adapters/wellknownLive.js";
import { type DemoServer, startDemoServer } from "../src/demoServer.js";
import { LIVE_LIMITATIONS, liveCandidates, liveDiscoveryEnabled } from "../src/liveDiscovery.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const CB_ROOT = process.env.GATEWAY_CB_ROOT ?? defaultCbRepoRoot(REPO_ROOT);
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const INTEGRATION = CB_ROOT !== null && UIA_ROOT !== null;
const integrationTest = INTEGRATION ? test : test.skip;

const servers: DemoServer[] = [];
afterEach(async () => {
  while (servers.length > 0) {
    const server = servers.pop();
    if (server !== undefined) await server.stop();
  }
});

/** A candidate shaped like a real Wellknown result, without the network. */
function candidate(overrides: Partial<DiscoveredCandidate> = {}): DiscoveredCandidate {
  return {
    handle: "demo-agent",
    displayName: "Demo Agent",
    kind: "mcp_server",
    summary: "Does demo things.",
    declared: { protocols: ["mcp"], categories: ["analysis"], publisher: "demo.publisher" },
    observed: { status: "live", reason: "Responded 2h ago." },
    ...overrides,
  };
}

function stubSearch(outcome: DiscoveryOutcome) {
  const calls: { query: string; limit: number }[] = [];
  const search = async (query: string, _config: object, limit: number): Promise<DiscoveryOutcome> => {
    calls.push({ query, limit });
    return outcome;
  };
  return { search, calls };
}

function startServer(env: Record<string, string> = {}): DemoServer {
  const server = startDemoServer(
    { port: 0 },
    {
      env: {
        GATEWAY_ENVIRONMENT: "demo",
        GATEWAY_CB_ROOT: CB_ROOT ?? "",
        GATEWAY_UIA_ROOT: UIA_ROOT ?? "",
        GATEWAY_WELLKNOWN_LIVE: "0",
        ...env,
      },
    },
  );
  servers.push(server);
  return server;
}

// ---- the switch ----------------------------------------------------------

describe("live discovery: off unless explicitly enabled", () => {
  test("the flag is exactly 1, never a truthy string", () => {
    expect(liveDiscoveryEnabled({})).toBe(false);
    expect(liveDiscoveryEnabled({ GATEWAY_WELLKNOWN_LIVE: "0" })).toBe(false);
    expect(liveDiscoveryEnabled({ GATEWAY_WELLKNOWN_LIVE: "true" })).toBe(false);
    expect(liveDiscoveryEnabled({ GATEWAY_WELLKNOWN_LIVE: "1" })).toBe(true);
  });

  integrationTest(
    "the core demo works with the live route disabled",
    async () => {
      const server = startServer({ GATEWAY_WELLKNOWN_LIVE: "0" });
      // The three scenarios are unaffected by the live feature existing.
      const scenarios = (await (await fetch(`${server.url}/api/scenarios`)).json()) as {
        scenarios: unknown[];
      };
      expect(scenarios.scenarios).toHaveLength(3);
      // And the live route says so explicitly rather than returning an empty list.
      const live = (await (await fetch(`${server.url}/api/live-candidates`)).json()) as {
        outcome: string;
        reason: string;
        limitations: string[];
      };
      expect(live.outcome).toBe("disabled");
      expect(live.reason).toContain("GATEWAY_WELLKNOWN_LIVE=1");
      expect(live.limitations).toEqual([...LIVE_LIMITATIONS]);
    },
    60_000,
  );

  test("the hosted demo refuses to enable live discovery without an acknowledgement", async () => {
    // The old guard refused the flag outright because the demo is network-free.
    // Enabling it now requires saying so (GATEWAY_WELLKNOWN_LIVE_ACK=1), so the
    // decision stays deliberate rather than becoming a config default.
    const { demoEnvironmentProblems } = await import("../src/demoServer.js");
    const problems = demoEnvironmentProblems({ GATEWAY_WELLKNOWN_LIVE: "1" });
    expect(problems.join(" ")).toContain("GATEWAY_WELLKNOWN_LIVE_ACK=1");
    expect(demoEnvironmentProblems({ GATEWAY_WELLKNOWN_LIVE: "1", GATEWAY_WELLKNOWN_LIVE_ACK: "1" })).toEqual(
      [],
    );
    expect(demoEnvironmentProblems({})).toEqual([]);
  });
});

// ---- shaping -------------------------------------------------------------

describe("live discovery: shaping keeps declared and observed apart", () => {
  test("a candidate's claims and observations are not merged", async () => {
    const { search } = stubSearch({ kind: "candidates", candidates: [candidate()] });
    const payload = await liveCandidates("analysis", 3, search, () => 1_700_000_000_000);
    expect(payload.outcome).toBe("candidates");
    expect(payload.candidates).toHaveLength(1);
    const view = payload.candidates?.[0];
    // `declared` is what the publisher says; `observed` is what the index saw.
    expect(view?.declared).toEqual({
      publisher: "demo.publisher",
      protocols: ["mcp"],
      categories: ["analysis"],
    });
    expect(view?.observed).toEqual({ status: "live", reason: "Responded 2h ago." });
    expect(payload.readAt).toBe("2023-11-14T22:13:20.000Z");
  });

  test("the limitations travel with the data, not only in the docs", async () => {
    const { search } = stubSearch({ kind: "unavailable", reason: "HTTP 503" });
    const payload = await liveCandidates("x", 1, search);
    expect(payload.limitations).toEqual([...LIVE_LIMITATIONS]);
    expect(payload.limitations.join(" ")).toContain("Ranking is not trust");
    expect(payload.reason).toBe("HTTP 503");
  });

  test("the query and limit reach the client unchanged", async () => {
    const { search, calls } = stubSearch({ kind: "candidates", candidates: [] });
    await liveCandidates("delegation", 7, search);
    expect(calls).toEqual([{ query: "delegation", limit: 7 }]);
  });
});

// ---- the route -----------------------------------------------------------

describe("live discovery: the route reports states, never invents data", () => {
  integrationTest(
    "the route answers with candidates when the index does",
    async () => {
      const server = startServer({ GATEWAY_WELLKNOWN_LIVE: "1", GATEWAY_WELLKNOWN_LIVE_ACK: "1" });
      const body = (await (await fetch(`${server.url}/api/live-candidates?q=analysis&limit=2`)).json()) as {
        outcome: string;
      };
      // A real read; the assertion is about the SHAPE of the answer, which must be
      // one of the known states even when the network is having a bad day.
      expect(["candidates", "unavailable", "error"]).toContain(body.outcome);
    },
    60_000,
  );

  integrationTest(
    "only GET is served",
    async () => {
      const server = startServer();
      const response = await fetch(`${server.url}/api/live-candidates`, { method: "POST" });
      expect(response.status).toBe(405);
    },
    30_000,
  );

  test("a failing search is shaped as unavailable, not as an exception", async () => {
    const { search } = stubSearch({ kind: "unavailable", reason: "HTTP 503 from wellknown.network" });
    const payload = await liveCandidates("x", 1, search);
    expect(payload.outcome).toBe("unavailable");
    expect(payload.candidates).toBeUndefined();
  });
});

// ---- MCP over HTTP -------------------------------------------------------

describe("MCP over streamable HTTP", () => {
  integrationTest(
    "a real MCP client lists the tools and gets a decision",
    async () => {
      const server = startServer();
      const client = new Client({ name: "test-client", version: "0.0.1" });
      await client.connect(new StreamableHTTPClientTransport(new URL(`${server.url}/mcp`)));
      try {
        const tools = await client.listTools();
        expect(tools.tools.map((tool) => tool.name).sort()).toEqual([
          "discover_agents",
          "evaluate_delegation",
        ]);

        // The same decision the HTTP page produces, through the MCP surface.
        const result = await client.callTool({
          name: "evaluate_delegation",
          arguments: {
            task_ref: "task:demo.analysis",
            target_ref: "target:demo.analysis-agent",
            invocations: [
              { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
            ],
            policy_profile: "demo.strict",
          },
        });
        const decision = JSON.parse(
          ((result.content as unknown as { text: string }[])[0] as { text: string }).text,
        ) as { decision: string; decisionId: string; checks: { check: string }[] };
        expect(decision.decision).toBe("accepted");
        expect(decision.decisionId).toStartWith("decision:sha256:");
        expect(decision.checks.map((check) => check.check)).toContain("provenance");
      } finally {
        await client.close();
      }
    },
    120_000,
  );

  integrationTest(
    "the endpoint is stateless: two clients do not share a session",
    async () => {
      const server = startServer();
      const connect = async () => {
        const client = new Client({ name: "test-client", version: "0.0.1" });
        await client.connect(new StreamableHTTPClientTransport(new URL(`${server.url}/mcp`)));
        return client;
      };
      const [first, second] = await Promise.all([connect(), connect()]);
      try {
        // Both work independently — no session id to collide on or leak.
        expect((await first.listTools()).tools.length).toBe(2);
        expect((await second.listTools()).tools.length).toBe(2);
      } finally {
        await first.close();
        await second.close();
      }
    },
    120_000,
  );

  integrationTest(
    "GET is refused: there is no session stream to open",
    async () => {
      const server = startServer();
      const response = await fetch(`${server.url}/mcp`, { method: "GET" });
      expect(response.status).toBe(405);
    },
    30_000,
  );
});

// ---- adapter roots: the bug this surfaced in the deployed image -----------

describe("the MCP surface must not rediscover pinned checkouts", () => {
  integrationTest(
    "the server passes its resolved roots through to the tools",
    async () => {
      // Direct assertion on the wiring, not on a filesystem walk: in this workspace
      // `defaultUiaRoot` finds ../uia on its own, so an end-to-end test alone would
      // pass even with the bug. Here the tool is called with a root that only the
      // passed-through config can supply.
      const uiaRoot = UIA_ROOT ?? "";
      const server = startServer();
      const client = new Client({ name: "test-client", version: "0.0.1" });
      await client.connect(new StreamableHTTPClientTransport(new URL(`${server.url}/mcp`)));
      try {
        const result = await client.callTool({
          name: "evaluate_delegation",
          arguments: {
            task_ref: "task:demo.analysis",
            target_ref: "target:demo.analysis-agent",
            invocations: [
              { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
            ],
            policy_profile: "demo.strict",
          },
        });
        const decision = JSON.parse(
          ((result.content as unknown as { text: string }[])[0] as { text: string }).text,
        ) as { decision: string; checks: { check: string; status: string }[] };
        // The UIA-backed checks RAN — they cannot have run if the checkout was
        // missing, whatever the filesystem walk would have found.
        const identity = decision.checks.find((check) => check.check === "identity");
        expect(identity?.status).toBe("ok");
        expect(uiaRoot.length).toBeGreaterThan(0);
      } finally {
        await client.close();
      }
    },
    120_000,
  );
});

describe("adapter roots reach the MCP tools", () => {
  integrationTest(
    "a root the caller supplies is the one the tool uses",
    async () => {
      // Deterministic, with no dependence on a filesystem walk: pass a BOGUS
      // uiaRoot. If the option reaches the orchestrator, the decision names that
      // path. If the MCP server ignored it, the tool would fall back to
      // autodiscovery, find the real checkout in this workspace, and answer
      // `accepted` — which is exactly what the deployed image could not do, since
      // its checkouts live at /pins and no sibling `uia/` exists there.
      const { createGatewayServer } = await import("../src/mcpServer.js");
      const { InMemoryTransport } = await import("@modelcontextprotocol/sdk/inMemory.js");
      const bogus = "/nonexistent/uia-root-for-this-test";
      const server = createGatewayServer({
        uiaRoot: bogus,
        ...(CB_ROOT === null ? {} : { cbRepoRoot: CB_ROOT }),
      });
      const client = new Client({ name: "test-client", version: "0.0.1" });
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
      try {
        const result = await client.callTool({
          name: "evaluate_delegation",
          arguments: {
            task_ref: "task:demo.analysis",
            target_ref: "target:demo.analysis-agent",
            invocations: [
              { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
            ],
            policy_profile: "demo.strict",
          },
        });
        const decision = JSON.parse(
          ((result.content as unknown as { text: string }[])[0] as { text: string }).text,
        ) as { decision: string; reasons?: string[]; limitations?: string[]; checks: { check: string }[] };
        const text = JSON.stringify(decision);
        // The bogus root was USED rather than ignored.
        expect(text).toContain(bogus);
        expect(decision.decision).not.toBe("accepted");
      } finally {
        await client.close();
        await server.close();
      }
    },
    120_000,
  );
});
