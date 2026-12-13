// Discovery tests (Issue #15 acceptance).

import { describe, expect, test } from "bun:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  DISCOVERY_LIMIT_MAX,
  DISCOVERY_LIMITATIONS,
  type DiscoveryOutcome,
  mapSearchResultToCandidate,
  searchLiveCandidates,
} from "../src/adapters/wellknownLive.js";
import type { LiveDiscoverySearch } from "../src/mcpServer.js";

const LIVE_ENABLED = process.env.GATEWAY_WELLKNOWN_LIVE === "1";

type FetchStub = (input: URL) => Promise<Response>;

function stubOf(fetchImpl: FetchStub): { fetchImpl: typeof fetch } {
  return { fetchImpl: fetchImpl as unknown as typeof fetch };
}

function searchDocument(handles: readonly string[]): Record<string, unknown> {
  return {
    results: handles.map((handle) => ({
      id: `ag_${handle}`,
      handle,
      name: `Agent ${handle}`,
      kind: "mcp_server",
      summary: "Demo candidate summary",
      publisherName: "demo-publisher",
      protocols: ["mcp"],
      categories: ["dev"],
      status: "live",
      statusReason: "Responded 1h ago.",
    })),
  };
}

describe("mapSearchResultToCandidate (evidence labels)", () => {
  test("labels declared publisher metadata vs observed status", () => {
    const candidate = mapSearchResultToCandidate((searchDocument(["a"]).results as unknown[])[0]);
    expect(candidate).not.toBeNull();
    expect(candidate?.declared.publisher).toBe("demo-publisher");
    expect(candidate?.declared.protocols).toEqual(["mcp"]);
    expect(candidate?.observed.status).toBe("live");
    expect(candidate?.observed.reason).toContain("Responded");
  });

  test("malformed result (no handle) -> null -> error path", () => {
    expect(mapSearchResultToCandidate({ name: "no handle" })).toBeNull();
    expect(mapSearchResultToCandidate(null)).toBeNull();
    expect(mapSearchResultToCandidate("string")).toBeNull();
  });

  test("missing optional fields degrade to safe defaults, not errors", () => {
    const candidate = mapSearchResultToCandidate({ handle: "h" });
    expect(candidate?.displayName).toBe("h");
    expect(candidate?.declared.publisher).toBe("unknown");
    expect(candidate?.declared.protocols).toEqual([]);
    expect(candidate?.observed.status).toBe("unknown");
  });
});

describe("searchLiveCandidates (bounded, one request)", () => {
  test("returns labelled candidates with the standing limitations", async () => {
    let calls = 0;
    const outcome = await searchLiveCandidates(
      "analysis",
      stubOf(async () => {
        calls += 1;
        return new Response(JSON.stringify(searchDocument(["a", "b"])), { status: 200 });
      }),
    );
    expect(outcome.kind).toBe("candidates");
    if (outcome.kind === "candidates") {
      expect(outcome.candidates.map((candidate) => candidate.handle)).toEqual(["a", "b"]);
      expect(outcome.candidates[0]?.declared.publisher).toBe("demo-publisher");
      expect(outcome.candidates[0]?.observed.status).toBe("live");
    }
    expect(calls).toBe(1);
    expect(DISCOVERY_LIMITATIONS.some((line) => line.includes("ranking is not trust"))).toBe(true);
  });

  test("limit is capped at DISCOVERY_LIMIT_MAX and applied server-side", async () => {
    let requestedLimit = "";
    const outcome = await searchLiveCandidates(
      "q",
      stubOf(async (url) => {
        requestedLimit = url.searchParams.get("limit") ?? "";
        return new Response(JSON.stringify(searchDocument(["1", "2", "3", "4", "5", "6", "7"])), {
          status: 200,
        });
      }),
      99,
    );
    expect(requestedLimit).toBe(String(DISCOVERY_LIMIT_MAX));
    if (outcome.kind === "candidates") expect(outcome.candidates).toHaveLength(DISCOVERY_LIMIT_MAX);
  });

  test("empty results -> explicit empty candidate list (not an error)", async () => {
    const outcome = await searchLiveCandidates(
      "q",
      stubOf(async () => new Response(JSON.stringify({ results: [] }), { status: 200 })),
    );
    expect(outcome.kind).toBe("candidates");
    if (outcome.kind === "candidates") expect(outcome.candidates).toEqual([]);
  });

  test("non-200 -> unavailable", async () => {
    const outcome = await searchLiveCandidates(
      "q",
      stubOf(async () => new Response("", { status: 429 })),
    );
    expect(outcome.kind).toBe("unavailable");
    if (outcome.kind === "unavailable") expect(outcome.reason).toContain("429");
  });

  test("timeout/abort -> unavailable", async () => {
    const outcome = await searchLiveCandidates(
      "q",
      stubOf(async () => {
        const abort = new AbortController();
        abort.abort();
        return fetch("https://wellknown.network/api/v1/search", { signal: abort.signal });
      }),
    );
    expect(outcome.kind).toBe("unavailable");
  });

  test("malformed response body -> error", async () => {
    const outcome = await searchLiveCandidates(
      "q",
      stubOf(async () => new Response("garbage", { status: 200 })),
    );
    expect(outcome.kind).toBe("error");
  });

  test("missing results array -> error", async () => {
    const outcome = await searchLiveCandidates(
      "q",
      stubOf(async () => new Response(JSON.stringify({}), { status: 200 })),
    );
    expect(outcome.kind).toBe("error");
  });

  test("malformed candidate shape inside results -> error (no silent drop)", async () => {
    const outcome = await searchLiveCandidates(
      "q",
      stubOf(async () => new Response(JSON.stringify({ results: [{ no_handle: true }] }), { status: 200 })),
    );
    expect(outcome.kind).toBe("error");
    if (outcome.kind === "error") expect(outcome.reason).toContain("documented shape");
  });
});

describe("discover_agents MCP tool (protocol surface)", () => {
  async function withClient(
    run: (client: Client) => Promise<void>,
    options: { liveSearch?: LiveDiscoverySearch } = {},
  ): Promise<void> {
    const { createGatewayServer } = await import("../src/mcpServer.js");
    const server = createGatewayServer(
      options.liveSearch === undefined ? {} : { liveSearch: options.liveSearch },
    );
    const client = new Client({ name: "test-client", version: "0.0.1" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      await run(client);
    } finally {
      await client.close();
      await server.close();
    }
  }

  test("exposes exactly two tools: evaluate_delegation and discover_agents", async () => {
    await withClient(async (client) => {
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name).sort()).toEqual(["discover_agents", "evaluate_delegation"]);
      const discover = tools.tools.find((tool) => tool.name === "discover_agents");
      expect(discover?.description).toContain("ranking is not trust");
      expect(discover?.description).toContain("never selects targets");
    });
  });

  test("without the live flag: explicit unavailable state, no network", async () => {
    const previous = process.env.GATEWAY_WELLKNOWN_LIVE;
    delete process.env.GATEWAY_WELLKNOWN_LIVE;
    try {
      await withClient(async (client) => {
        const result = await client.callTool({ name: "discover_agents", arguments: { query: "analysis" } });
        const payload = JSON.parse(
          ((result.content as unknown as { text: string }[])[0] as { text: string }).text,
        ) as {
          outcome: string;
          limitations: string[];
        };
        expect(payload.outcome).toBe("unavailable");
        expect(payload.limitations.some((line) => line.includes("ranking is not trust"))).toBe(true);
      });
    } finally {
      if (previous !== undefined) process.env.GATEWAY_WELLKNOWN_LIVE = previous;
    }
  });

  test("discovery output shape has no task/target resolution fields (discovery never selects)", async () => {
    // Issue #50: this asserts the SHAPE of the tool's output, which has nothing
    // to do with whether Wellknown is reachable. It used to call the real public
    // API, so a network hiccup failed the "network-free core" suite — the test
    // that broke CI on unrelated PRs. The live client is injected instead; the
    // real one is exercised by `bun run smoke:wellknown` in the dispatch job,
    // where a network failure is an expected outcome rather than a red check.
    const searched: string[] = [];
    const stub: LiveDiscoverySearch = async (query, _config, limit) => {
      searched.push(`${query}/${String(limit)}`);
      return {
        kind: "candidates",
        candidates: [
          {
            handle: "@demo/analysis-agent",
            displayName: "Demo Analysis Agent",
            kind: "agent",
            summary: "stub",
            declared: { protocols: ["mcp"], categories: ["analysis"], publisher: "demo" },
            observed: { status: "live", reason: "reachable" },
          },
          {
            handle: "@demo/other",
            displayName: "Another",
            kind: "agent",
            summary: "stub",
            declared: { protocols: ["mcp"], categories: [], publisher: "demo" },
            observed: { status: "unknown", reason: "not checked" },
          },
        ],
      };
    };

    process.env.GATEWAY_WELLKNOWN_LIVE = "1";
    try {
      await withClient(
        async (client) => {
          const result = await client.callTool({
            name: "discover_agents",
            arguments: { query: "demo", limit: 2 },
          });
          const payload = JSON.parse(
            ((result.content as unknown as { text: string }[])[0] as { text: string }).text,
          ) as {
            outcome: string;
            candidates: readonly {
              handle: string;
              declared: Record<string, unknown>;
              observed: Record<string, unknown>;
            }[];
          };
          expect(payload.outcome).toBe("candidates");
          // The core claim: discovery never carries selection fields.
          const text = JSON.stringify(payload);
          expect(text).not.toContain("taskRef");
          expect(text).not.toContain("targetRef");
          expect(text).not.toContain("policy_profile");
          expect(payload.candidates.length).toBeGreaterThan(0);
          for (const candidate of payload.candidates) {
            // Evidence labels stay apart: declared is publisher metadata, observed
            // is liveness — the distinction the tool exists to preserve.
            expect(candidate.declared).toBeDefined();
            expect(candidate.observed).toBeDefined();
          }
        },
        { liveSearch: stub },
      );
      // The limit reached the client bounded, and the query passed through.
      expect(searched).toEqual(["demo/2"]);
    } finally {
      delete process.env.GATEWAY_WELLKNOWN_LIVE;
    }
  });

  test("without the flag the tool does not reach the network at all", async () => {
    // The gate itself: no GATEWAY_WELLKNOWN_LIVE → explicit unavailable, and the
    // injected client is never called. This is the "network-free" promise made
    // testable rather than assumed.
    let called = 0;
    const stub: LiveDiscoverySearch = async () => {
      called += 1;
      return { kind: "unavailable", reason: "should not be called" } as DiscoveryOutcome;
    };
    delete process.env.GATEWAY_WELLKNOWN_LIVE;
    await withClient(
      async (client) => {
        const result = await client.callTool({ name: "discover_agents", arguments: { query: "demo" } });
        const payload = JSON.parse(
          ((result.content as unknown as { text: string }[])[0] as { text: string }).text,
        ) as { outcome: string; reason: string };
        expect(payload.outcome).toBe("unavailable");
        expect(payload.reason).toContain("GATEWAY_WELLKNOWN_LIVE=1");
      },
      { liveSearch: stub },
    );
    expect(called).toBe(0);
  });
});

describe("live discovery against the real service", () => {
  test.skipIf(!LIVE_ENABLED)(
    "real bounded discovery yields labelled candidates or an explicit degraded state",
    async () => {
      const outcome = await searchLiveCandidates("mcp");
      expect(["candidates", "unavailable", "error"]).toContain(outcome.kind);
      if (outcome.kind === "candidates") {
        for (const candidate of outcome.candidates) {
          expect(candidate.handle.length).toBeGreaterThan(0);
          expect(["live", "recently_observed", "unavailable", "unknown"]).toContain(
            candidate.observed.status,
          );
        }
      }
    },
    30_000,
  );
});
