// MCP server tests (Issue #9, Slice 5 acceptance).
//
// Exercises the real MCP surface over InMemoryTransport: exactly one tool,
// end-to-end call through the MCP protocol.

import { describe, expect, test } from "bun:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createGatewayServer, GATEWAY_NAME } from "../src/mcpServer.js";

const DEMO_NOW = 1_700_000_000_000;

// The MCP surface calls evaluateDelegation with wall-clock defaults; the
// Wellknown observation freshness is the only time-sensitive part, and it is
// optional in requests. These tests avoid the observation flag.

async function withClient(run: (client: Client) => Promise<void>): Promise<void> {
  const server = createGatewayServer();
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

describe("evaluate_delegation MCP tool", () => {
  test("exposes exactly the two MVP tools (Issue #15 expanded the surface)", async () => {
    await withClient(async (client) => {
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name).sort()).toEqual(["discover_agents", "evaluate_delegation"]);
      const evaluate = tools.tools.find((tool) => tool.name === "evaluate_delegation");
      expect(evaluate?.description).toContain("no authority is issued");
    });
  });

  test("server identifies as trust-aware-agent-gateway", async () => {
    await withClient(async (client) => {
      const info = await client.getServerVersion();
      expect(info?.name).toBe(GATEWAY_NAME);
    });
  });

  test("end-to-end accepted decision over MCP", async () => {
    await withClient(async (client) => {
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
      expect(result.isError).toBeUndefined();
      const structured = result.structuredContent as { decision: string; policyProfile: string };
      expect(structured.decision).toBe("accepted");
      expect(structured.policyProfile).toBe("demo.strict");
    });
  });

  test("end-to-end rejected decision over MCP", async () => {
    await withClient(async (client) => {
      const result = await client.callTool({
        name: "evaluate_delegation",
        arguments: {
          task_ref: "task:demo.analysis",
          target_ref: "target:demo.analysis-agent",
          invocations: [
            { id: "INVOKE-001", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
          ],
          policy_profile: "demo.strict",
        },
      });
      const structured = result.structuredContent as { decision: string };
      expect(structured.decision).toBe("rejected");
    });
  });

  test("include_wellknown_observation still reaches the request (regression: it is not a config field)", async () => {
    // The flag lives in DelegationRequest, explain_conformance in
    // OrchestratorConfig. Sending one to the wrong argument is silent, so this
    // asserts the observable effect: the optional evidence is actually
    // evaluated (`not_requested` is the "flag never arrived" value).
    // The MCP surface uses wall-clock time and the fixture bundle is pinned to
    // a past instant, so the observation is correctly reported as stale
    // (`unknown`); the freshness rules themselves are covered by
    // tests/adapters/wellknownAdapter.test.ts.
    const args = {
      task_ref: "task:demo.analysis",
      target_ref: "target:demo.analysis-agent-insufficient",
      invocations: [
        { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
      ],
      policy_profile: "demo.strict",
    };
    await withClient(async (client) => {
      const without = await client.callTool({ name: "evaluate_delegation", arguments: args });
      const withObservation = await client.callTool({
        name: "evaluate_delegation",
        arguments: { ...args, include_wellknown_observation: true },
      });
      type Check = { check: string; status: string };
      const discovery = (result: unknown) =>
        (
          ((result as { structuredContent?: { checks: Check[] } }).structuredContent?.checks ?? []) as Check[]
        ).find((check) => check.check === "discovery_observation")?.status;
      expect(discovery(without)).toBe("not_requested");
      expect(discovery(withObservation)).toBe("unknown");
      expect(withObservation.structuredContent).toMatchObject({
        checks: expect.arrayContaining([
          expect.objectContaining({
            check: "discovery_observation",
            diagnostics: expect.arrayContaining([expect.stringContaining("stale")]),
          }),
        ]),
      });
      // Supplementary evidence never flips the decision.
      expect((withObservation.structuredContent as { decision: string }).decision).toBe("needs_review");
    });
  });

  test("explain_conformance adds a readable diff without changing existing response fields", async () => {
    const INVALID = [
      { id: "INVOKE-001", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
    ];
    const args = {
      task_ref: "task:demo.analysis",
      target_ref: "target:demo.analysis-agent",
      invocations: INVALID,
      policy_profile: "demo.strict",
    };
    await withClient(async (client) => {
      const plain = await client.callTool({ name: "evaluate_delegation", arguments: args });
      const explained = await client.callTool({
        name: "evaluate_delegation",
        arguments: { ...args, explain_conformance: true },
      });
      const before = plain.structuredContent as Record<string, unknown>;
      const after = explained.structuredContent as Record<string, unknown>;
      expect(before.conformance).toBeUndefined();
      // Same decision, same evidence: the explanation is additive.
      expect(after.decision).toBe(before.decision);
      expect(after.reasons).toEqual(before.reasons);
      expect(after.checks).toEqual(before.checks);
      const text = (
        (explained.content as { type: string; text: string }[])[0] as {
          type: string;
          text: string;
        }
      ).text;
      const decoded = JSON.parse(text.split("\n\nConformance vs")[0] as string) as {
        conformance?: { outcome: string; diffs: { code: string }[] };
      };
      expect(decoded.conformance?.outcome).toBe("compared");
      expect(decoded.conformance?.diffs.map((delta) => delta.code)).toEqual([
        "demo.invocation.payload-kind-mismatch",
      ]);
      // The text content an MCP client reads carries the human-readable diff.
      expect(text).toContain("Conformance vs task:demo.analysis");
      expect(text).toContain("NEW     demo.invocation.payload-kind-mismatch");
      expect(text).toContain("audio-blob");
    });
  });

  test("fail-closed: unknown task_ref over MCP yields needs_review", async () => {
    await withClient(async (client) => {
      const result = await client.callTool({
        name: "evaluate_delegation",
        arguments: {
          task_ref: "task:nope",
          target_ref: "target:demo.analysis-agent",
          invocations: [
            { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
          ],
          policy_profile: "demo.strict",
        },
      });
      const structured = result.structuredContent as { decision: string; resolutionErrors: string[] };
      expect(structured.decision).toBe("needs_review");
      expect(structured.resolutionErrors[0]).toContain("Unknown task_ref");
    });
  });
});

void DEMO_NOW;
