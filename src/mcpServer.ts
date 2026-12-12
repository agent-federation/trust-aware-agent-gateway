// MCP server entry (Issue #9, Slice 5).
//
// Exposes exactly one public tool: evaluate_delegation. No Wellknown proxy,
// no discovery tool, no generic pass-through.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { evaluateDelegation } from "./orchestrator.js";

export const GATEWAY_NAME = "trust-aware-agent-gateway";
export const GATEWAY_VERSION = "0.1.0";

const InvocationSchema = z.object({
  id: z.string().min(1),
  payload_kind: z.string().min(1),
  relations: z.object({ target_task: z.string().min(1) }),
});

const EvaluateInputSchema = {
  task_ref: z.string().min(1).describe("Local task-contract registry ID (e.g. task:demo.analysis)."),
  target_ref: z.string().min(1).describe("Local target registry ID (e.g. target:demo.analysis-agent)."),
  invocations: z
    .array(InvocationSchema)
    .min(1)
    .describe("Proposed invocation entities checked by the task-contract profile."),
  policy_profile: z.string().min(1).describe("Local policy profile ID (demo.strict)."),
  include_wellknown_observation: z
    .boolean()
    .optional()
    .describe("Attach fixture-backed Wellknown observation context."),
};

type EvaluateInput = {
  task_ref: string;
  target_ref: string;
  invocations: { id: string; payload_kind: string; relations: { target_task: string } }[];
  policy_profile: string;
  include_wellknown_observation?: boolean | undefined;
};

export function createGatewayServer(): McpServer {
  const server = new McpServer({ name: GATEWAY_NAME, version: GATEWAY_VERSION });
  server.registerTool(
    "evaluate_delegation",
    {
      title: "Evaluate agent-to-agent delegation",
      description:
        "Evaluate whether a proposed agent-to-agent delegation is locally acceptable. " +
        "Returns accepted | rejected | needs_review with source-labelled evidence. " +
        "Contextual local decision: no authority is issued and no target agent is invoked.",
      inputSchema: EvaluateInputSchema,
    },
    async (input: EvaluateInput) => {
      try {
        const result = await evaluateDelegation({
          taskRef: input.task_ref,
          targetRef: input.target_ref,
          invocations: input.invocations,
          policyProfile: input.policy_profile,
          ...(input.include_wellknown_observation === undefined
            ? {}
            : { includeWellknownObservation: input.include_wellknown_observation }),
        });
        return {
          content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
          structuredContent: result as unknown as Record<string, unknown>,
        };
      } catch (error) {
        // Fail closed: an unexpected orchestrator error must not become an accept.
        const message = error instanceof Error ? error.message : String(error);
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                decision: "needs_review",
                reasons: [`Orchestrator error (fail-closed): ${message}`],
              }),
            },
          ],
        };
      }
    },
  );
  return server;
}

/** Starts the stdio MCP server; used by the demo client over InMemoryTransport in tests. */
export async function startStdioServer(): Promise<void> {
  const server = createGatewayServer();
  await server.connect(new StdioServerTransport());
  // Keep the process alive for the transport; stdio closes on EOF.
  await new Promise(() => {});
}

if (import.meta.main) {
  void startStdioServer();
}
