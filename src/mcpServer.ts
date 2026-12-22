// MCP server entry (Issue #9, Slice 5).
//
// Exposes exactly one public tool: evaluate_delegation. No Wellknown proxy,
// no discovery tool, no generic pass-through.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  DISCOVERY_LIMIT_MAX,
  DISCOVERY_LIMITATIONS,
  searchLiveCandidates,
} from "./adapters/wellknownLive.js";
import {
  type AcceptancePage,
  type AdmissionStore,
  acceptancePage,
  DEFAULT_ADMISSION_STORE_DIR,
  DISCOVERY_ACCEPTANCE_LIMIT,
  FileAdmissionStore,
} from "./admission.js";
import { formatConformance } from "./conformance.js";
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
  explain_conformance: z
    .boolean()
    .optional()
    .describe(
      "For a rejected contract: diff the proposed invocation against the task's reference example " +
        "and explain what to change (two extra CB runs on temp workspaces, --no-write). " +
        "Derived context only; it never changes the decision.",
    ),
};

type EvaluateInput = {
  task_ref: string;
  target_ref: string;
  invocations: { id: string; payload_kind: string; relations: { target_task: string } }[];
  policy_profile: string;
  include_wellknown_observation?: boolean | undefined;
  explain_conformance?: boolean | undefined;
};

const DiscoverInputSchema = {
  query: z
    .string()
    .min(1)
    .max(200)
    .describe("Natural-language need or keyword for the Wellknown index (read-only discovery)."),
  limit: z
    .number()
    .int()
    .min(1)
    .max(DISCOVERY_LIMIT_MAX)
    .optional()
    .describe(`Maximum candidates to return (1-${String(DISCOVERY_LIMIT_MAX)}).`),
};

type DiscoverInput = { query: string; limit?: number | undefined };

/**
 * How live discovery reaches the network.
 *
 * Injectable so a test can assert the discovery OUTPUT SHAPE without depending on
 * a public service being up. This is not a test-only convenience: the shape
 * assertions are about what `discover_agents` returns, and making them depend on
 * Wellknown's availability made a network hiccup fail a "network-free core"
 * suite (issue #50). The live path itself is still exercised in the
 * workflow_dispatch job, where a network failure is an expected outcome.
 */
export type LiveDiscoverySearch = typeof searchLiveCandidates;

export interface GatewayServerOptions {
  /** Overrides the live search. Defaults to the real bounded HTTP client. */
  readonly liveSearch?: LiveDiscoverySearch;
  /**
   * Adapter roots, passed through to the orchestrator.
   *
   * Load-bearing in the container: `defaultUiaRoot` searches upward from the
   * repository for a sibling `uia/` checkout, which exists in a dev workspace
   * but not in the image, where the pinned checkouts live at `/pins`. Without
   * these the MCP surface evaluated delegations that the HTTP page had already
   * accepted, and answered `UIA checkout not found` — a fail-closed answer, but
   * for the wrong reason.
   */
  readonly cbRepoRoot?: string;
  readonly uiaRoot?: string;
  /**
   * Local acceptance store exposed read-only by `discover_agents` (Issue #87).
   * Defaults to the gateway's local `data/admission` store; tests inject a
   * memory or temporary store.
   */
  readonly admissionStore?: AdmissionStore;
  /** Maximum local acceptance entries returned by discover_agents (latest N). */
  readonly admissionDiscoveryLimit?: number;
}

/** Standing caveat attached to local acceptance state in discovery output. */
export const LOCAL_ACCEPTANCE_LIMITATION =
  "Local acceptances are local recognition records, not authority, not a grant, and not discovery ranking (ranking is not trust). Inline self-declared records admitted through the operator registration gate carry identity_basis self_asserted; domain-bound identity publications resolved from the participant's home_domain carry identity_basis resolved with publication URL, digest and resolution time. Results are the latest N with a total count.";

function localAcceptanceExposure(
  store: AdmissionStore,
  limit: number,
): {
  readonly local_acceptances: AcceptancePage | null;
  readonly limitation: string | null;
} {
  try {
    return { local_acceptances: acceptancePage(store, limit), limitation: null };
  } catch {
    return {
      local_acceptances: null,
      limitation: "Local acceptance state is unavailable: the local acceptance store could not be read.",
    };
  }
}

export function createGatewayServer(options: GatewayServerOptions = {}): McpServer {
  const liveSearch = options.liveSearch ?? searchLiveCandidates;
  const admissionStore = options.admissionStore ?? new FileAdmissionStore(DEFAULT_ADMISSION_STORE_DIR);
  const admissionDiscoveryLimit = options.admissionDiscoveryLimit ?? DISCOVERY_ACCEPTANCE_LIMIT;
  const server = new McpServer({ name: GATEWAY_NAME, version: GATEWAY_VERSION });
  server.registerTool(
    "evaluate_delegation",
    {
      title: "Evaluate agent-to-agent delegation",
      description:
        "Evaluate whether a proposed agent-to-agent delegation is locally acceptable. " +
        "Returns accepted | rejected | needs_review with source-labelled evidence. " +
        "With explain_conformance=true a rejected contract also carries a CB conformance diff " +
        "(what to change, in CB's own rule terms). " +
        "Contextual local decision: no authority is issued and no target agent is invoked.",
      inputSchema: EvaluateInputSchema,
    },
    async (input: EvaluateInput) => {
      try {
        // include_wellknown_observation is part of the REQUEST, explain_conformance
        // part of the CONFIG: the two arguments are not interchangeable, and a
        // flag placed in the wrong one is silently ignored.
        const result = await evaluateDelegation(
          {
            taskRef: input.task_ref,
            targetRef: input.target_ref,
            invocations: input.invocations,
            policyProfile: input.policy_profile,
            ...(input.include_wellknown_observation === undefined
              ? {}
              : { includeWellknownObservation: input.include_wellknown_observation }),
          },
          {
            ...(options.cbRepoRoot === undefined ? {} : { cbRepoRoot: options.cbRepoRoot }),
            ...(options.uiaRoot === undefined ? {} : { uiaRoot: options.uiaRoot }),
            ...(input.explain_conformance === undefined
              ? {}
              : { explainConformance: input.explain_conformance }),
          },
        );
        const text =
          result.conformance === undefined
            ? JSON.stringify(result, null, 2)
            : `${JSON.stringify(result, null, 2)}\n\nConformance vs ${result.conformance.baselineRef ?? "an unknown reference"}:\n${formatConformance(result.conformance)}`;
        return {
          content: [{ type: "text" as const, text }],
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
  server.registerTool(
    "discover_agents",
    {
      title: "Discover candidate agents (read-only)",
      description:
        "Search the Wellknown index for live candidate agents/tools with evidence labels " +
        "(declared publisher metadata vs observed liveness). Also exposes bounded local " +
        "acceptance state read-only with its recorded identity_basis (resolved or self_asserted); " +
        "local recognition only. Discovery context for a human: ranking is not trust, " +
        "and this tool never selects targets for evaluate_delegation.",
      inputSchema: DiscoverInputSchema,
    },
    async (input: DiscoverInput) => {
      const exposure = localAcceptanceExposure(admissionStore, admissionDiscoveryLimit);
      const limitations = [
        ...DISCOVERY_LIMITATIONS,
        LOCAL_ACCEPTANCE_LIMITATION,
        ...(exposure.limitation === null ? [] : [exposure.limitation]),
      ];
      const localAcceptances = exposure.local_acceptances;
      // Live discovery is opt-in like the smoke: without the flag the tool
      // returns an explicit unavailable state instead of touching the network.
      if (process.env.GATEWAY_WELLKNOWN_LIVE !== "1") {
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                outcome: "unavailable",
                reason: "Live discovery is disabled; set GATEWAY_WELLKNOWN_LIVE=1 to opt in.",
                limitations,
                local_acceptances: localAcceptances,
              }),
            },
          ],
        };
      }
      const outcome = await liveSearch(input.query, {}, input.limit ?? DISCOVERY_LIMIT_MAX);
      if (outcome.kind !== "candidates") {
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                outcome: outcome.kind,
                reason: outcome.reason,
                limitations,
                local_acceptances: localAcceptances,
              }),
            },
          ],
        };
      }
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(
              {
                outcome: "candidates",
                candidates: outcome.candidates,
                limitations,
                local_acceptances: localAcceptances,
              },
              null,
              2,
            ),
          },
        ],
      };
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
