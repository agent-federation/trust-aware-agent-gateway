# Video script — Trust-aware Agent Gateway (Agent Stack 48)

Target length: **3:30–4:00** (check the lablab field limit before recording).
Recording setup: terminal + browser side by side; the demo page is
<https://gateway.zae.life>. Say the words in quotes as written; everything
claimed here is implemented and shown — nothing more.

Updated 2026-12-13 to cover what shipped after the first cut: signed evidence
bundles with a pinned trust root (#23), the runtime target registry and its
verified-evidence ceiling (#45), `discover_agents` and MCP over streamable HTTP
(#15/#54), and the live Wellknown candidates panel.

| # | Time | On screen | Narration |
|---|---|---|---|
| 1 | 0:00–0:18 | Title slide / repo README | "AI agents increasingly delegate tasks to other agents. Before delegating, an operator needs two separate answers: does the interaction conform to the declared contract, and what does identity and provenance evidence actually establish? Collapsing both into one trust score is exactly what this project refuses to do." |
| 2 | 0:18–0:48 | Slide: three evidence domains | "Trust-aware Agent Gateway is an MCP gateway with two tools: `evaluate_delegation`, and the read-only `discover_agents`. `evaluate_delegation` resolves local registries, then runs three separate evidence domains. Contract Builder performs a real build and check of the declared task-contract project. UIA performs real library operations: identity-version binding, lineage, and the required proof. Wellknown optionally adds observation context, supplementary only. An explicit frozen policy combines them into `accepted`, `rejected` or `needs_review`, with source-labelled evidence. The gateway never invokes the target agent and never issues authority." |
| 3 | 0:48–1:02 | README decisions table | "Decisions fail closed, and say why. `accepted` only when every required rule is satisfied by appropriate evidence. `rejected` only on a demonstrable violation. `needs_review` when a required condition cannot be established. Missing evidence is never positive evidence." |
| 4 | 1:02–1:29 | Slide: trust boundaries | "Trust boundaries are part of the design. A runtime target registry is external data, so its entries are capped at `needs_review` unless the evidence carries a detached Ed25519 signature that verifies against a pinned trust root, comes from an authorized key, and describes this exact target. All three must hold. A signature never makes evidence true: the policy still evaluates every rule. And keys are code, never registry data, so a registry cannot certify itself." |
| 5 | 1:29–1:55 | Browser: gateway.zae.life, click **Accepted** | "This is the hosted demo: one page over the same orchestrator the MCP server uses, and every click runs a real Contract Builder process inside the container. Accepted: the invocation matches the declared contract, the identity binding matches, and the trusted assessment proof holds under the frozen policy. Every check on the page is labelled with its source." |
| 6 | 1:55–2:19 | Click **Rejected** | "Rejected, with a real Contract Builder diagnostic: the invocation payload kind does not match the declared task input kind. This is not a heuristic. It is the engine's own check, preserved verbatim, and the decision names exactly which rule was violated. Explain conformance can diff the two runs to say what changed." |
| 7 | 2:19–2:45 | Click **Needs review**; scroll to limitations + Wellknown line | "Needs review. The assessment evidence a required provenance rule needs is missing. Note what happens with the optional Wellknown observation: it is recorded as supplementary context, it never satisfies identity or provenance rules, and it cannot flip the decision. Missing evidence stays missing. The outcome is a question for a human, not a silent accept." |
| 8 | 2:45–3:19 | Terminal `bun run demo` → `DEMO PASS`; audit trail; live agents panel | "Everything is auditable and reproducible. Every decision lands in an append-only ledger with a verified sha256 chain. The exact pinned revisions of Contract Builder and UIA are published in the repository, and the same three outcomes reproduce locally, ending with a demo pass. The same two tools are also served over streamable HTTP at `/mcp`. And the live Wellknown panel is separate from all of it: it reads the public index, keeps declared and observed apart, and never selects a target. Ranking is not trust." |
| 9 | 3:19–3:45 | Slide: honest limitations | "What this is not. The gateway does not prove runtime behavior of any agent. It does not establish honesty, and it does not grant authorization. Discovery results are ranked, evidence-labelled context for a human, never auto-selection. The key set is static for this build: no rotation, no revocation. And when a needed upstream primitive does not exist, the gateway reports `unavailable` and fails closed instead of inventing evidence." |
| 10 | 3:45–3:55 | Title slide / repo URL | "Trust-aware Agent Gateway. Verifiable, explainable agent-to-agent delegation. The repository and the hosted demo are linked below." |

## Recording cues

- Keep the terminal font large enough that `DEMO PASS` and the three decision
  badges are readable at 1080p.
- Before take: hard-refresh the demo page; the audit trail should show a clean
  chain (`VERIFIED`) — click each button once in a fresh take so the ledger
  grows visibly.
- Segment 8 needs the pinned sibling checkouts (`GATEWAY_CB_ROOT` /
  `GATEWAY_UIA_ROOT`); do not show env values on screen, the pin SHAs are in
  the repo.
- If the live Wellknown observation shows `unavailable` during take 7, that is
  the script's line, not a failure: keep it — it demonstrates fail-closed
  behaviour.
- The live agents panel in segment 8 is the only network-dependent part of the
  page; if the public index is down, it shows `unavailable` and the narration
  still holds (ranking is not trust). Do not edit that state out.
- The runtime-registry/signed-evidence segment is a slide, not a demo click:
  the hosted scenario buttons run on the built-in demo path, where the ceiling
  does not apply. Do not imply otherwise on screen.

## Speaker notes per slide (slides deck mirrors this structure)

Slides live at `docs/submission/slides.pptx`; slide numbers match rows 1, 3, 4,
5, 6, 7, 8, 9, 10 above (the deck has an extra "what it is" slide for the MCP
surface).
