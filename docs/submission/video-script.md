# Video script — Trust-aware Agent Gateway (Agent Stack 48)

Target length: **3:30–4:00** (check the lablab field limit before recording).
Recording setup: terminal + browser side by side; the demo page is
<https://gateway.zae.life>. Say the words in quotes as written; everything
claimed here is implemented and shown — nothing more.

| # | Time | On screen | Narration |
|---|---|---|---|
| 1 | 0:00–0:25 | Title slide / repo README | "AI agents increasingly delegate tasks to other agents — but before delegating, an operator needs two separate answers: does the proposed interaction conform to the declared contract, and what does identity and provenance evidence actually establish? Collapsing both into one trust score is exactly what we refuse to do." |
| 2 | 0:25–0:55 | `docs/ARCHITECTURE.md` component map | "Trust-aware Agent Gateway is an MCP gateway. `evaluate_delegation` resolves local registries, runs a real Contract Builder build of the declared task-contract project, runs real UIA library operations for identity binding and the required lineage proof, optionally attaches a Wellknown observation — and applies an explicit, frozen local policy. Three separate evidence domains. The gateway never invokes the target agent and never issues authority." |
| 3 | 0:55–1:10 | README decisions table | "The policy returns exactly three outcomes. `accepted` only when every required rule is satisfied by appropriate evidence. `rejected` only on a demonstrable violation. `needs_review` when a required condition cannot be established. Missing evidence is never positive evidence." |
| 4 | 1:10–1:45 | Browser: gateway.zae.life, click **Accepted** | "This is the hosted demo — one page over the same orchestrator the MCP server uses. Every click runs a real Contract Builder process inside the container. Accepted: the invocation matches the declared task contract, identity binding matches, and the trusted assessment proof holds under the frozen policy. Every check on the page is labelled with its source." |
| 5 | 1:45–2:15 | Click **Rejected** | "Rejected — with a real CB diagnostic: the invocation payload kind does not match the declared task input kind. This is not a heuristic: it is the engine's own check, preserved verbatim, and the decision says exactly which rule was violated." |
| 6 | 2:15–2:50 | Click **Needs review**; scroll to limitations + Wellknown line | "Needs review — the assessment evidence a required provenance rule needs is missing. Note what happens with the optional Wellknown observation: it is recorded as supplementary context, it never satisfies identity or provenance rules, and it cannot flip the decision. Missing evidence stays missing; the outcome is a question for a human, not a silent accept." |
| 7 | 2:50–3:20 | Terminal: `bun run demo` → `DEMO PASS`; scroll audit trail | "Everything is reproducible and auditable: the demo runs the same three outcomes locally against the pinned Contract Builder and UIA checkouts — the exact SHAs are in `docs/pins.json` — and every decision lands in an append-only ledger with a verified sha256 chain. A human operator can audit every decision without trusting the gateway's memory." |
| 8 | 3:20–3:50 | Slide: honest limitations | "What this is not: the gateway does not prove runtime behavior of any agent, does not establish honesty, and does not grant authorization. Discovery is ranked, evidence-labelled context for a human — never auto-selection. And when a needed upstream primitive does not exist yet, we say `unavailable` and fail closed instead of inventing evidence." |
| 9 | 3:50–4:00 | Title slide / repo URL | "Trust-aware Agent Gateway — verifiable, explainable agent-to-agent delegation. Repository and the hosted demo are linked below." |

## Recording cues

- Keep the terminal font large enough that `DEMO PASS` and the three decision
  badges are readable at 1080p.
- Before take: hard-refresh the demo page; the audit trail should show a clean
  chain (`VERIFIED`) — click each button once in a fresh take so the ledger
  grows visibly.
- Slide 7's local run needs the pinned sibling checkouts (`GATEWAY_CB_ROOT` /
  `GATEWAY_UIA_ROOT`); do not show env values on screen, the pin SHAs are in
  the repo.
- If the live Wellknown observation shows `unavailable` during take 6, that is
  the script's line, not a failure: keep it — it demonstrates fail-closed
  behaviour.

## Speaker notes per slide (slides deck mirrors this structure)

Slides live at `docs/submission/slides.pptx`; slide numbers match rows 1, 3,
4, 5, 6, 8, 9 above.
