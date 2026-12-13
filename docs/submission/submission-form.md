# Submission form — values to paste (Agent Stack 48, issue #21)

Fill-in sheet for the lablab submission form. Fields marked **[human]** need
the team account (lablab login / Discord); everything else is final copy.
Updated 2026-12-13 for the post-#48 features (signed evidence, runtime registry
ceiling, `discover_agents`, MCP over HTTP, live Wellknown panel).

## Project name

`Trust-aware Agent Gateway`

## Tagline

`A verifiable, explainable gateway for agent-to-agent delegation.`

## Short description (if the form asks for one)

An MCP-accessible gateway that evaluates an agent-to-agent delegation before
it happens. It runs a real Contract Builder build/check of the declared
task-contract project, real UIA identity/lineage operations, and an optional
Wellknown observation, then applies an explicit frozen local policy and returns
`accepted`, `rejected` or `needs_review` with source-labelled evidence and an
append-only audit trail. A runtime target registry is treated as untrusted data:
its verdicts are capped at `needs_review` unless the evidence carries a detached
Ed25519 signature that verifies against a pinned trust root, from an authorized
key, and for that exact target. It never invokes the target agent, never issues
authority, and never collapses evidence into a trust score.

## GitHub Repository field

`https://github.com/agent-federation/trust-aware-agent-gateway`

## Demo URL field

`https://gateway.zae.life` — three scenario buttons (accepted / rejected /
needs_review); every click runs a real Contract Builder process and real UIA
operations inside the container; the page renders only the orchestrator's
output (checks, matched/unmet rules, reasons, limitations, decision id, audit
records). The same page has a separate, opt-in live Wellknown candidates panel
(network, never on the evaluation path, never selects a target), and the same
two MCP tools are served at `POST /mcp` (streamable HTTP).

## Video Presentation field

Upload the recording made from `docs/submission/video-script.md` (script is
timed, 3:30–4:00, includes the trust-boundary segment, the live Wellknown
degradation case, the live agents panel and honest limitations).

## Slide Presentation field

Upload `docs/submission/slides.pptx` (12 slides, including the evaluation-flow diagram; regenerate any time with
`scripts/make-submission-slides.py`).

## Technologies Used field

```
TypeScript, Bun, MCP (@modelcontextprotocol/sdk), Contract Builder (pinned engine), UIA-CORE-001 (pinned refimpl), Wellknown API v1 (fixture + bounded live read), Ed25519 detached signatures (RFC 8785 JCS canonicalisation), signed assessor verdicts, Docker
```

## Track selection **[human — assigned via the lablab form]**

- Primary: **Tools & Toolkits for AI Agents**
- Special: **Human+Tech**

## Submission notes (paste as-is)

```
Pinned dependencies: the gateway pins exact Contract Builder and UIA checkouts
(docs/pins.json — CB feafdfd3b41b7b0c67bf1410fadf3ad38f18ef33, UIA
ffe2e91c033100c84ecf6414ab180a45b32ed058, taken 2026-12-12 inside the build
window). Organizer confirmation for using both canonical repositories as
pinned dependencies was obtained; their specifications and repositories remain
unchanged — no PRs were made into them from this project.

Honesty statement: the gateway never proves runtime behavior of any agent,
never establishes honesty, and never grants authorization. Discovery results
are ranked, evidence-labelled context for a human — never auto-selection. When
required evidence cannot be established, the outcome is needs_review and a
human decides. A valid signature only proves which key signed these bytes: it
does not make the evidence true and cannot produce accepted on its own. The
trust root is static for this build (no key rotation, revocation or expiry).
Assessor verdicts are signed too, each bound to one target and one claim; two
assessors that disagree are both reported and the gateway resolves neither.
```

## Team ops **[human]**

- Confirm Discord is connected for team ops (lablab flow).
- Deadline: 2026-12-13 16:00 UTC / 19:00 MSK — file the form before it.
