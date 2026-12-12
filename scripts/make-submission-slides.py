# Submission deck for Agent Stack 48 (issue #21). Run from the repo root:
# .venv-pptx/bin/python scripts/make-submission-slides.py
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

INK = RGBColor(0x1A, 0x1A, 0x2E)
ACCENT = RGBColor(0x0B, 0x5F, 0x3A)
MUTED = RGBColor(0x55, 0x5B, 0x66)
OK = RGBColor(0x0B, 0x5F, 0x3A)
NO = RGBColor(0x8B, 0x1A, 0x1A)
REVIEW = RGBColor(0x8A, 0x6D, 0x0B)

deck = Presentation()
deck.slide_width = Inches(13.333)
deck.slide_height = Inches(7.5)


def add_slide(title, accent=ACCENT):
    slide = deck.slides.add_slide(deck.slide_layouts[6])
    bar = slide.shapes.add_shape(1, Inches(0.5), Inches(0.45), Inches(0.14), Inches(0.9))
    bar.fill.solid()
    bar.fill.fore_color.rgb = accent
    bar.line.fill.background()
    box = slide.shapes.add_textbox(Inches(0.85), Inches(0.4), Inches(12), Inches(1.0))
    para = box.text_frame.paragraphs[0]
    run = para.add_run()
    run.text = title
    run.font.size = Pt(32)
    run.font.bold = True
    run.font.color.rgb = INK
    return slide


def bullets(slide, items, top=1.7, left=0.9, width=11.6, size=20, gap=0.12):
    box = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(5.4))
    frame = box.text_frame
    frame.word_wrap = True
    for i, (text, color) in enumerate(items):
        para = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        para.space_after = Pt(10 if gap else 6)
        run = para.add_run()
        run.text = text
        run.font.size = Pt(size)
        run.font.color.rgb = color or INK
    return box


def footer(slide, text):
    box = slide.shapes.add_textbox(Inches(0.9), Inches(6.85), Inches(11.6), Inches(0.4))
    run = box.text_frame.paragraphs[0].add_run()
    run.text = text
    run.font.size = Pt(12)
    run.font.color.rgb = MUTED


# 1 — title
slide = deck.slides.add_slide(deck.slide_layouts[6])
box = slide.shapes.add_textbox(Inches(0.9), Inches(2.2), Inches(11.6), Inches(1.4))
run = box.text_frame.paragraphs[0].add_run()
run.text = "Trust-aware Agent Gateway"
run.font.size = Pt(44)
run.font.bold = True
run.font.color.rgb = INK
box = slide.shapes.add_textbox(Inches(0.9), Inches(3.6), Inches(11.6), Inches(0.9))
run = box.text_frame.paragraphs[0].add_run()
run.text = "A verifiable, explainable gateway for agent-to-agent delegation."
run.font.size = Pt(24)
run.font.color.rgb = ACCENT
box = slide.shapes.add_textbox(Inches(0.9), Inches(5.9), Inches(11.6), Inches(0.8))
run = box.text_frame.paragraphs[0].add_run()
run.text = "Agent Stack 48 — AI Agents Hackathon · Tools & Toolkits (primary) · Human+Tech (special)"
run.font.size = Pt(14)
run.font.color.rgb = MUTED

# 2 — the problem
slide = add_slide("Two separate questions before any delegation")
bullets(
    slide,
    [
        ("1. Contract consistency — does the proposed interaction conform to the declared task contract and its constraints?", None),
        ("2. Identity & provenance — what does evidence establish about the target's identity, version, lineage and assessments?", None),
        ("Collapsing both into a single trust score — or an implicit authorization — is the failure mode this project refuses.", ACCENT),
        ("Delegating agent ≠ trusting agent. The boundary needs evidence, not vibes.", None),
    ],
)

# 3 — what it is
slide = add_slide("One MCP tool, three separate evidence domains")
bullets(
    slide,
    [
        ("evaluate_delegation resolves local registries, then:", None),
        ("   Contract Builder — a real build/check of the declared task-contract project (pinned engine, structured diagnostics)", None),
        ("   UIA — real library operations: identity-version binding, lineage graph, the required proof (pinned, in-process)", None),
        ("   Wellknown — optional discovery/observation context; supplementary only, never an authority", None),
        ("An explicit frozen policy combines them into accepted / rejected / needs_review with source-labelled evidence.", ACCENT),
        ("The gateway never invokes the target agent, never issues authority, never scores trust.", ACCENT),
    ],
    size=19,
)

# 4 — decisions
slide = add_slide("Decisions fail closed — and say why")
items = []
for text, color in [
    ("accepted — every required rule satisfied by appropriate evidence", OK),
    ("rejected — a required rule is demonstrably violated (a violation dominates an unestablishable rule)", NO),
    ("needs_review — a required condition cannot be established: evidence missing, unavailable, ambiguous", REVIEW),
    ("Missing evidence is never positive evidence. Tooling failures map to error, never to a fabricated failed.", None),
    ("Optional evidence is recorded as a limitation — it cannot flip the decision.", None),
]:
    items.append((text, color))
bullets(slide, items, size=20)

# 5 — live demo (accepted)
slide = add_slide("Demo — accepted", OK)
bullets(
    slide,
    [
        ("One page over the same orchestrator the MCP server uses.", None),
        ("Every click runs a real Contract Builder process inside the container.", None),
        ("Accepted: invocation matches the declared contract, identity binding matches, the trusted assessment proof holds.", ACCENT),
        ("Every check is labelled with its source — nothing on the page decides anything by itself.", None),
        ("Demo: https://gateway.zae.life", MUTED),
    ],
)

# 6 — live demo (rejected)
slide = add_slide("Demo — rejected with real diagnostics", NO)
bullets(
    slide,
    [
        ("The invocation payload kind does not match the declared task input kind.", None),
        ("This is the engine's own check — the CB diagnostic is preserved verbatim on the page.", None),
        ("The decision names the violated rule; nothing is guessed.", ACCENT),
        ("explain_conformance can diff two CB runs to say what changed between proposed and reference.", MUTED),
    ],
)

# 7 — needs review + wellknown degradation
slide = add_slide("Demo — needs_review (the honest outcome)", REVIEW)
bullets(
    slide,
    [
        ("The assessment evidence a required provenance rule needs is missing.", None),
        ("The Wellknown observation is attached as supplementary context — and is recorded as a limitation.", None),
        ("It never satisfies identity or provenance rules; it cannot flip the decision.", ACCENT),
        ("If the live observation is unavailable, the decision is unaffected: missing evidence stays missing.", ACCENT),
        ("The outcome is a question for a human — not a silent accept.", None),
    ],
)

# 8 — audit & reproducibility
slide = add_slide("Auditable and reproducible")
bullets(
    slide,
    [
        ("Every decision lands in an append-only ledger with a verified sha256 chain.", None),
        ("decisionId hashes request + checks + decision; the ledger's chain verdict is recomputed on every read.", None),
        ("Exact pinned SHAs for Contract Builder and UIA live in docs/pins.json — the CI and the hosted image both consume them.", None),
        ("bun run demo reproduces all three outcomes locally and ends with DEMO PASS.", None),
        ("Human judgment enters as first-class evidence: needs_review verdicts are recorded as local acceptance records.", ACCENT),
    ],
    size=19,
)

# 9 — limitations
slide = add_slide("What this is not (honest limitations)", MUTED)
bullets(
    slide,
    [
        ("No proof of runtime behavior of any agent — CB checks declared consistency, not execution.", None),
        ("No honesty guarantee, no authorization grant — evidence is labelled and scoped to what it proves.", None),
        ("Discovery is ranked, evidence-labelled context for a human — never auto-selection.", None),
        ("When a needed upstream primitive does not exist, the gateway reports unavailable and fails closed.", None),
        ("Trust anchors in the demo are explicit, local and documented — not a global trust decision.", None),
    ],
    size=19,
)

# 10 — close
slide = deck.slides.add_slide(deck.slide_layouts[6])
box = slide.shapes.add_textbox(Inches(0.9), Inches(2.6), Inches(11.6), Inches(1.2))
run = box.text_frame.paragraphs[0].add_run()
run.text = "Trust-aware Agent Gateway"
run.font.size = Pt(40)
run.font.bold = True
run.font.color.rgb = INK
box = slide.shapes.add_textbox(Inches(0.9), Inches(3.9), Inches(11.6), Inches(1.6))
for i, line in enumerate(
    [
        "Repo: https://github.com/agent-federation/trust-aware-agent-gateway",
        "Hosted demo: https://gateway.zae.life",
        "MCP: evaluate_delegation · discover_agents — both evidence-labelled, both fail closed",
    ]
):
    para = box.text_frame.paragraphs[0] if i == 0 else box.text_frame.add_paragraph()
    run = para.add_run()
    run.text = line
    run.font.size = Pt(18)
    run.font.color.rgb = ACCENT if i == 0 else MUTED

deck.save("docs/submission/slides.pptx")
print(f"saved docs/submission/slides.pptx with {len(deck.slides.__iter__.__self__._sldIdLst)} slides")
