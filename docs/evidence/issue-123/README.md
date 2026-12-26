# Issue #123 (S4a) member-page visual evidence

Same scenario, viewport and UI state for both captures:

- Route: `GET /members`, ready state with one domain-resolved pre-field acceptance
  (`agents.example.com`, `idv:agents.example.com@1`, `ACTIVE`).
- Viewport: 1280 × 900, light colour scheme, full-page capture; no store or
  network data beyond a temporary local admission store seeded for the capture.
- Before: `origin/main` at `7eafe7f` (the pre-#123 baseline).
- After: this ticket branch with S4a registration-time visibility and the
  updated limitations/footer wording.

The only visible change is the member-page explanatory copy: the footer now
states that post-field visibility is local gateway metadata, not signed and not
verifiable by third parties, and that pre-field records keep basis-derived
visibility until a participant opt-out exists; the "not listed" note now also
names unlisted records. Row data, layout, theme and states are otherwise the
same.
