# Issue #124 (S4b) member-page visual evidence

Same scenario, viewport and UI state for both captures:

- Route: `GET /members`, ready state with one domain-resolved pre-field acceptance
  (`agents.example.com`, `idv:agents.example.com@1`, `ACTIVE`).
- Viewport: 1280 × 900, light colour scheme, full-page capture; no store or
  network data beyond a temporary local admission store seeded for the capture.
- Before: `origin/main` at `c32a904` (the pre-S4b baseline, after S4a).
- After: candidate revision `c0c6519` on this ticket branch with S4b participant
  opt-out and the updated pre-field visibility wording.

The only visible change is the member-page explanatory copy: the footer now
says pre-field records keep basis-derived visibility "unless the participant
opts out" rather than "until a participant opt-out exists", the "not listed"
note names the opt-out exception, and the API limitation bullet in the page
footer says the same. Row data, layout, theme and states are otherwise the same.
