# Video build pipeline (issue #21)

Generates the Agent Stack 48 submission video: animated SVG slides + real
captures of <https://gateway.zae.life>, stitched with ffmpeg and voiced with
ElevenLabs. Nothing here is shipped with the product — it is a submission tool.

## Pipeline

```
1. bun capture.mjs              # frames → video/frames/<segment>/
2. ElevenLabs TTS               # one mp3 per segment → video/voice/<segment>.mp3
3. bash build.sh                # → video/out/gateway-submission.mp4
```

Segment definitions (id, duration, ElevenLabs text) live in `narration.json`.
The video script these came from is `docs/submission/video-script.md`.

## Capture

- **Slide segments** (`s1-title`, `s2-domains`, `s3-decisions`, `s4-trust`,
  `s5-limitations`, `s6-close`) are deterministic SVG animations in
  `slides.html`: the capture script drives `window.__setTime(t)` frame by
  frame, so every render is reproducible — no realtime screen recording.
- **Site segments** (`d1-accepted`, `d2-rejected`, `d3-needs-review`,
  `d4-audit`) load the hosted demo, click the scenario button, wait for the
  real evaluation (a Contract Builder process runs in the container), and
  capture key moments: opening, clicked, result top, checks, reasons. The
  `d4-audit` segment also captures the audit chain and the separate live
  Wellknown panel (network on the page, never on the evaluation path; an
  unavailable index is a captured state, not a failure). `build.sh` turns the
  stills into slow Ken Burns pans.

Requires `google-chrome` (or chromium) and `ffmpeg` on PATH. The capture uses
`puppeteer-core` installed inside this folder (`bun add puppeteer-core` with
`BUN_INSTALL`/`BUN_TMPDIR` pointed here — the sandbox needs explicit temp dirs).

## ElevenLabs voice

- **Text**: `narration.json` → `.voice` per segment, verbatim.
- **Suggested settings**: model `eleven_multilingual_v2` (English text, so
  `eleven_turbo_v2_5` is also fine), stability ~0.55, similarity ~0.8, style 0.
- **Output**: one file per segment → `video/voice/<segment-id>.mp3`
  (`s1-title.mp3`, `s2-domains.mp3`, …). The build pads/trim-muxes each to its
  segment duration, so slight length differences do not shift the timeline.
- Generate segment by segment (each `.voice` is one request); keep the same
  voice id across all segments.

## Build

```bash
bash build.sh   # → video/out/gateway-submission.mp4 (~4:00, 1280x720@24)
```

Segments without a voice file render silent — validate the picture first, add
voice when recorded. The final cut concat follows `narration.json` order.
