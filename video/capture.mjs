// Frame capture for the submission video (issue #21).
//
// Two segment kinds:
// - "slide": deterministic SVG animations from slides.html, captured frame by
//   frame by driving window.__setTime(t) — no realtime dependency, fully
//   reproducible;
// - "site": real captures of https://gateway.zae.life — the page is loaded,
//   a scenario button is clicked, the rendered decision is captured at several
//   key moments; build.sh turns those into slow pans (Ken Burns), so no
//   realtime screen recording is needed.
//
// Usage: bun capture.mjs [segment-id ...]   (default: all segments)
// Output: video/frames/<segment-id>/f%05d.jpg (slides) or key*.jpg (site).
import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import path from "node:path";
import puppeteer from "puppeteer-core";

const REPO = path.resolve(import.meta.dir, "..");
const OUT = path.join(import.meta.dir, "frames");
const DEMO = "https://gateway.zae.life";
const plan = (await Bun.file(new URL("./narration.json", import.meta.url)).json()).segments;
const only = process.argv.slice(2);
const wanted = only.length > 0 ? plan.filter((s) => only.includes(s.id)) : plan;

function chromePath() {
  for (const candidate of ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"]) {
    const probe = spawnSync("test", ["-x", candidate]);
    if (probe.status === 0) return candidate;
  }
  throw new Error("no chrome binary found");
}

const browser = await puppeteer.launch({
  executablePath: chromePath(),
  headless: "new",
  args: ["--no-sandbox", "--disable-dev-shm-usage", "--force-device-scale-factor=1", "--hide-scrollbars"],
  defaultViewport: { width: 1280, height: 720 },
});

const FPS = plan.fps ?? 24;
const slideSegs = wanted.filter((s) => s.type === "slide");
for (const seg of slideSegs) {
  const dir = path.join(OUT, seg.id);
  mkdirSync(dir, { recursive: true });
  const page = await browser.newPage();
  await page.goto(`file://${path.join(import.meta.dir, "slides.html")}?seg=${seg.id}`);
  const frames = Math.round(seg.duration_s * FPS);
  for (let f = 0; f < frames; f += 1) {
    await page.evaluate((t) => window.__setTime(t), f / FPS);
    await page.screenshot({
      path: path.join(dir, `f${String(f).padStart(5, "0")}.jpg`),
      type: "jpeg",
      quality: 82,
    });
  }
  console.log(`${seg.id}: ${frames} slide frames`);
  await page.close();
}

const siteSegs = wanted.filter((s) => s.type === "site");
if (siteSegs.length > 0) {
  const page = await browser.newPage();
  await page.goto(DEMO, { waitUntil: "networkidle2", timeout: 60000 });

  const shoot = (dir, name) =>
    page.screenshot({ path: path.join(dir, name), type: "jpeg", quality: 85 });

  async function scenario(seg, buttonLabel) {
    const dir = path.join(OUT, seg.id);
    mkdirSync(dir, { recursive: true });
    // Fresh page state per scenario: reload, then walk the interaction.
    await page.reload({ waitUntil: "networkidle2", timeout: 60000 });
    await shoot(dir, "key1-opening.jpg");

    const clicked = await page.evaluate((label) => {
      const buttons = [...document.querySelectorAll("button")];
      const target = buttons.find((b) => (b.textContent || "").toLowerCase().includes(label));
      if (!target) return false;
      target.click();
      return true;
    }, buttonLabel);
    if (!clicked) throw new Error(`button "${buttonLabel}" not found on ${DEMO}`);
    await shoot(dir, "key2-clicked.jpg");
    // The evaluation runs a real CB process; give it time, then wait for the
    // result to be rendered (the page replaces the button area with the verdict).
    await new Promise((r) => setTimeout(r, 15000));
    await shoot(dir, "key3-result-top.jpg");
    await page.evaluate(() => window.scrollBy(0, 700));
    await new Promise((r) => setTimeout(r, 400));
    await shoot(dir, "key4-result-checks.jpg");
    await page.evaluate(() => window.scrollBy(0, 900));
    await new Promise((r) => setTimeout(r, 400));
    await shoot(dir, "key5-result-reasons.jpg");
    console.log(`${seg.id}: site captures for "${buttonLabel}"`);
  }

  await scenario(plan.find((s) => s.id === "d1-accepted") ?? siteSegs[0], "accepted");
  await scenario(plan.find((s) => s.id === "d2-rejected") ?? siteSegs[1], "rejected");
  await scenario(plan.find((s) => s.id === "d3-needs-review") ?? siteSegs[2], "needs");

  // The audit trail view: same page, scroll to the audit section.
  {
    const seg = plan.find((s) => s.id === "d4-audit");
    if (seg) {
      const dir = path.join(OUT, seg.id);
      mkdirSync(dir, { recursive: true });
      await page.evaluate(() => {
        const audit = [...document.querySelectorAll("h2,h3,section,div")].find((n) =>
          (n.textContent || "").includes("Audit trail"),
        );
        if (audit) audit.scrollIntoView({ block: "start" });
        else window.scrollTo(0, document.body.scrollHeight);
      });
      await new Promise((r) => setTimeout(r, 1500));
      await shoot(dir, "key1-audit.jpg");
      await page.evaluate(() => window.scrollBy(0, 600));
      await new Promise((r) => setTimeout(r, 400));
      await shoot(dir, "key2-audit-records.jpg");
      await page.evaluate(() => window.scrollBy(0, 600));
      await new Promise((r) => setTimeout(r, 400));
      await shoot(dir, "key3-audit-chain.jpg");
      // The live Wellknown panel is a separate feature (network on the page,
      // never on the evaluation path). Capture its real state; an unavailable
      // index is a state, not a failure, and the narration still holds.
      await page.evaluate(() => {
        const live = document.getElementById("live");
        if (live) live.scrollIntoView({ block: "start" });
      });
      await new Promise((r) => setTimeout(r, 500));
      await page.evaluate(() => document.getElementById("live-run")?.click());
      await new Promise((r) => setTimeout(r, 4000));
      await shoot(dir, "key4-live-panel.jpg");
      await page.evaluate(() => window.scrollBy(0, 420));
      await new Promise((r) => setTimeout(r, 400));
      await shoot(dir, "key5-live-results.jpg");
      console.log("d4-audit: audit trail + live panel captures");
    }
  }
  await page.close();
}

await browser.close();
console.log("capture done");
