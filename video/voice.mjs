// Generate one ElevenLabs mp3 per segment from narration.json (.voice text).
// Key: ~/.config/elevenlabs.key (never printed). Output: video/voice/<id>.mp3.
// Usage: bun voice.mjs [segment-id ...]
import { mkdirSync, readFileSync, existsSync } from "node:fs";
import path from "node:path";

const keyPath = path.join(process.env.HOME ?? "", ".config", "elevenlabs.key");
if (!existsSync(keyPath)) throw new Error(`no key file at ${keyPath}`);
const key = readFileSync(keyPath, "utf8").trim();
if (key.length === 0) throw new Error("empty key file");

const plan = await Bun.file(new URL("./narration.json", import.meta.url)).json();
const only = process.argv.slice(2);
const segs = only.length > 0 ? plan.segments.filter((s) => only.includes(s.id)) : plan.segments;
mkdirSync(path.join(import.meta.dir, "voice"), { recursive: true });

// Free plans cannot list or use library voices via the API; these premade
// ids are allowed (verified against the account key): George, Alice.
const VOICE_ID = process.env.ELEVENLABS_VOICE ?? "JBFqnCBsd6RMkjVDRZzb";
console.log(`voice id: ${VOICE_ID}`);

for (const seg of segs) {
  const out = path.join(import.meta.dir, "voice", `${seg.id}.mp3`);
  if (existsSync(out) && process.argv.slice(2).length === 0) {
    console.log(`${seg.id}: exists, skip`);
    continue;
  }
  const res = await fetch(`https://api.elevenlabs.io/v1/text-to-speech/${VOICE_ID}`, {
    method: "POST",
    headers: { "xi-api-key": key, "content-type": "application/json" },
    body: JSON.stringify({
      text: seg.voice,
      model_id: "eleven_multilingual_v2",
      voice_settings: { stability: 0.55, similarity_boost: 0.8, style: 0.0, use_speaker_boost: true },
    }),
  });
  if (!res.ok) {
    console.error(`${seg.id}: HTTP ${res.status} ${(await res.text()).slice(0, 300)}`);
    continue;
  }
  await Bun.write(out, await res.arrayBuffer());
  const size = (await Bun.file(out).size) / 1024;
  console.log(`${seg.id}: ${(size).toFixed(0)} KB`);
}
console.log("voice done");
