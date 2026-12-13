import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const html = readFileSync(path.join(REPO_ROOT, "public", "index.html"), "utf8");
const js = readFileSync(path.join(REPO_ROOT, "public", "app.js"), "utf8");

describe("public UI contract", () => {
  test("every id referenced in app.js exists in index.html", () => {
    const ids = new Set<string>();
    for (const m of js.matchAll(/\$\("([^"]+)"\)/g)) if (m[1]) ids.add(m[1]);
    for (const m of js.matchAll(/getElementById\("([^"]+)"\)/g)) if (m[1]) ids.add(m[1]);
    const missing: string[] = [];
    for (const id of ids) {
      if (!html.includes(`id="${id}"`)) missing.push(id);
    }
    expect(missing).toEqual([]);
  });

  test("index.html has no inline script or style (CSP)", () => {
    expect(html).not.toContain("<script>");
    expect(html).not.toMatch(/style="/);
  });
});
