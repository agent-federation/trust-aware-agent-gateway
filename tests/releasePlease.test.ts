// `.github/workflows/release-please.yml` — the release-notes layer (Issue #116).
//
// These tests do not run GitHub Actions or release-please. What they check is
// the mechanically checkable contract that keeps releases separate from
// deployment: the workflow only triggers on main pushes, pins the action by
// commit SHA, holds minimal permissions, uses no secret except the automatic
// GITHUB_TOKEN, and has no step that deploys, builds an image or publishes a
// package. The manifest/config pin the public version and changelog home.

import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { parse } from "yaml";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const WORKFLOW_PATH = path.join(REPO_ROOT, ".github", "workflows", "release-please.yml");
const CONFIG_PATH = path.join(REPO_ROOT, "release-please-config.json");
const MANIFEST_PATH = path.join(REPO_ROOT, ".release-please-manifest.json");
const DOCS_PATH = path.join(REPO_ROOT, "docs", "deployment.md");
const PACKAGE_PATH = path.join(REPO_ROOT, "package.json");

const WORKFLOW_SOURCE = readFileSync(WORKFLOW_PATH, "utf8");
const CONFIG = JSON.parse(readFileSync(CONFIG_PATH, "utf8"));
const MANIFEST = JSON.parse(readFileSync(MANIFEST_PATH, "utf8"));
const PACKAGE = JSON.parse(readFileSync(PACKAGE_PATH, "utf8"));
const DOCS = readFileSync(DOCS_PATH, "utf8");

// The reviewed release-please-action release this pin resolves to.
const ACTION_PIN = "27f1e904f8f8f51ba798e71484ab92895a74d0dc";
const ACTION_REF = "googleapis/release-please-action";
const ACTION_VERSION = "v5.0.4";

interface Step {
  name?: string;
  uses?: string;
  with?: Record<string, unknown>;
  run?: string;
}

interface Job {
  permissions?: Record<string, string>;
  steps: Step[];
}

interface Workflow {
  on?: Record<string, unknown>;
  permissions?: Record<string, string>;
  jobs: Record<string, Job>;
}

const workflow = parse(WORKFLOW_SOURCE) as Workflow;
const jobs = Object.values(workflow.jobs ?? {});
const steps = jobs.flatMap((job) => job.steps ?? []);
const actionStep = steps.find((step) => step.uses?.startsWith(ACTION_REF));

describe("release-please.yml: trigger, permissions and action pin", () => {
  test("runs only on push to main", () => {
    expect(Object.keys(workflow.on ?? {})).toEqual(["push"]);
    const push = workflow.on?.push as { branches?: string[] } | undefined;
    expect(push?.branches).toEqual(["main"]);
  });

  test("permissions are exactly contents: write and pull-requests: write", () => {
    expect(workflow.permissions).toEqual({
      contents: "write",
      "pull-requests": "write",
    });
    for (const job of jobs) expect(job.permissions).toBeUndefined();
  });

  test("the release-please action is pinned by a full commit SHA with its version", () => {
    expect(actionStep, "no release-please-action step").toBeDefined();
    expect(actionStep?.uses).toBe(`${ACTION_REF}@${ACTION_PIN}`);
    expect(WORKFLOW_SOURCE).toContain(`${ACTION_PIN} # ${ACTION_VERSION}`);
  });

  test("it reads the manifest config and manifest file explicitly", () => {
    expect(actionStep?.with?.["config-file"]).toBe("release-please-config.json");
    expect(actionStep?.with?.["manifest-file"]).toBe(".release-please-manifest.json");
  });
});

describe("release-please.yml: no deploy, publish, image or secrets beyond GITHUB_TOKEN", () => {
  test("the only step is the release-please action", () => {
    // Any checkout/build/deploy/publish step would have to be another step;
    // release-please reads its config through the API and needs none.
    expect(steps).toHaveLength(1);
    expect(steps[0]?.uses?.startsWith(ACTION_REF)).toBe(true);
  });

  test("the only secret referenced is GITHUB_TOKEN", () => {
    const referenced = [...WORKFLOW_SOURCE.matchAll(/secrets\.([A-Za-z0-9_]+)/g)].map((match) => match[1]);
    expect(referenced).toEqual(["GITHUB_TOKEN"]);
    const tokenExpression = ["$", "{{ secrets.GITHUB_TOKEN }}"].join("");
    expect(actionStep?.with?.token).toBe(tokenExpression);
    expect(WORKFLOW_SOURCE).not.toContain("github.token");
  });

  test("the workflow does not merge the release PR", () => {
    const applied = steps.map((step) => `${step.uses ?? ""}\n${step.run ?? ""}`).join("\n");
    expect(applied).not.toMatch(/auto-?merge|gh pr merge|--auto\b/i);
    expect(actionStep?.with?.["skip-github-pull-request"]).not.toBe(true);
  });

  test("no workflow publishes the private package", () => {
    const workflowDir = path.join(REPO_ROOT, ".github", "workflows");
    const sources = readdirSync(workflowDir)
      .filter((name) => /\.ya?ml$/.test(name))
      .map((name) => readFileSync(path.join(workflowDir, name), "utf8"));
    for (const text of sources) {
      expect(text).not.toMatch(/\b(?:npm|bun|pnpm|yarn)\s+publish\b/);
    }
    expect(PACKAGE.private).toBe(true);
  });
});

describe("release-please config and manifest", () => {
  test("node releaser with v-prefixed, component-free tags and CHANGELOG.md", () => {
    expect(CONFIG["release-type"]).toBe("node");
    expect(CONFIG["include-v-in-tag"]).toBe(true);
    expect(CONFIG["include-component-in-tag"]).toBe(false);
    expect(CONFIG["changelog-path"]).toBe("CHANGELOG.md");
    expect(CONFIG.packages?.["."]).toBeDefined();
  });

  test("conventional-commit changelog sections cover features and fixes", () => {
    const sections = CONFIG["changelog-sections"] as { type: string; section: string; hidden?: boolean }[];
    expect(Array.isArray(sections)).toBe(true);
    const feat = sections.find((section) => section.type === "feat");
    const fix = sections.find((section) => section.type === "fix");
    expect(feat?.hidden).not.toBe(true);
    expect(fix?.hidden).not.toBe(true);
  });

  test("the manifest is bootstrapped at the current package version", () => {
    expect(MANIFEST).toEqual({ ".": "0.1.0" });
    expect(PACKAGE.version).toBe("0.1.0");
  });
});

describe("docs state the release/deploy separation", () => {
  test("release PRs do not deploy and production stays manual + digest-based", () => {
    expect(DOCS).toContain("release PR");
    expect(DOCS).toMatch(/do(?:es)? not deploy/i);
    expect(DOCS).toContain("#112");
    expect(DOCS).toMatch(/manual/i);
    expect(DOCS).toMatch(/approval/i);
    expect(DOCS).toMatch(/digest/i);
    expect(DOCS).toMatch(/release tag/i);
    expect(DOCS).toMatch(/image/i);
  });
});
