// `.github/workflows/deploy.yml` — the phase-1 SSH deploy workflow (Issue #112).
//
// These tests cannot run a deployment: no host, secrets or GitHub environment
// approval exist here. What they check is the workflow's static contract — the
// safety properties that make a real dispatch defensible. The host, environment
// protection, GHCR pull and public endpoints remain unverified until an
// approved dispatch runs; the PR and docs/deployment.md say so explicitly.

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { parse } from "yaml";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const WORKFLOW_PATH = path.join(REPO_ROOT, ".github", "workflows", "deploy.yml");
const DOCS_PATH = path.join(REPO_ROOT, "docs", "deployment.md");
const source = readFileSync(WORKFLOW_PATH, "utf8");

// Literal workflow/shell expressions under test, kept out of TS interpolation.
const join = (...parts: string[]) => parts.join("");
const gh = (body: string) => join("$", "{{ ", body, " }}");
const shell = (name: string) => join("$", "{", name, "}");

interface Step {
  name?: string;
  uses?: string;
  run?: string;
  if?: string;
  env?: Record<string, string>;
  with?: Record<string, unknown>;
}

interface Job {
  if?: string;
  environment?: string | { name?: string; url?: string };
  permissions?: Record<string, string>;
  steps: Step[];
}

interface Workflow {
  on?: Record<string, unknown>;
  permissions?: Record<string, string>;
  concurrency?: string | { group?: string; "cancel-in-progress"?: boolean };
  env?: Record<string, string>;
  jobs: Record<string, Job>;
}

const workflow = parse(source) as Workflow;
const jobs = workflow.jobs;
const deployJob = jobs.deploy;
const steps = deployJob?.steps ?? [];

function step(namePart: string): Step {
  const found = steps.find((candidate) => candidate.name?.includes(namePart));
  if (!found) throw new Error(`deploy.yml has no step named *${namePart}*`);
  return found;
}

function stepIndex(fragment: string): number {
  return steps.findIndex((candidate) => (candidate.run ?? "").includes(fragment));
}

describe("deploy.yml: manual main-only promotion", () => {
  test("only workflow_dispatch triggers it, never a push or pull request", () => {
    expect(Object.keys(workflow.on ?? {})).toEqual(["workflow_dispatch"]);
    expect(Object.keys(jobs)).toEqual(["deploy"]);
    for (const trigger of [
      "push",
      "pull_request",
      "pull_request_target",
      "schedule",
      "workflow_run",
      "release",
    ]) {
      expect(workflow.on?.[trigger]).toBeUndefined();
    }
  });

  test("the job guard requires a workflow_dispatch of main in the canonical repository", () => {
    const guard = deployJob?.if ?? "";
    expect(guard).toContain("github.event_name == 'workflow_dispatch'");
    expect(guard).toContain("github.ref == 'refs/heads/main'");
    expect(guard).toContain("github.repository == 'agent-federation/trust-aware-agent-gateway'");
    expect(guard).toContain("github.event.repository.fork == false");
  });

  test("checks out the dispatched commit and keeps no credentials in git", () => {
    const checkout = step("Check out the reviewed main commit");
    expect(checkout.uses).toMatch(/^actions\/checkout@[0-9a-f]{40}$/);
    expect(checkout.with?.ref).toBe(gh("github.sha"));
    expect(checkout.with?.["persist-credentials"]).toBe(false);
  });
});

describe("deploy.yml: production environment and serialized execution", () => {
  test("it runs in the production environment", () => {
    const env = deployJob?.environment;
    const name = typeof env === "string" ? env : env?.name;
    expect(name).toBe("production");
    expect(typeof env === "string" ? "" : env?.url).toBe("https://gateway.zae.life");
  });

  test("permissions are least-privilege for the GHCR push", () => {
    expect(workflow.permissions).toEqual({ contents: "read", packages: "write" });
    expect(deployJob?.permissions).toBeUndefined();
  });

  test("one concurrency group serializes production deploys without cancelling one", () => {
    const concurrency = workflow.concurrency;
    expect(typeof concurrency).toBe("object");
    if (typeof concurrency === "string") throw new Error("concurrency must be a mapping");
    expect(concurrency?.group).toBe("deploy-production");
    expect(concurrency?.["cancel-in-progress"]).toBe(false);
    expect(source.match(/^concurrency:/gm)?.length ?? 0).toBe(1);
  });
});

describe("deploy.yml: immutable image built and smoke-tested before push", () => {
  test("builds with docker/build.sh at the commit SHA", () => {
    const build = step("Build the hosted-demo image");
    expect(workflow.env?.IMAGE_REPOSITORY).toBe("ghcr.io/agent-federation/trust-aware-agent-gateway");
    expect(build.run).toContain('docker/build.sh "$image_tag"');
    expect(build.run).toContain(join(shell("IMAGE_REPOSITORY"), ":sha-", shell("GITHUB_SHA")));
  });

  test("asserts the existing pin labels and runs the existing image smoke", () => {
    const pins = step("Assert the image carries the pinned revisions");
    expect(pins.run).toContain("docs/pins.json");
    expect(pins.run).toContain("io.agent-federation.pin.contract-builder");
    expect(pins.run).toContain("io.agent-federation.pin.uia");

    const smoke = [
      step("Run the demo container read-only"),
      step("refuses to start without a named environment"),
      step("Exercise the three scenarios"),
    ]
      .map((candidate) => candidate.run ?? "")
      .join("\n");
    for (const endpoint of ["/healthz", "/api/evaluate", "/api/audit", "/.well-known/agent-card.json"]) {
      expect(smoke).toContain(endpoint);
    }
    expect(smoke).toContain('"chain":"VERIFIED"');
    expect(smoke).toContain("needs_review");
    expect(smoke).toContain("GATEWAY_ENVIRONMENT");
  });

  test("pin labels and smoke run before the push, which runs before SSH", () => {
    const buildAt = stepIndex("docker/build.sh");
    const pinAt = stepIndex("io.agent-federation.pin.contract-builder");
    const smokeAt = steps.indexOf(step("Exercise the three scenarios"));
    const pushAt = stepIndex("docker push");
    const sshAt = stepIndex("scripts/deploy.sh");
    for (const at of [buildAt, pinAt, smokeAt, pushAt, sshAt]) expect(at).toBeGreaterThan(-1);
    expect(buildAt).toBeLessThan(pinAt);
    expect(pinAt).toBeLessThan(smokeAt);
    expect(smokeAt).toBeLessThan(pushAt);
    expect(pushAt).toBeLessThan(sshAt);
  });

  test("pushes via GHCR stdin login and records the exact pushed digest", () => {
    const push = step("Push the commit-tagged image");
    expect(push.env?.GH_TOKEN).toBe(gh("github.token"));
    expect(push.run).toContain("docker login ghcr.io");
    expect(push.run).toContain("--password-stdin");
    expect(push.run).not.toMatch(/--password(?!-stdin)/);
    expect(push.run).toContain("RepoDigests");
    expect(push.run).toContain("@sha256:[0-9a-f]{64}$");
    expect(push.run).toContain('>> "$GITHUB_OUTPUT"');
    expect(source).toContain("steps.push.outputs.digest_ref");
  });
});

describe("deploy.yml: strict, secret-free SSH transport", () => {
  test("only the documented environment secrets are referenced, all via step env", () => {
    const referenced = [...source.matchAll(/secrets\.([A-Z][A-Z0-9_]*)/g)].map((match) => match[1]);
    expect([...new Set(referenced)].sort()).toEqual([
      "DEPLOY_HOST",
      "DEPLOY_KNOWN_HOSTS",
      "DEPLOY_SSH_KEY",
      "DEPLOY_USER",
      "GHCR_READ_TOKEN",
      "GHCR_READ_USER",
    ]);
    for (const candidate of steps) {
      expect(candidate.run ?? "").not.toContain("secrets.");
      expect(JSON.stringify(candidate.with ?? {})).not.toContain("secrets.");
    }
  });

  test("writes credentials to private files and pins host-key checking", () => {
    const prep = step("Prepare SSH credentials");
    expect(prep.env?.DEPLOY_HOST).toBe(gh("secrets.DEPLOY_HOST"));
    expect(prep.env?.DEPLOY_USER).toBe(gh("secrets.DEPLOY_USER"));
    expect(prep.env?.DEPLOY_SSH_KEY).toBe(gh("secrets.DEPLOY_SSH_KEY"));
    expect(prep.env?.DEPLOY_KNOWN_HOSTS).toBe(gh("secrets.DEPLOY_KNOWN_HOSTS"));
    expect(prep.run).toContain("umask 077");
    expect(prep.run).toContain('chmod 600 "$ssh_dir/id_deploy" "$ssh_dir/known_hosts"');
    expect(prep.run).toContain("StrictHostKeyChecking yes");
    expect(prep.run).toContain("BatchMode yes");
    expect(prep.run).toContain("IdentitiesOnly yes");
    expect(prep.run).toContain(join("UserKnownHostsFile ", shell("ssh_dir"), "/known_hosts"));
    expect(source).not.toMatch(/StrictHostKeyChecking\s*(?:=|\s)\s*no/i);
    expect(source).not.toMatch(/set -x/);
    expect(source).not.toMatch(/echo[^\n]*\$\{?DEPLOY_(?:SSH_KEY|KNOWN_HOSTS|HOST|USER)\b/);
    expect(prep.run).toContain('printf \'%s\\n\' "$DEPLOY_SSH_KEY" > "$ssh_dir/id_deploy"');
    expect(prep.run).toContain('printf \'%s\\n\' "$DEPLOY_KNOWN_HOSTS" > "$ssh_dir/known_hosts"');
  });

  test("an optional DEPLOY_PORT selects the SSH port and defaults to 22", () => {
    const prep = step("Prepare SSH credentials");
    expect(prep.env?.DEPLOY_PORT).toBe(gh("vars.DEPLOY_PORT"));
    const run = prep.run ?? "";
    expect(run).toContain(join("${", "DEPLOY_PORT", ":-22}"));
    expect(run).toContain("^[0-9]{1,5}$");
    expect(run).toContain("-lt 1");
    expect(run).toContain("-gt 65535");
    expect(run).toContain(join("Port ", shell("deploy_port")));
    expect(run).not.toMatch(/echo[^\n]*\$\{?DEPLOY_PORT\b/);
    expect(readFileSync(DOCS_PATH, "utf8")).toContain("DEPLOY_PORT");
  });

  test("copies the reviewed deploy.sh, pulls the exact digest and runs the script", () => {
    const deploy = step("Pull the exact digest");
    expect(deploy.env?.IMAGE_DIGEST_REF).toBe(gh("steps.push.outputs.digest_ref"));
    const run = deploy.run ?? "";
    expect(run).toContain("^ghcr\\.io/agent-federation/trust-aware-agent-gateway@sha256:[0-9a-f]{64}$");
    expect(run).toContain("< scripts/deploy.sh");
    expect(run).toContain("docker pull '$image_ref'");
    expect(run).toContain("scripts/deploy.sh' --image '$image_ref'");
    expect(run).not.toContain("IMAGE_TAG");
    expect(run).not.toContain("docker rm");
    expect(run).not.toContain("docker run");
  });

  test("authenticates the host with a read-only GHCR token on stdin and logs out", () => {
    const deploy = step("Pull the exact digest");
    expect(deploy.env?.GHCR_READ_TOKEN).toBe(gh("secrets.GHCR_READ_TOKEN"));
    expect(deploy.env?.GHCR_READ_USER).toBe(gh("secrets.GHCR_READ_USER"));
    const run = deploy.run ?? "";
    expect(run).toContain('printf \'%s\\n\' "$GHCR_READ_TOKEN" | ssh -F "$SSH_CONFIG" gateway-production');
    expect(run).toContain("docker login ghcr.io -u '$ghcr_user' --password-stdin");
    expect(run).toContain("trap 'docker logout ghcr.io >/dev/null 2>&1 || true' EXIT");
    expect(run).toContain(join('ghcr_user="', shell(`GHCR_READ_USER:-${shell("GITHUB_ACTOR:-")}`), '"'));
    expect(run).not.toMatch(/--password(?!-stdin)/);
    expect(run).not.toMatch(/echo[^\n]*\$\{?GHCR_READ_TOKEN/);
    expect(run).not.toMatch(/ssh[^\n]*\$\{?GHCR_READ_TOKEN/);
  });

  test("cleans up temporary SSH material, the remote script copy and GHCR login always", () => {
    const cleanup = step("Clean up smoke containers");
    expect(cleanup.if).toBe("always()");
    expect(cleanup.run).toContain("SSH_DIR");
    expect(cleanup.run).toContain("REMOTE_DEPLOY_DIR");
    expect(cleanup.run).toContain("rm -rf --");
    expect(cleanup.run).toContain('remote_cleanup="docker logout ghcr.io >/dev/null 2>&1 || true"');
    expect(cleanup.run).toContain('ssh -F "$SSH_CONFIG" gateway-production "$remote_cleanup"');
  });
});

describe("deploy.yml: public verification, logs and rollback reporting", () => {
  test("checks public /healthz and /api/audit after the SSH deploy", () => {
    const deployAt = steps.indexOf(step("Pull the exact digest"));
    const verify = step("Verify public /healthz");
    const verifyAt = steps.indexOf(verify);
    expect(deployAt).toBeGreaterThan(-1);
    expect(verifyAt).toBeGreaterThan(deployAt);
    expect(verify.run).toContain(`"${shell("PUBLIC_URL")}/healthz"`);
    expect(verify.run).toContain(`"${shell("PUBLIC_URL")}/api/audit"`);
    expect(verify.run).toContain('"status":"ok"');
    expect(verify.run).toContain('"chain":"VERIFIED"');
  });

  test("captures the deploy log and uploads it as a secret-free artifact", () => {
    expect(step("Pull the exact digest").run).toContain("2>&1 | tee deploy-log/deploy.log");
    const upload = steps.find((candidate) => candidate.uses?.startsWith("actions/upload-artifact@"));
    expect(upload).toBeDefined();
    expect(upload?.uses).toMatch(/^actions\/upload-artifact@[0-9a-f]{40}$/);
    expect(upload?.if).toBe("always()");
    expect(upload?.with?.name).toBe(join("deploy-log-", gh("github.run_id"), "-", gh("github.run_attempt")));
    expect(upload?.with?.path).toBe("deploy-log/");
    expect(upload?.with?.["if-no-files-found"]).toBe("ignore");
  });

  test("prints previous image and backup path rollback details on failure", () => {
    const rollback = step("Print rollback details on failure");
    expect(rollback.if).toBe("failure()");
    const run = rollback.run ?? "";
    expect(run).toContain("ROLLBACK if this goes wrong:");
    expect(run).toContain("(previous image|backup):");
    expect(run).toContain("deploy-log/deploy.log");
    expect(run).toContain("GITHUB_STEP_SUMMARY");
    expect(run).toContain("scripts/deploy.sh");
  });

  test("every action is pinned to a full commit SHA", () => {
    for (const candidate of steps) {
      if (candidate.uses) expect(candidate.uses).toMatch(/^[^@]+@[0-9a-f]{40}$/);
    }
  });
});

describe("deploy.yml: documented prerequisites", () => {
  test("docs name the required environment secrets and dedicated deploy-user assumption", () => {
    const docs = readFileSync(DOCS_PATH, "utf8");
    for (const secret of [
      "DEPLOY_HOST",
      "DEPLOY_USER",
      "DEPLOY_SSH_KEY",
      "DEPLOY_KNOWN_HOSTS",
      "GHCR_READ_TOKEN",
      "GHCR_READ_USER",
    ]) {
      expect(docs).toContain(secret);
    }
    expect(docs).toContain(".github/workflows/deploy.yml");
    expect(docs).toContain("required reviewers");
    expect(docs).toContain("`production`");
    expect(docs).toContain("dedicated non-root `DEPLOY_USER`");
    expect(docs).toContain("stays **private**");
    expect(docs).toContain("--password-stdin");
    expect(docs).toContain("What remains unverified until a real dispatch");
  });
});
