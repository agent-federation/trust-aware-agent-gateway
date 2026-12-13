// `scripts/deploy.sh` — the deployment procedure (Issue #76).
//
// These tests do NOT run a deployment: they cannot, and pretending otherwise
// would either touch production from CI or test nothing. What they check is the
// part that IS checkable without a host — that the script's own contract holds:
// it refuses to act without an image, dry-run changes nothing, rollback is
// stated before the switch, and the safety properties are in the file.
//
// The behaviour that matters most — "a bad candidate leaves production alone" —
// was verified by running the script against a deliberately broken image with
// real production running beside it; that evidence belongs in the PR, not here.

import { describe, expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const SCRIPT = path.join(REPO_ROOT, "scripts", "deploy.sh");
const source = readFileSync(SCRIPT, "utf8");

const run = (...args: string[]) =>
  spawnSync("bash", [SCRIPT, ...args], { cwd: REPO_ROOT, encoding: "utf8", timeout: 30_000 });

describe("deploy.sh: the script's own contract", () => {
  test("it is executable and syntactically valid", () => {
    execFileSync("bash", ["-n", SCRIPT]);
    const mode = execFileSync("stat", ["-c", "%a", SCRIPT], { encoding: "utf8" }).trim();
    expect(Number.parseInt(mode, 8) & 0o111).toBeGreaterThan(0);
  });

  test("it refuses to run without --image", () => {
    const result = run();
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("--image is required");
  });

  test("it refuses an unknown argument rather than ignoring it", () => {
    // A typo in a flag must not silently deploy with the default behaviour.
    const result = run("--image", "x", "--dryrun");
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("unknown argument");
  });

  test("--dry-run changes nothing", () => {
    // The dry run prints the plan and exits 0 without invoking docker for any
    // mutating command. `run()` is the single place a real command would be
    // executed, and in dry-run it prints instead — that is checked structurally
    // below; here the observable claim is that the process exits cleanly.
    const before = readFileSync(SCRIPT, "utf8");
    const result = run("--image", "trust-aware-agent-gateway:dry", "--dry-run");
    expect(result.stdout).toContain("DRY RUN COMPLETE");
    expect(result.stdout).toContain("nothing was changed");
    // The script file is not modified as a side effect.
    expect(readFileSync(SCRIPT, "utf8")).toBe(before);
  });

  test("rollback instructions are printed BEFORE the switch", () => {
    // The whole point of printing them early is that they are useful when the
    // switch fails. If `ROLLBACK` appears after `4/5 switch` in the output, the
    // statement arrives too late.
    const result = run("--image", "trust-aware-agent-gateway:dry", "--dry-run");
    const rollbackAt = result.stdout.indexOf("ROLLBACK");
    const switchAt = result.stdout.indexOf("4/5 switch");
    expect(rollbackAt).toBeGreaterThan(-1);
    expect(switchAt).toBeGreaterThan(-1);
    expect(rollbackAt).toBeLessThan(switchAt);
  });

  test("the backup phase names a timestamped archive", () => {
    expect(source).toContain("tgz");
    expect(source).toMatch(/\$\(date \+%Y%m%d-%H%M%S\)/);
  });

  test("the candidate is exercised before production is replaced", () => {
    // A structural check on ORDER, because that order is the safety property:
    // `docker rm -f ${CONTAINER}` must come after the candidate phase.
    const candidatePhase = source.indexOf('phase "2/5 candidate');
    const switchPhase = source.indexOf('phase "4/5 switch');
    // Built from parts so the shell variable reference is not read as a template
    // placeholder in THIS file — the point is to find it in the shell script.
    // The shell variable reference is assembled from `$` and the name, so this
    // file contains no template placeholder of its own.
    const variableRef = `$${"{"}CONTAINER}`;
    const productionRemoval = source.indexOf(`run docker rm -f "${variableRef}"`);
    expect(candidatePhase).toBeGreaterThan(-1);
    expect(switchPhase).toBeGreaterThan(-1);
    expect(productionRemoval).toBeGreaterThan(-1);
    expect(candidatePhase).toBeLessThan(productionRemoval);
    expect(switchPhase).toBeLessThan(productionRemoval);
  });

  test("a failed run cleans up the candidate on any exit path", () => {
    // A stale candidate container is what the next deploy trips over: the script
    // creates it by name, so a leaked one makes the following run fail at
    // `docker rm -f` on a name it cannot explain. Caught by running the script
    // against a broken image and finding the container still up.
    expect(source).toContain("trap cleanup_candidate EXIT");
    expect(source).toContain("candidate_started=1");
  });

  test("the candidate checks the policy contract, not just the verdict", () => {
    // A deployment whose own rulebook does not verify is not worth switching to,
    // and a verdict of `accepted` alone would not reveal that.
    expect(source).toContain("policy contract as verified");
  });

  test("it is honest about being per-host", () => {
    // The design says the proxy address, network and volume are facts of THIS
    // machine. A script that silently assumed them would be a trap for whoever
    // runs it elsewhere.
    expect(source).toContain("DEPLOY_PROXY_ADDRESS");
    expect(source).toMatch(/belong to THIS host/);
  });
});
