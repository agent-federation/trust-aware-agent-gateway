// Tagged agent lines (Issue #156): the text/plain projection of the validate
// and audit payloads.
//
// The projection is not a second representation: every line is rendered from
// the same result object the JSON route returns, so the tests compare the two
// outputs (same codes, same order, same count) instead of pinning prose.

import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import path from "node:path";
import { defaultUiaRoot } from "../src/adapters/uiaAdapter.js";
import { renderAgentLine, renderAgentValue } from "../src/agentLine.js";
import { AUDIT_LEDGER_VERSION, TRUST_SNAPSHOT_LEDGER_VERSION } from "../src/audit.js";
import { type AuditView, renderAuditLines } from "../src/demoServer.js";
import { type JoinValidateResult, renderJoinValidateLines } from "../src/joinValidate.js";
import { createTestDemoServer } from "./support/demoServer.js";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const UIA_ROOT = process.env.GATEWAY_UIA_ROOT ?? defaultUiaRoot(REPO_ROOT);
const HAS_UIA = typeof UIA_ROOT === "string" && existsSync(path.join(UIA_ROOT, "src", "index.ts"));
const uiaTest = test.skipIf(!HAS_UIA);

function validateResult(overrides: Partial<JoinValidateResult> = {}): JoinValidateResult {
  return {
    mode: "lint",
    valid: true,
    findings: [],
    skipped: ["signature"],
    ...overrides,
  };
}

const auditView: AuditView = {
  path: "/tmp/ledger.jsonl",
  chain: "VERIFIED",
  verified: true,
  records: 3,
  chainDetail: "3 record(s) linked",
  records_shown: [
    {
      ledgerVersion: AUDIT_LEDGER_VERSION,
      seq: 2,
      decisionId: "decision:sha256:2222",
      decision: "accepted",
      taskRef: "task:demo.analysis",
      targetRef: "target:demo.analysis-agent",
      policyProfile: "demo.strict",
      recordedAt: "2026-12-26T12:00:00.000Z",
    },
    {
      ledgerVersion: AUDIT_LEDGER_VERSION,
      seq: 1,
      decisionId: "decision:sha256:1111",
      decision: "needs_review",
      taskRef: "task:demo.analysis",
      targetRef: "target:demo.analysis-agent",
      policyProfile: "demo.strict",
      recordedAt: "2026-12-26T11:00:00.000Z",
    },
    {
      ledgerVersion: TRUST_SNAPSHOT_LEDGER_VERSION,
      seq: 3,
      trustSnapshotDigest: "sha256:3333",
      trustSnapshotEpoch: 7,
      trustSnapshotIssuedAt: "2026-12-26T11:30:00.000Z",
      trustSnapshotExpiresAt: null,
      reason: "startup",
      recordedAt: "2026-12-26T11:30:00.000Z",
    },
  ],
};

describe("agent line: shape and escaping", () => {
  test("renders tags and fields in order", () => {
    expect(
      renderAgentLine(
        ["JOIN-VALIDATE", "profile_hash", "profile_hash_mismatch"],
        [["path", "identity_version_descriptor.profile_ref.hash.value"]],
      ),
    ).toBe(
      "[JOIN-VALIDATE][profile_hash][profile_hash_mismatch] path=identity_version_descriptor.profile_ref.hash.value",
    );
  });

  test("numbers stay bare; values with spaces are quoted; controls are escaped", () => {
    expect(
      renderAgentLine(
        ["AUDIT", "x"],
        [
          ["n", 3],
          ["at", "2026-12-26T12:00:00.000Z"],
        ],
      ),
    ).toBe("[AUDIT][x] n=3 at=2026-12-26T12:00:00.000Z");
    expect(renderAgentValue("two words")).toBe('"two words"');
    expect(renderAgentValue("line\nbreak")).toBe('"line\\nbreak"');
    expect(renderAgentValue('say "hi"')).toBe('"say \\"hi\\""');
    expect(renderAgentValue("\u202E")).toBe('"\\u202e"');
    expect(renderAgentValue("")).toBe('""');
  });

  test("rejects an invalid tag, key, scope or too few tags at the call site", () => {
    expect(() => renderAgentLine(["bad tag", "x"], [])).toThrow(/invalid tag/);
    expect(() => renderAgentLine(["AUDIT"], [])).toThrow(/at least/);
    expect(() => renderAgentLine(["NOPE", "x"], [])).toThrow(/unknown scope/);
    expect(() => renderAgentLine(["AUDIT", "chain"], [["Bad-Key", 1]])).toThrow(/invalid key/);
    expect(() => renderAgentLine(["AUDIT", "chain"], [["n", Number.NaN]])).toThrow(/non-finite/);
  });
});

describe("join validate: lines are a projection of the JSON result", () => {
  test("a valid result is one line", () => {
    expect(renderJoinValidateLines(validateResult())).toBe(
      "[JOIN-VALIDATE][result] mode=lint valid=true findings=0 skipped=signature\n",
    );
  });

  test("one line per finding in the JSON order, then the result", () => {
    const result = validateResult({
      valid: false,
      findings: [
        {
          check: "profile_hash",
          code: "profile_hash_mismatch",
          path: "identity_version_descriptor.profile_ref.hash.value",
          message: "The profile hash does not match profile_ref.",
        },
        { check: "signature", code: "signature_invalid", path: "statement.signature", message: "x" },
      ],
      skipped: [],
    });
    const lines = renderJoinValidateLines(result).trimEnd().split("\n");
    expect(lines).toHaveLength(result.findings.length + 1);
    for (const [index, finding] of result.findings.entries()) {
      expect(lines[index]).toBe(`[JOIN-VALIDATE][${finding.check}][${finding.code}] path=${finding.path}`);
      expect(lines[index]).not.toContain(finding.message);
    }
    expect(lines.at(-1)).toBe("[JOIN-VALIDATE][result] mode=lint valid=false findings=2 skipped=none");
  });

  test("registration mode is named in the result line", () => {
    const line = renderJoinValidateLines(validateResult({ mode: "registration", skipped: [] }));
    expect(line).toContain("[JOIN-VALIDATE][result] mode=registration");
  });
});

describe("audit: lines are a projection of the ledger view", () => {
  test("summary first, then one line per shown record — decision and snapshot alike", () => {
    const lines = renderAuditLines(auditView, 0).trimEnd().split("\n");
    expect(lines).toHaveLength(auditView.records_shown.length + 1);
    expect(lines[0]).toBe("[AUDIT][chain] verified=true records=3 shown=3 in_flight=0");
    expect(lines[1]).toContain("[AUDIT][decision][accepted]");
    expect(lines[1]).toContain("decision_id=decision:sha256:2222");
    expect(lines[2]).toContain("[AUDIT][decision][needs_review]");
    expect(lines[3]).toBe(
      "[AUDIT][snapshot][startup] seq=3 epoch=7 digest=sha256:3333 at=2026-12-26T11:30:00.000Z",
    );
    expect(renderAuditLines(auditView, 4).split("\n")[0]).toContain("in_flight=4");
  });

  test("tampered ledger values never throw: they degrade to unknown and zero", () => {
    const tampered: AuditView = {
      ...auditView,
      records: 1,
      records_shown: [
        {
          ledgerVersion: AUDIT_LEDGER_VERSION,
          seq: Number.POSITIVE_INFINITY,
          decision: "accepted evil",
          decisionId: "x",
          taskRef: "t",
          targetRef: "g",
          policyProfile: "p",
          recordedAt: "2026-12-26T12:00:00.000Z",
        },
      ],
    };
    const line = renderAuditLines(tampered, 0);
    expect(line).toContain("[AUDIT][decision][unknown] seq=0");
    expect(line).not.toContain("accepted evil");
  });
});

describe("routes: the lines projection is explicit and additive", () => {
  test("GET /api/audit?format=lines returns the same view as lines", async () => {
    const { handler, cleanUp } = createTestDemoServer({}, { auditView: () => auditView });
    try {
      const response = await handler(new Request("http://localhost:8080/api/audit?format=lines"));
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("text/plain; charset=utf-8");
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(await response.text()).toBe(renderAuditLines(auditView, 0));
      const json = await handler(new Request("http://localhost:8080/api/audit"));
      const body = (await json.json()) as { records: number; chain: string };
      expect(body.records).toBe(auditView.records);
      expect(body.chain).toBe(auditView.chain);
    } finally {
      cleanUp();
    }
  });

  test("format follows the Issue #135 rules: case-insensitive, no text alias, empty is unknown", async () => {
    const { handler, cleanUp } = createTestDemoServer({}, { auditView: () => auditView });
    try {
      const upper = await handler(new Request("http://localhost:8080/api/audit?format=LINES"));
      expect(upper.status).toBe(200);
      for (const query of ["format=text", "format=", "format=yaml"]) {
        const response = await handler(new Request(`http://localhost:8080/api/audit?${query}`));
        expect(response.status).toBe(400);
        expect(((await response.json()) as { error: { code: string; message: string } }).error).toEqual({
          code: "invalid_request",
          message: '"format" must be one of: json, lines.',
        });
      }
    } finally {
      cleanUp();
    }
  });

  test("an unknown format is rejected before the body or ledger is touched", async () => {
    const { handler, cleanUp } = createTestDemoServer({}, { auditView: () => auditView });
    try {
      const response = await handler(
        new Request("http://localhost:8080/join/validate?format=yaml", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        }),
      );
      expect(response.status).toBe(400);
      expect(((await response.json()) as { error: { message: string } }).error.message).toBe(
        '"format" must be one of: json, lines.',
      );
    } finally {
      cleanUp();
    }
  });

  uiaTest("POST /join/validate?format=lines matches the JSON findings", async () => {
    const { handler, cleanUp } = createTestDemoServer({ uiaRoot: UIA_ROOT as string });
    try {
      const payload = JSON.stringify({
        mode: "lint",
        domain: "agent.example.com",
        identity_json: "{}",
        profile_json: "{}",
      });
      const request = (query = "") =>
        new Request(`http://localhost:8080/join/validate${query}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: payload,
        });
      const json = await handler(request());
      expect(json.status).toBe(200);
      const result = (await json.json()) as JoinValidateResult;
      expect(result.findings.length).toBeGreaterThan(0);

      const text = await handler(request("?format=lines"));
      expect(text.status).toBe(200);
      expect(text.headers.get("content-type")).toBe("text/plain; charset=utf-8");
      const body = await text.text();
      expect(body).toBe(renderJoinValidateLines(result));
      const findingLines = body.trimEnd().split("\n").slice(0, -1);
      expect(
        findingLines.map((line) => line.match(/^\[JOIN-VALIDATE\]\[([a-z_]+)\]\[([a-z_]+)\]/)?.slice(1)),
      ).toEqual(result.findings.map((finding) => [finding.check, finding.code]));

      const refused = await handler(request("?format=text"));
      expect(refused.status).toBe(400);
    } finally {
      cleanUp();
    }
  });
});
