// Hosted web demo (Issue #20).
//
// One Bun HTTP server over the existing orchestrator: the browser page in
// public/ calls POST /api/evaluate, which is a thin, bounded wrapper around
// evaluateDelegation. Nothing here decides anything: the decision, its checks,
// its audit records and its reproducibility block are the orchestrator's.
//
// Bounds and fail-closed rules (the demo is internet-facing):
// - request body capped and the whole evaluation is time-boxed;
// - only the request fields the orchestrator defines are accepted; no shell,
//   path, env or config override can arrive over HTTP;
// - unknown registry IDs are let through to the orchestrator so they become the
//   same needs_review-with-resolutionErrors it produces everywhere else;
// - the demo always evaluates at the instant the Wellknown fixture bundle was
//   pinned to, so freshness is deterministic and the core demo stays
//   network-free (live Wellknown is never enabled here, whatever the env says).
//
// GET /, /api/audit and the discovery surfaces (/llms.txt, /.well-known/agent-card.json,
// /.well-known/agent-federation.json, /.well-known/agent-federation/profile.json) are
// read-only views.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
// MCP over HTTP: the same tools the stdio server exposes, reachable from the
// hosted demo. Imported here rather than in liveDiscovery because the MCP surface
// is a demo concern, not part of the evaluation path.
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { loadUia } from "./adapters/uiaAdapter.js";
import {
  ADMISSION_OPERATOR_TOKEN_ENV,
  ADMISSION_REFUSAL_REASONS,
  type AdmissionIdentityPublicationFetcher,
  type AdmissionProfileFetcher,
  type AdmissionRefusal,
  AdmissionRegistry,
  type AdmissionStore,
  admissionRefusalHttpStatus,
  admissionRefusalMessage,
  DEFAULT_ADMISSION_STORE_DIR,
  FileAdmissionStore,
} from "./admission.js";
import { createAdmissionSourceLimiter, resolveAdmissionQuotaConfig } from "./admissionQuota.js";
import { renderAgentLine } from "./agentLine.js";
import { AssessorRegistryError, loadAssessorRegistry, trustedAssessorIds } from "./assessors.js";
import {
  FileAuditLedger,
  type LedgerRecord,
  readTrustSnapshotHeadFromLedger,
  TRUST_SNAPSHOT_LEDGER_VERSION,
  type TrustSnapshotHeadEntry,
  verifyChain,
} from "./audit.js";
import {
  MARKDOWN_CONTENT_TYPE,
  RepresentationError,
  selectApiRepresentation,
  selectPageRepresentation,
} from "./contentNegotiation.js";
import { buildJoinInitResponse, JOIN_INIT_MAX_BODY_BYTES, parseJoinInitBody } from "./joinInitEndpoint.js";
import {
  createJoinRateLimiter,
  defaultJoinSourceKey,
  type JoinRateLimiter,
  joinSourceKeyFrom,
} from "./joinRateLimit.js";
import {
  JOIN_VALIDATE_MAX_BODY_BYTES,
  parseJoinValidateBody,
  renderJoinValidateLines,
  validateJoinDocuments,
} from "./joinValidate.js";
import {
  LIVE_DISCOVERY_FLAG,
  LIVE_LIMITATIONS,
  liveCandidates,
  liveDiscoveryEnabled,
} from "./liveDiscovery.js";
import { createGatewayServer as createMcpGatewayServer } from "./mcpServer.js";
import { type DelegationDecision, type DelegationRequest, evaluateDelegation } from "./orchestrator.js";
import {
  ParticipantDeclarationResolver,
  parseParticipantDeclarationsQuery,
  renderParticipantDeclarationsText,
  type SerializedParticipantDeclarations,
  serializeParticipantDeclarationsPage,
} from "./participantDeclarations.js";
import {
  buildParticipantDirectoryPage,
  etagMatches,
  PARTICIPANT_DIRECTORY_CACHE_CONTROL,
  ParticipantDirectoryError,
  parseParticipantDirectoryQuery,
  serializeParticipantDirectoryPage,
  serializeParticipantDirectoryText,
} from "./participantDirectory.js";
import { GATEWAY_DOMAIN, listTargetRefs, listTaskRefs } from "./registry.js";
import { deploymentEnvironment, type SnapshotAuthorityKey } from "./trustRoots.js";
import {
  DEFAULT_TRUST_SNAPSHOT_PATH,
  loadTrustSnapshotRuntime,
  parseTrustSnapshotText,
  resolveTrustSnapshot,
  TrustSnapshotError,
  type TrustSnapshotRuntime,
} from "./trustSnapshot.js";

/**
 * The package version, read from `package.json` (copied into the image at
 * `/app/package.json`). A second hard-coded constant went stale: release-please
 * bumped the manifest and `/healthz` kept reporting `0.1.0` through two
 * releases, so the deployed build could not be identified from outside
 * (Issue #126).
 */
function readPackageVersion(): string {
  try {
    const parsed = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
      version?: unknown;
    };
    return typeof parsed.version === "string" && parsed.version.length > 0 ? parsed.version : "unknown";
  } catch {
    // The server still runs if the manifest is unreadable; it just cannot claim
    // a version, and "unknown" is honest about that.
    return "unknown";
  }
}

export const DEMO_SERVER_VERSION = readPackageVersion();

/** The fixture bundle is pinned to one observation instant (see scripts/demo.ts). */
export const DEMO_NOW = 1_700_000_000_000;

/** Upper bound for one POST /api/evaluate body. Far above any bounded request. */
export const MAX_REQUEST_BYTES = 16 * 1024;
/**
 * Upper bound for one POST /api/trust-snapshot body.
 *
 * The snapshot is a small signed JSON document (a handful of public keys), so
 * this is generous; it exists because the endpoint is unauthenticated at the
 * transport level and must not be a memory amplifier. The signature is what
 * authorizes the content, not the size.
 */
export const MAX_TRUST_SNAPSHOT_BYTES = 64 * 1024;
/** Upper bound for one POST /federation/register body (request + UIA records). */
export const MAX_ADMISSION_BODY_BYTES = 64 * 1024;
/** Upper bound for invocations in one request; the UI sends one. */
export const MAX_INVOCATIONS = 8;
export const MAX_INVOCATION_ID_LENGTH = 64;
export const MAX_INVOCATION_KIND_LENGTH = 64;
/** One evaluation runs a real CB build; it is time-boxed rather than trusted to return. */
export const EVALUATION_TIMEOUT_MS = 45_000;
/**
 * Hard ceiling on evaluations running at once. Every evaluation spawns a real
 * Contract Builder process and copies a workspace, so this is a resource limit,
 * not a cosmetic counter: a request over it is refused that never starts
 * anything. The default is deliberately small — the demo is single-tenant from
 * a judge's point of view, and a real CB run costs hundreds of milliseconds of
 * CPU and a process slot.
 */
export const MAX_CONCURRENT_EVALUATIONS = 4;
/** How long a refused request is told to wait, for the Retry-After header. */
export const BUSY_RETRY_AFTER_SECONDS = 5;
/** Serialised results are small; anything larger is a bug, not a payload. */
export const MAX_RESULT_BYTES = 512 * 1024;
export const DEFAULT_AUDIT_TAIL = 20;
export const MAX_AUDIT_TAIL = 100;
export const MAX_DECISION_ID_LENGTH = 128;

const REPO_ROOT = path.resolve(import.meta.dir, "..");

/** Marks a deadline rejection so the reason shown to a client is exact. */
class EvaluationTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EvaluationTimeoutError";
  }
}

/**
 * What a client is told when something failed. An internal exception message
 * can carry absolute filesystem paths (a temp workspace, the ledger, a pinned
 * checkout), which must not be disclosed to whoever can reach the demo: the
 * HTTP response gets a stable category, the detail goes to the server log.
 */
export function publicReason(error: unknown): string {
  if (error instanceof EvaluationTimeoutError) {
    return "the evaluation exceeded the demo budget";
  }
  return "the evaluation failed internally; no decision was reached";
}

/**
 * What a client is told about the ledger. The absolute path the ledger lives at
 * is host detail — it names directories, sometimes a user's home — so it is
 * replaced by a stable logical name; operators read the real path in the server
 * log and in `docs/deployment.md`.
 */
export const LEDGER_LOGICAL_NAME = "gateway decision ledger (append-only JSONL, sha256 chain)";

export interface LedgerView extends Omit<AuditView, "path" | "chainDetail" | "records_shown"> {
  readonly ledger: string;
  readonly chainDetail: string;
  readonly records_shown: readonly unknown[];
}

export function ledgerView(audit: AuditView): LedgerView {
  return {
    ledger: LEDGER_LOGICAL_NAME,
    chain: audit.chain,
    verified: audit.verified,
    records: audit.records,
    chainDetail: audit.chainDetail,
    records_shown: audit.records_shown,
  };
}
const PUBLIC_DIR = path.join(REPO_ROOT, "public");
const AGENT_CARD_PATH = path.join(REPO_ROOT, ".well-known", "agent-card.json");
const FEDERATION_MANIFEST_PATH = path.join(REPO_ROOT, ".well-known", "agent-federation.json");
const PARTICIPANT_PROFILE_PATH = path.join(REPO_ROOT, ".well-known", "agent-federation", "profile.json");
const LLMS_TXT_PATH = path.join(REPO_ROOT, "llms.txt");
const JOIN_RECIPE_PATH = path.join(REPO_ROOT, "docs", "join-recipe.md");

/**
 * Issue #146: the join recipe has exactly one checked-in source and exactly one
 * representation. `GET /join` serves these bytes as text/markdown for every
 * `Accept` (no negotiation, unlike `/members`); the strong ETag is the SHA-256
 * of the same bytes, and the `llms.txt` join section shares its stable markers
 * with this document (pinned by tests/joinRecipe.test.ts).
 */
export const JOIN_RECIPE_CACHE_CONTROL = "public, max-age=300";
const JOIN_RECIPE_MARKDOWN = readFileSync(JOIN_RECIPE_PATH, "utf8");
const JOIN_RECIPE_CONTENT_LENGTH = String(Buffer.byteLength(JOIN_RECIPE_MARKDOWN, "utf8"));
export const JOIN_RECIPE_ETAG = `"${createHash("sha256").update(JOIN_RECIPE_MARKDOWN, "utf8").digest("hex")}"`;

/**
 * The three scenarios the submission must demonstrate. The page renders one
 * button per entry; the server serves them so the URL and the API cannot drift
 * apart from what the hosted demo claims.
 */
export const DEMO_SCENARIOS = [
  {
    id: "accepted",
    expected: "accepted",
    title: "Complete, consistent evidence",
    summary: "A valid invocation contract and a matching identity/provenance proof.",
    request: {
      taskRef: "task:demo.analysis",
      targetRef: "target:demo.analysis-agent",
      invocations: [
        { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
      ],
      policyProfile: "demo.strict",
    },
  },
  {
    id: "rejected",
    expected: "rejected",
    title: "Demonstrable contract violation",
    summary: "The invocation payload kind does not match the declared task input kind.",
    request: {
      taskRef: "task:demo.analysis",
      targetRef: "target:demo.analysis-agent",
      invocations: [
        { id: "INVOKE-001", payload_kind: "audio-blob", relations: { target_task: "TASK-ANALYSIS" } },
      ],
      policyProfile: "demo.strict",
    },
  },
  {
    id: "needs-review",
    expected: "needs_review",
    title: "Evidence cannot be established",
    summary:
      "The assessment evidence a required provenance rule needs is missing: not a failure, a question for a human.",
    request: {
      taskRef: "task:demo.analysis",
      targetRef: "target:demo.analysis-agent-insufficient",
      invocations: [
        { id: "INVOKE-001", payload_kind: "dataset-ref", relations: { target_task: "TASK-ANALYSIS" } },
      ],
      policyProfile: "demo.strict",
      includeWellknownObservation: true,
    },
  },
] as const satisfies readonly {
  id: string;
  expected: string;
  title: string;
  summary: string;
  request: DelegationRequest;
}[];

export interface DemoServerOptions {
  readonly port?: number;
  readonly hostname?: string;
  /** Gateway's own decision ledger (JSONL). */
  readonly auditLedgerPath?: string;
  readonly cbRepoRoot?: string;
  readonly uiaRoot?: string;
  readonly now?: number;
  readonly evaluationTimeoutMs?: number;
  /** Maximum evaluations running at once; requests over it get 429. */
  readonly maxConcurrentEvaluations?: number;
  readonly checkoutCacheDir?: string;
  /** Repo-relative path of the trust-config snapshot. Default: fixtures/trust-snapshot.json. */
  readonly trustSnapshotPath?: string;
  /** Directory of the local acceptance store (Issue #87). Default: data/admission. */
  readonly admissionStoreDir?: string;
  /**
   * Admission request-budget / verified-participant quota configuration
   * (Issue #161). Omitted falls back to the `GATEWAY_ADMISSION_QUOTA_CONFIG`
   * JSON file when set, else the documented defaults. Malformed configuration
   * fails closed at handler/server construction.
   */
  readonly admissionQuotaConfig?: unknown;
  /**
   * TEST SEAM: an authority set whose private halves a test controls, so a
   * hot-reload can be exercised end to end. Production omits it and the pinned
   * authorities in src/trustRoots.ts are the only ones accepted.
   */
  readonly trustSnapshotAuthorityKeys?: readonly SnapshotAuthorityKey[];
  /** Deployment pin of the exact genesis digest (default: sha256:genesis). */
  readonly trustSnapshotGenesisDigest?: string;
}

/**
 * What an evaluation is handed. Deliberately not the HTTP request: no header,
 * no path, no ledger handle reaches the evaluator.
 */
export interface DemoEvaluationConfig {
  readonly now: number;
  readonly cbRepoRoot: string;
  readonly uiaRoot: string;
  /**
   * Issue #62: the trust configuration active when this evaluation was
   * ADMITTED. Captured before the evaluation starts, so a hot reload that lands
   * while a long evaluation runs cannot change the snapshot under it: every
   * decision stays bound to the snapshot that was active during evaluation.
   */
  readonly trustSnapshotRuntime: TrustSnapshotRuntime;
}

/**
 * Resolves the pinned dependency checkouts from the environment once, at start
 * up, and fails closed. A walk-up to a sibling checkout is a developer's
 * convenience, not something an operator should discover from a decision that
 * silently says `error`.
 */
export function resolveAdapterRoots(
  env: Record<string, string | undefined>,
  repoRoot: string = REPO_ROOT,
): { readonly cbRepoRoot: string; readonly uiaRoot: string } {
  const resolve = (name: "GATEWAY_CB_ROOT" | "GATEWAY_UIA_ROOT", marker: readonly string[]): string => {
    const value = env[name]?.trim();
    if (value === undefined || value.length === 0) {
      throw new Error(`${name} is not set; the hosted demo requires the pinned checkout explicitly.`);
    }
    const root = path.resolve(value);
    const entry = path.join(root, ...marker);
    if (!existsSync(entry)) {
      throw new Error(`${name}=${root} does not contain ${marker.join("/")}.`);
    }
    return root;
  };
  void repoRoot;
  return {
    cbRepoRoot: resolve("GATEWAY_CB_ROOT", ["spec", "build.ts"]),
    uiaRoot: resolve("GATEWAY_UIA_ROOT", ["src", "index.ts"]),
  };
}

/** The demo never opts into live Wellknown; the fixture bundle is the source. */
export function demoEnvironmentProblems(env: Record<string, string | undefined>): readonly string[] {
  const problems: string[] = [];
  // The demo used to REFUSE to start with live discovery enabled, because the
  // core demo is network-free. Live candidates are now a separate route behind
  // this same switch, and it can reach nothing the evaluation path touches — but
  // the promise still needs an owner, so enabling it requires acknowledging what
  // it is (see docs/LIVE-DISCOVERY.md): a live INDEX, not evaluation evidence.
  if (env.GATEWAY_WELLKNOWN_LIVE === "1" && env.GATEWAY_WELLKNOWN_LIVE_ACK !== "1") {
    problems.push(
      "GATEWAY_WELLKNOWN_LIVE=1 enables the /api/live-candidates route, which reads the public " +
        "Wellknown index over the network. The three delegation scenarios stay on the fixture " +
        "bundle and are unaffected; set GATEWAY_WELLKNOWN_LIVE_ACK=1 to confirm you want the " +
        "live index shown alongside them.",
    );
  }
  // Issue #23: the trust environment decides which trust roots are accepted, so
  // an unset one must stop the server at startup rather than surface as a failed
  // evaluation later. Checked here so the message names the missing setting.
  try {
    deploymentEnvironment(env.GATEWAY_ENVIRONMENT);
  } catch (error) {
    problems.push(error instanceof Error ? error.message : String(error));
  }
  // Issue #161: a malformed admission quota configuration fails closed at
  // startup; a missing one uses the documented defaults.
  try {
    resolveAdmissionQuotaConfig({ env });
  } catch (error) {
    problems.push(error instanceof Error ? error.message : String(error));
  }
  return problems;
}

export interface HttpResult {
  readonly status: number;
  readonly body: string | Uint8Array;
  readonly headers: Record<string, string>;
}

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
} as const;

const TEXT_HEADERS = {
  "content-type": "text/plain; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
} as const;

const HTML_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  // The page's own module script plus the analytics snippet (Issue #105): the
  // only third-party origin allowed is analytics.zae.life, for its script and
  // the beacon POST it sends. No inline script or style is permitted.
  "content-security-policy":
    "default-src 'none'; style-src 'self'; script-src 'self' https://analytics.zae.life; connect-src 'self' https://analytics.zae.life; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "x-frame-options": "DENY",
} as const;

const JS_HEADERS = {
  "content-type": "text/javascript; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
} as const;

const CSS_HEADERS = {
  "content-type": "text/css; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
} as const;

const SVG_HEADERS = {
  "content-type": "image/svg+xml",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
} as const;

/**
 * Exact-path static files. Nothing else under `public/` is reachable, and the
 * member directory (Issue #121) uses the same table as the demo page instead of
 * a second copy of the same route boilerplate.
 */
const STATIC_FILES: Readonly<
  Record<string, { readonly file: string; readonly headers: Record<string, string> }>
> = {
  "/": { file: "index.html", headers: HTML_HEADERS },
  "/index.html": { file: "index.html", headers: HTML_HEADERS },
  "/app.js": { file: "app.js", headers: JS_HEADERS },
  "/styles.css": { file: "styles.css", headers: CSS_HEADERS },
  "/favicon.svg": { file: "favicon.svg", headers: SVG_HEADERS },
  "/members.js": { file: "members.js", headers: JS_HEADERS },
};

function json(status: number, value: unknown, extra: Record<string, string> = {}): HttpResult {
  return { status, body: JSON.stringify(value), headers: { ...JSON_HEADERS, ...extra } };
}

export function failure(
  status: number,
  code: string,
  message: string,
  details: Record<string, unknown> = {},
  headers: Record<string, string> = {},
): HttpResult {
  return json(status, { error: { code, message, ...details } }, headers);
}

/**
 * Validates one request body. Returns the orchestrator request or the reason it
 * is not one. Registry IDs are NOT checked here: the orchestrator owns the
 * registries and turns an unknown ref into `needs_review` with
 * `resolutionErrors`, which is the behaviour the demo must show.
 */
export function parseEvaluateRequest(
  value: unknown,
):
  | { readonly ok: true; readonly request: DelegationRequest }
  | { readonly ok: false; readonly problems: readonly string[] } {
  const problems: string[] = [];
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return { ok: false, problems: ["Request body must be a JSON object."] };
  }
  const record = value as Record<string, unknown>;

  const knownFields = new Set([
    "taskRef",
    "targetRef",
    "invocations",
    "policyProfile",
    "includeWellknownObservation",
  ]);
  for (const key of Object.keys(record)) {
    if (!knownFields.has(key)) {
      problems.push(`Unknown field "${key}"; only the documented request fields are accepted.`);
    }
  }

  const readRef = (key: "taskRef" | "targetRef" | "policyProfile", maxLength: number): string | null => {
    const raw = record[key];
    if (raw === undefined) {
      problems.push(`"${key}" is required.`);
      return null;
    }
    if (typeof raw !== "string" || raw.trim().length === 0) {
      problems.push(`"${key}" must be a non-empty string.`);
      return null;
    }
    if (raw.length > maxLength) {
      problems.push(`"${key}" must be at most ${String(maxLength)} characters.`);
      return null;
    }
    return raw;
  };

  const taskRef = readRef("taskRef", 128);
  const targetRef = readRef("targetRef", 128);
  const policyProfile = readRef("policyProfile", 64);

  let includeWellknownObservation: boolean | undefined;
  if (record.includeWellknownObservation !== undefined) {
    if (typeof record.includeWellknownObservation !== "boolean") {
      problems.push('"includeWellknownObservation" must be a boolean.');
    } else {
      includeWellknownObservation = record.includeWellknownObservation;
    }
  }

  const rawInvocations = record.invocations;
  const invocations: { id: string; payload_kind: string; relations: { target_task: string } }[] = [];
  if (rawInvocations === undefined) {
    problems.push('"invocations" is required.');
  } else if (!Array.isArray(rawInvocations)) {
    problems.push('"invocations" must be an array of invocation objects.');
  } else if (rawInvocations.length === 0 || rawInvocations.length > MAX_INVOCATIONS) {
    problems.push(`"invocations" must hold between 1 and ${String(MAX_INVOCATIONS)} invocations.`);
  } else {
    rawInvocations.forEach((candidate, index) => {
      const at = `invocations[${String(index)}]`;
      if (candidate === null || typeof candidate !== "object" || Array.isArray(candidate)) {
        problems.push(`${at} must be an object (invocations are declared entities, not free-form values).`);
        return;
      }
      const invocation = candidate as Record<string, unknown>;
      const allowed = new Set(["id", "payload_kind", "relations"]);
      for (const key of Object.keys(invocation)) {
        if (!allowed.has(key)) {
          problems.push(`${at} has unknown field "${key}".`);
        }
      }
      const id = invocation.id;
      const payloadKind = invocation.payload_kind;
      const relations = invocation.relations;
      if (typeof id !== "string" || id.length === 0 || id.length > MAX_INVOCATION_ID_LENGTH) {
        problems.push(
          `${at}.id must be a non-empty string of at most ${String(MAX_INVOCATION_ID_LENGTH)} characters.`,
        );
        return;
      }
      if (
        typeof payloadKind !== "string" ||
        payloadKind.length === 0 ||
        payloadKind.length > MAX_INVOCATION_KIND_LENGTH
      ) {
        problems.push(
          `${at}.payload_kind must be a non-empty string of at most ${String(MAX_INVOCATION_KIND_LENGTH)} characters.`,
        );
        return;
      }
      if (relations === null || typeof relations !== "object" || Array.isArray(relations)) {
        problems.push(`${at}.relations must be an object.`);
        return;
      }
      const targetTask = (relations as Record<string, unknown>).target_task;
      if (
        typeof targetTask !== "string" ||
        targetTask.length === 0 ||
        targetTask.length > MAX_INVOCATION_ID_LENGTH
      ) {
        problems.push(`${at}.relations.target_task must be a non-empty string.`);
        return;
      }
      invocations.push({
        id,
        payload_kind: payloadKind,
        relations: { target_task: targetTask },
      });
    });
  }

  if (problems.length > 0 || taskRef === null || targetRef === null || policyProfile === null) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    request: {
      taskRef,
      targetRef,
      invocations,
      policyProfile,
      ...(includeWellknownObservation === undefined ? {} : { includeWellknownObservation }),
    },
  };
}

export interface AuditView {
  readonly path: string;
  readonly chain: string;
  readonly verified: boolean;
  readonly records: number;
  readonly chainDetail: string;
  readonly records_shown: readonly unknown[];
}

/**
 * Tagged text rendering of the audit tail (Issue #156): a chain summary line,
 * then one line per shown record. Projected from the same ledger view the JSON
 * response uses; no free text and no second parse.
 */
export function renderAuditLines(view: AuditView, inFlight: number): string {
  const lines = [
    renderAgentLine(
      ["AUDIT", "chain"],
      [
        ["verified", view.verified ? "true" : "false"],
        ["records", view.records],
        ["shown", view.records_shown.length],
        ["in_flight", inFlight],
      ],
    ),
  ];
  for (const entry of view.records_shown) {
    const record = entry as Record<string, unknown>;
    if (record.ledgerVersion === TRUST_SNAPSHOT_LEDGER_VERSION) {
      const reason =
        record.reason === "startup" || record.reason === "hot-reload" ? record.reason : "unknown";
      lines.push(
        renderAgentLine(
          ["AUDIT", "snapshot", reason],
          [
            ["seq", finiteNumber(record.seq)],
            ["epoch", finiteNumber(record.trustSnapshotEpoch)],
            ["digest", plainText(record.trustSnapshotDigest)],
            ["at", plainText(record.recordedAt)],
          ],
        ),
      );
      continue;
    }
    const decision =
      typeof record.decision === "string" && DECISION_TAGS.has(record.decision) ? record.decision : "unknown";
    lines.push(
      renderAgentLine(
        ["AUDIT", "decision", decision],
        [
          ["seq", finiteNumber(record.seq)],
          ["decision_id", plainText(record.decisionId)],
          ["task", plainText(record.taskRef)],
          ["target", plainText(record.targetRef)],
          ["policy", plainText(record.policyProfile)],
          ["at", plainText(record.recordedAt)],
        ],
      ),
    );
  }
  return `${lines.join("\n")}\n`;
}

/** Ledger values are untrusted input to a line renderer: never throw on them. */
function plainText(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function finiteNumber(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

const DECISION_TAGS = new Set(["accepted", "rejected", "needs_review"]);

/** The ledger as the page shows it: verdict first, then the most recent records. */
export function readAuditView(ledgerPath: string, tail: number): AuditView {
  const ledger = new FileAuditLedger(ledgerPath);
  let records: readonly LedgerRecord[];
  try {
    // Every record kind, not only decisions: the chain covers both, and
    // verifying decisions alone would report VERIFIED on a gap.
    records = ledger.listAll();
  } catch (error) {
    return {
      path: ledgerPath,
      chain: "BROKEN",
      verified: false,
      records: 0,
      // A read error names a path; the page gets the category, the log the detail.
      chainDetail: `Ledger could not be read (${error instanceof Error ? error.name : typeof error}).`,
      records_shown: [],
    };
  }
  const verdict = verifyChain(records);
  const shown = records.slice(Math.max(0, records.length - tail)).reverse();
  return {
    path: ledgerPath,
    chain: verdict.valid ? "VERIFIED" : "BROKEN",
    verified: verdict.valid,
    records: records.length,
    chainDetail: verdict.valid
      ? `${String(verdict.records)} record(s) linked from sha256:genesis; every digest and prevDigest matches.`
      : `${verdict.reason} at seq ${String(verdict.firstBadSeq)}.`,
    records_shown: shown,
  };
}

export interface DemoServerDeps {
  /**
   * Startup environment, defaulting to `Bun.env`. Injectable so a test can prove
   * startup behaviour (a missing GATEWAY_ENVIRONMENT, live discovery enabled)
   * without mutating the process environment — which is shared state, and the
   * variable in question decides which trust roots are accepted.
   */
  readonly env?: Record<string, string | undefined>;
  /**
   * Structured server-side log sink: one JSON object per line, to stderr by
   * default. Injectable so tests can prove that failing evaluations persist
   * their detail to the log while the HTTP body stays sanitised (Issue #38).
   */
  readonly logger?: DemoServerLogger;
  /**
   * Evaluates one request. Must not persist: the server appends the returned
   * decision to the ledger itself, so a decision that never reaches the client
   * never reaches the ledger either.
   */
  readonly evaluate?: (
    request: DelegationRequest,
    config: DemoEvaluationConfig,
  ) => Promise<DelegationDecision>;
  /**
   * Persists one decision the server is about to return. Injectable so tests can
   * prove that persistence happens exactly once, and only for returned
   * decisions. Defaults to appending through a FileAuditLedger.
   */
  readonly persist?: (decision: DelegationDecision, ledgerPath: string) => void;
  /**
   * Persists an accepted trust-snapshot head (Issue #62). The head is durable
   * BEFORE the in-memory swap, so a crash cannot lose the rollback floor.
   */
  readonly persistTrustSnapshot?: (entry: TrustSnapshotHeadEntry, ledgerPath: string) => void;
  readonly auditView?: (ledgerPath: string, tail: number) => AuditView;
  /** Local acceptance store for admission and `discover_agents` visibility. */
  readonly admissionStore?: AdmissionStore;
  /**
   * Member-declarations resolver (Issue #122). Production omits it and the
   * handler builds one over the same store; tests inject one with a fake UIA so
   * they never need the pinned checkout.
   */
  readonly declarationResolver?: ParticipantDeclarationResolver;
  /** Clock injection for admission challenges/decisions (tests). */
  readonly admissionNow?: () => number;
  /** Profile fetch injection for admission tests (never needed in production). */
  readonly profileFetch?: AdmissionProfileFetcher;
  /** Identity publication fetch injection for admission tests. */
  readonly identityPublicationFetch?: AdmissionIdentityPublicationFetcher;
  /** Shared bounded per-source limiter for POST /join/* (Issue #147). */
  readonly joinRateLimiter?: JoinRateLimiter;
  /**
   * Bounded per-source limiter for GET /federation/challenge and
   * POST /federation/register (Issue #161). Separate from the /join/* limiter.
   */
  readonly federationRateLimiter?: JoinRateLimiter;
  /** Client source key for rate limiting (defaults to X-Forwarded-For). */
  readonly clientSource?: (request: Request) => string;
}

export interface DemoServer {
  readonly url: string;
  stop(): Promise<void>;
}

/**
 * One structured log entry. Entries never leave the server: they may name
 * absolute paths, exception messages and stacks — exactly what the HTTP body
 * must not carry (see `publicReason`).
 */
export type DemoServerLogger = (entry: Record<string, unknown>) => void;

const defaultLogger: DemoServerLogger = (entry): void => {
  console.error(JSON.stringify(entry));
};

/** A full opaque correlation id: a UUID, nothing about host or caller. */
export function newRequestId(): string {
  return crypto.randomUUID();
}

/**
 * Best-effort redaction of credential-shaped substrings in server-side detail.
 * The demo never logs request payloads or headers at all, so this is a defence
 * in depth for exception text only: an underlying library may embed a token
 * that was handed to it.
 *
 * An `Authorization:` / `authorization=` field is redacted to the end of its
 * line, whatever the scheme carries — Bearer, Basic, or multi-parameter
 * schemes like Digest (`nonce`, `response`) and AWS4 (`Credential`,
 * `Signature`) — so no credential-bearing parameter can survive. The
 * newline boundary is deliberate: unrelated diagnostic lines after the
 * credential stay readable. The cost is that trailing text on the same line
 * after the field is redacted too; leaking a credential is worse than losing
 * half a line. Standalone `Bearer <secret>` and the other labelled forms keep
 * their single-token behaviour.
 */
/**
 * JSON-serialized headers first: `"authorization": "…"` is redacted value-only,
 * up to the value's closing quote — sibling keys in the same JSON object stay
 * readable. Escaped quotes inside the value are consumed correctly.
 */
/**
 * JSON-serialized headers: `"authorization": "…"` and its double-escaped form
 * `\"authorization\": \"…\"` are redacted value-only — sibling keys in the same
 * JSON object stay readable, escaped quotes inside values are consumed.
 */
const ESCAPED_JSON_AUTHORIZATION_PATTERN =
  /((?:\\)+"authorization(?:\\+)"\s*:\s*(?:\\+)"(?:\\.|[^"\\])*?(?:\\+)")/g;
const JSON_AUTHORIZATION_PATTERN = /("authorization"\s*:\s*")(?:\\.|[^"\\\n])*"/gi;
/** Plain-text header form: the whole rest of the line is the field's value. */
const AUTHORIZATION_PATTERN = /(authorization\s*[:=][^\n]*)/gi;
const CREDENTIAL_PATTERN =
  /(bearer\s+|api[-_]?key\s*[=:]\s*|token\s*[=:]\s*|secret\s*[=:]\s*|password\s*[=:]\s*)(\S+)/gi;

function redact(text: string): string {
  return text
    .replace(ESCAPED_JSON_AUTHORIZATION_PATTERN, '\\"authorization\\": \\"[REDACTED]\\"')
    .replace(JSON_AUTHORIZATION_PATTERN, '"authorization":"[REDACTED]"')
    .replace(AUTHORIZATION_PATTERN, "authorization=[REDACTED]")
    .replace(CREDENTIAL_PATTERN, (_match, label: string) => `${label}[REDACTED]`);
}

/** The server-side-only detail of a failure: name, message and stack, redacted. */
export function exceptionDetail(error: unknown): Record<string, unknown> {
  return {
    name: error instanceof Error ? error.name : typeof error,
    message: redact(error instanceof Error ? error.message : String(error)),
    ...(error instanceof Error && error.stack !== undefined ? { stack: redact(error.stack) } : {}),
  };
}

/**
 * F-01: a logging sink failure must never affect request processing. The
 * original HTTP response is preserved whatever the logger does; the fallback
 * line is itself guarded because stderr may legitimately fail too.
 */
function safeLog(logger: DemoServerLogger, entry: Record<string, unknown>): void {
  try {
    logger(entry);
  } catch (sinkError) {
    try {
      // The fallback gets the same redaction policy as the entries themselves:
      // a sink error may name credentials just like any other exception.
      console.error(JSON.stringify({ outcome: "log_sink_failed", error: redact(String(sinkError)) }));
    } catch {
      // Nothing left to lose: the response still goes out unharmed.
    }
  }
}

/** The public category of an already-built JSON error body, for log lines. */
function errorCode(body: string | Uint8Array): string | undefined {
  if (typeof body !== "string") return undefined;
  try {
    const parsed = JSON.parse(body) as { error?: { code?: string } };
    return typeof parsed.error?.code === "string" ? parsed.error.code : undefined;
  } catch {
    return undefined;
  }
}

function parseTail(url: URL): number | null {
  const raw = url.searchParams.get("limit");
  if (raw === null) return DEFAULT_AUDIT_TAIL;
  if (!/^[0-9]{1,3}$/.test(raw)) return null;
  const value = Number(raw);
  if (value < 1 || value > MAX_AUDIT_TAIL) return null;
  return value;
}

/**
 * `?format=` for the tagged agent lines (Issue #156): `text`/`lines` select the
 * text/plain projection; `json` or absence keep the canonical JSON.
 */
/**
 * `?format=` for the tagged agent lines (Issue #156). `lines` is the distinct
 * token for the text/plain projection; `text` keeps its Issue #135 meaning
 * (markdown) on the member surfaces and is not an alias here. Parsing follows
 * the Issue #135 rules: case-insensitive, an explicitly empty value is unknown.
 */
function linesFormat(params: URLSearchParams): "json" | "lines" {
  const raw = params.get("format");
  if (raw === null) return "json";
  const value = raw.toLowerCase();
  if (value === "json") return "json";
  if (value === "lines") return "lines";
  throw new RepresentationError('"format" must be one of: json, lines.');
}

/** Reads the raw body bytes with a hard cap; never buffers more than the cap allows. */
async function readBoundedBodyBytes(
  request: Request,
  cap: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false }> {
  const declared = request.headers.get("content-length");
  if (declared !== null && Number(declared) > cap) {
    return { ok: false };
  }
  const body = request.body;
  if (body === null) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value === undefined) continue;
      total += value.byteLength;
      if (total > cap) {
        await reader.cancel();
        return { ok: false };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: merged };
}

/** Reads the body with a hard byte cap; never buffers more than the cap allows. */
async function readBoundedBody(
  request: Request,
  cap: number = MAX_REQUEST_BYTES,
): Promise<{ ok: true; text: string } | { ok: false }> {
  const result = await readBoundedBodyBytes(request, cap);
  if (!result.ok) return result;
  return { ok: true, text: new TextDecoder().decode(result.bytes) };
}

/**
 * Builds the handler. Exported separately from the listener so tests can drive
 * it through plain Request objects.
 */
export function createHandler(
  options: DemoServerOptions & { readonly cbRepoRoot: string; readonly uiaRoot: string },
  deps: DemoServerDeps = {},
): (request: Request) => Promise<Response> {
  const ledgerPath = options.auditLedgerPath ?? path.join(REPO_ROOT, "data", "audit-demo.jsonl");
  // The same environment startup validated. Reading `Bun.env` here would make the
  // injected env used by startup and tests invisible to the routes.
  const env = deps.env ?? (Bun.env as Record<string, string | undefined>);
  const evaluate = deps.evaluate ?? evaluateDelegation;
  const auditView = deps.auditView ?? readAuditView;
  const timeoutMs = options.evaluationTimeoutMs ?? EVALUATION_TIMEOUT_MS;
  const maxConcurrent = Math.max(1, options.maxConcurrentEvaluations ?? MAX_CONCURRENT_EVALUATIONS);
  const persist =
    deps.persist ??
    ((decision: DelegationDecision, target: string): void => {
      new FileAuditLedger(target).append(decision);
    });
  const logger = deps.logger ?? defaultLogger;
  /**
   * The runtime clock.
   *
   * `options.now` is an EXPLICIT clock injection for deterministic tests (and
   * the pinned CLI demo driver); without it the real clock is used. It
   * deliberately does NOT default to DEMO_NOW: DEMO_NOW is the demo's SCENARIO
   * instant (the Wellknown fixture and the reproducible `bun run demo`), not the
   * instant operational trust is judged at. Defaulting to it made a legitimately
   * issued 2026 snapshot look future-dated and silently filtered out keys whose
   * notBefore is in 2026.
   */
  const runtimeNow = (): number => options.now ?? Date.now();
  const trustSource = options.trustSnapshotPath ?? DEFAULT_TRUST_SNAPSHOT_PATH;
  const admissionStore =
    deps.admissionStore ?? new FileAdmissionStore(options.admissionStoreDir ?? DEFAULT_ADMISSION_STORE_DIR);
  const declarationResolver =
    deps.declarationResolver ??
    new ParticipantDeclarationResolver({
      store: admissionStore,
      acceptingDomain: GATEWAY_DOMAIN,
      loadUia: () => loadUia(REPO_ROOT, { uiaRoot: options.uiaRoot }),
      ...(deps.profileFetch === undefined ? {} : { fetchProfile: deps.profileFetch }),
      ...(deps.identityPublicationFetch === undefined
        ? {}
        : { fetchIdentityPublication: deps.identityPublicationFetch }),
    });
  const operatorToken = env[ADMISSION_OPERATOR_TOKEN_ENV];
  const validationNow = deps.admissionNow ?? runtimeNow;
  const admissionQuotaConfig = resolveAdmissionQuotaConfig({
    ...(options.admissionQuotaConfig === undefined ? {} : { config: options.admissionQuotaConfig }),
    env,
  });
  const joinRateLimiter = deps.joinRateLimiter ?? createJoinRateLimiter();
  const federationRateLimiter =
    deps.federationRateLimiter ?? createAdmissionSourceLimiter(admissionQuotaConfig, { now: validationNow });
  const clientSourceOf = deps.clientSource ?? defaultJoinSourceKey;
  const admission = new AdmissionRegistry({
    store: admissionStore,
    uiaProvider: () => loadUia(REPO_ROOT, { uiaRoot: options.uiaRoot }),
    now: validationNow,
    admissionQuotaConfig,
    ...(operatorToken === undefined ? {} : { operatorToken }),
    ...(deps.profileFetch === undefined ? {} : { fetchProfile: deps.profileFetch }),
    ...(deps.identityPublicationFetch === undefined
      ? {}
      : { fetchIdentityPublication: deps.identityPublicationFetch }),
    onInternalError: (error) => {
      safeLog(logger, {
        route: "/federation",
        outcome: "internal_error",
        exception: exceptionDetail(error),
      });
    },
    onIdentityResolutionFailure: (failure) => {
      safeLog(logger, {
        route: "/federation",
        outcome: "identity_resolution_refused",
        stage: failure.stage,
        reason: failure.reason,
        reported: failure.reported,
      });
    },
  });

  // Issue #62: the rollback floor comes from the append-only ledger, so a
  // restart does not reset it. An equivocation (two digests at one epoch) is
  // never resolved by picking a side: the head becomes unusable and every
  // snapshot is refused until an operator resolves the ledger.
  const persistedHead = readTrustSnapshotHeadFromLedger(ledgerPath);
  if (persistedHead.warning !== null) {
    safeLog(logger, { route: "startup", outcome: "trust_head_warning", detail: persistedHead.warning });
  }
  if (persistedHead.problem !== null) {
    safeLog(logger, { route: "startup", outcome: "trust_head_conflict", detail: persistedHead.problem });
  }
  let activeTrust: TrustSnapshotRuntime = loadTrustSnapshotRuntime(
    REPO_ROOT,
    trustSource,
    persistedHead.problem === null
      ? { epoch: persistedHead.epoch, digest: persistedHead.digest }
      : { epoch: Number.MAX_SAFE_INTEGER, digest: null },
    {
      ...(options.trustSnapshotAuthorityKeys === undefined
        ? {}
        : { authorityKeys: options.trustSnapshotAuthorityKeys }),
      ...(options.trustSnapshotGenesisDigest === undefined
        ? {}
        : { genesisDigest: options.trustSnapshotGenesisDigest }),
    },
  );
  // The chain TIP is the loaded snapshot's epoch when it verifies against the
  // persisted head; the persisted head is the rollback FLOOR and may be lower
  // on a first run. Probe at the snapshot's own issued_at: this is a continuity
  // check, not a freshness one (freshness is judged per evaluation), and it must
  // not depend on whether the snapshot happens to be expired right now.
  const chainProbe =
    activeTrust.snapshot === null ? null : resolveTrustSnapshot(activeTrust, activeTrust.snapshot.issued_at);
  if (chainProbe?.ok === true) {
    activeTrust = { ...activeTrust, head: { epoch: chainProbe.epoch, digest: chainProbe.digest } };
  } else if (persistedHead.problem === null && persistedHead.snapshot !== null) {
    // The on-disk document is older than (or missing relative to) the persisted
    // head. The ledger stored the accepted snapshot WITH its head, so restart
    // recovery does not require an operator to re-deliver it: head and snapshot
    // are one logical state.
    const epoch = persistedHead.epoch;
    const recovered: TrustSnapshotRuntime = {
      ...activeTrust,
      snapshot: persistedHead.snapshot,
      head: { epoch, digest: persistedHead.digest },
      loadProblem: null,
      source: `audit-ledger:trust-snapshot@epoch:${String(epoch)}`,
    };
    if (resolveTrustSnapshot(recovered, persistedHead.snapshot.issued_at).ok) {
      activeTrust = recovered;
    }
  }
  const persistTrustSnapshot =
    deps.persistTrustSnapshot ??
    ((entry: TrustSnapshotHeadEntry, target: string): void => {
      new FileAuditLedger(target).appendTrustSnapshot(entry);
    });

  // Admission control. A slot represents an evaluation that is actually
  // consuming resources (a CB child process, a temp workspace, the UIA call),
  // and it is released ONLY when the evaluation itself settles — never when the
  // HTTP deadline fires. Otherwise a timed-out request would free its slot while
  // its evaluation still runs, and repeated timeouts would push the number of
  // live evaluations past the limit.
  let inFlight = 0;

  /**
   * Starts one evaluation and takes a slot for it.
   *
   * Returns `null` when every slot is busy (nothing was started). Otherwise the
   * caller gets a waiter that settles with the evaluation's outcome; the slot
   * is released by the evaluation's own settlement, whatever happens to the
   * caller. `settled` tells the caller whether its waiter had already resolved.
   */
  function admit(
    request: DelegationRequest,
  ): { readonly waiter: Promise<DelegationDecision>; readonly inFlight: () => number } | null {
    if (inFlight >= maxConcurrent) {
      return null;
    }
    inFlight += 1;
    // One instant, captured at admission, is the evaluation instant for
    // everything downstream: admission, snapshot freshness and key windows.
    const admittedAt = runtimeNow();
    // Captured at admission too: a hot reload that lands while this evaluation
    // is running must not change the snapshot it was evaluated under.
    const trustAtAdmission = activeTrust;
    const evaluation = evaluate(request, {
      now: admittedAt,
      cbRepoRoot: options.cbRepoRoot,
      uiaRoot: options.uiaRoot,
      trustSnapshotRuntime: trustAtAdmission,
    });
    // The slot is released here, attached to the evaluation — not to the HTTP
    // request. `finally` on this chain runs even when nobody is waiting any
    // more, and after cleanup inside the evaluation has finished.
    void evaluation
      .then(
        () => undefined,
        () => undefined,
      )
      .finally(() => {
        inFlight -= 1;
      });
    return { waiter: evaluation, inFlight: () => inFlight };
  }

  /**
   * Stops waiting for an evaluation after the budget. The evaluation keeps its
   * slot and keeps running; the HTTP side simply stops waiting for it, so no
   * result can be rendered and therefore nothing can be persisted.
   */
  const withDeadline = <T>(
    waiter: Promise<T>,
  ): { readonly promise: Promise<T>; readonly timedOut: () => boolean } => {
    let timedOut = false;
    const promise = new Promise<T>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        timedOut = true;
        reject(new EvaluationTimeoutError(`evaluation exceeded the ${String(timeoutMs)} ms budget`));
      }, timeoutMs);
      timer.unref?.();
      waiter.then(
        (value) => {
          clearTimeout(timer);
          if (settled) return;
          settled = true;
          resolve(value);
        },
        (error: unknown) => {
          clearTimeout(timer);
          if (settled) return;
          settled = true;
          reject(error instanceof Error ? error : new Error(String(error)));
        },
      );
    });
    return { promise, timedOut: () => timedOut };
  };

  const toResponse = (result: HttpResult): Response =>
    new Response(result.body, { status: result.status, headers: result.headers });

  /** Shared failure shape of the member surfaces (Issues #135/#136). */
  function memberSurfaceFailure(error: unknown): Response | null {
    if (error instanceof RepresentationError) {
      return toResponse(failure(400, "invalid_request", error.message, {}, { "cache-control": "no-store" }));
    }
    if (error instanceof ParticipantDirectoryError) {
      if (error.code === "directory_unavailable") {
        return toResponse(
          failure(
            503,
            "directory_unavailable",
            "The participant directory is unavailable.",
            {},
            {
              "cache-control": "no-store",
            },
          ),
        );
      }
      return toResponse(failure(400, "invalid_request", error.message, {}, { "cache-control": "no-store" }));
    }
    return null;
  }

  interface NegotiatedResponse {
    readonly method: string;
    readonly ifNoneMatch: string | null;
    readonly body: string | Uint8Array;
    readonly etag?: string;
    readonly contentType: string;
    readonly cacheControl: string;
  }

  /**
   * One serialization path for negotiated member responses: same headers, one
   * 304 check, HEAD without a body. The ETag, when present, is the one of this
   * representation — never another representation's.
   */
  function negotiatedResponse(options: NegotiatedResponse): Response {
    const headers: Record<string, string> = {
      ...JSON_HEADERS,
      "content-type": options.contentType,
      "cache-control": options.cacheControl,
      vary: "accept",
      ...(options.etag === undefined ? {} : { etag: options.etag }),
    };
    if (options.etag !== undefined && etagMatches(options.ifNoneMatch, options.etag)) {
      return new Response(null, { status: 304, headers });
    }
    return new Response(options.method === "HEAD" ? null : options.body, { status: 200, headers });
  }

  const ADMISSION_RATE_LIMIT_MESSAGE = "Too many admission requests from this source; retry later.";

  /** Machine-readable admission refusal: static message, never exception text. */
  function admissionRefusalResponse(outcome: AdmissionRefusal): Response {
    const reasons = outcome.reasons.filter((reason): reason is (typeof ADMISSION_REFUSAL_REASONS)[number] =>
      (ADMISSION_REFUSAL_REASONS as readonly string[]).includes(reason),
    );
    const primary = reasons[0] ?? "internal_error";
    const response = toResponse(
      failure(admissionRefusalHttpStatus(primary), primary, admissionRefusalMessage(primary), {
        reasons: reasons.length > 0 ? reasons : ["internal_error"],
        ...(outcome.problems === undefined ? {} : { problems: [...outcome.problems] }),
      }),
    );
    if (primary === "registration_unauthorized") {
      response.headers.set("www-authenticate", "Bearer");
    }
    if (outcome.retryAfterSeconds !== undefined) {
      response.headers.set("retry-after", String(outcome.retryAfterSeconds));
    }
    return response;
  }

  type JoinPostTransport =
    | { readonly ok: true; readonly bytes: Uint8Array }
    | { readonly ok: false; readonly response: Response };

  /**
   * Shared POST transport boundary for the hosted join routes (`/join/init`
   * and `/join/validate`): method, shared rate limit, JSON content type and
   * body byte cap. Both routes draw from the same `joinRateLimiter` instance.
   */
  async function readJoinPost(
    request: Request,
    method: string,
    maxBodyBytes: number,
    rateLimitMessage: string,
  ): Promise<JoinPostTransport> {
    if (method !== "POST") {
      return { ok: false, response: toResponse(failure(405, "method_not_allowed", "POST only.")) };
    }
    const rate = joinRateLimiter.take(clientSourceOf(request));
    if (!rate.allowed) {
      return {
        ok: false,
        response: toResponse(
          failure(
            429,
            "too_many_requests",
            rateLimitMessage,
            {},
            { "retry-after": String(rate.retryAfterSeconds) },
          ),
        ),
      };
    }
    const mediaType = request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
    if (mediaType !== "application/json") {
      return {
        ok: false,
        response: toResponse(failure(415, "unsupported_media_type", "Send application/json.")),
      };
    }
    const body = await readBoundedBodyBytes(request, maxBodyBytes);
    if (!body.ok) {
      return {
        ok: false,
        response: toResponse(
          failure(413, "request_too_large", `Request body exceeds ${String(maxBodyBytes)} bytes.`),
        ),
      };
    }
    return { ok: true, bytes: body.bytes };
  }

  async function handleEvaluate(request: Request, requestId: string): Promise<Response> {
    const startedAt = Date.now();
    const mediaType = request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
    if (mediaType !== "application/json") {
      return toResponse(failure(415, "unsupported_media_type", "Send application/json."));
    }
    const body = await readBoundedBody(request);
    if (!body.ok) {
      return toResponse(
        failure(413, "request_too_large", `Request body exceeds ${String(MAX_REQUEST_BYTES)} bytes.`),
      );
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(body.text);
    } catch {
      return toResponse(failure(400, "invalid_json", "Request body is not valid JSON."));
    }
    const validated = parseEvaluateRequest(parsed);
    if (!validated.ok) {
      return toResponse(
        failure(400, "invalid_request", "Request does not match the demo API.", {
          problems: validated.problems,
        }),
      );
    }

    // Admission first: a refused request starts nothing at all.
    const admitted = admit(validated.request);
    if (admitted === null) {
      return toResponse(
        failure(
          429,
          "too_many_requests",
          `At most ${String(maxConcurrent)} evaluations run at once; retry shortly.`,
          { limit: maxConcurrent, in_flight: inFlight },
          { "retry-after": String(BUSY_RETRY_AFTER_SECONDS) },
        ),
      );
    }

    const bounded = withDeadline(admitted.waiter);
    let decision: DelegationDecision;
    let evaluationError: unknown = null;
    try {
      decision = await bounded.promise;
    } catch (error) {
      evaluationError = error;
      // A crashed or timed-out evaluation is reported as an unestablishable
      // result, never as an accept. A timed-out evaluation still holds its slot
      // and still runs; nothing about it can reach the ledger, because only a
      // decision returned here is ever persisted.
      return toResponse(
        failure(
          503,
          "evaluation_failed",
          publicReason(error),
          bounded.timedOut()
            ? {
                note: "The evaluation exceeded the budget and keeps occupying its slot until it finishes on its own. No decision was reached and nothing was appended to the audit ledger.",
                in_flight: admitted.inFlight(),
              }
            : {
                note: "No decision was reached and nothing was appended to the audit ledger.",
                in_flight: admitted.inFlight(),
              },
        ),
      );
    } finally {
      // The diagnostics the client is not given: the operator reads them here
      // (Issue #38). Never echoed into the response body.
      if (evaluationError !== null) {
        safeLog(logger, {
          requestId,
          route: "/api/evaluate",
          outcome: "evaluation_failed",
          timed_out: bounded.timedOut(),
          duration_ms: Date.now() - startedAt,
          exception: exceptionDetail(evaluationError),
        });
      }
    }

    const bodyJson = JSON.stringify({ decision });
    // The cap and the reported size are UTF-8 bytes, matching what actually
    // goes on the wire (a JSON document can carry multi-byte characters).
    const bodyBytes = Buffer.byteLength(bodyJson, "utf8");
    if (bodyBytes > MAX_RESULT_BYTES) {
      // A computed decision that can never be returned leaves a trace now:
      // without this line it vanished without any record anywhere (Issue #38).
      safeLog(logger, {
        requestId,
        route: "/api/evaluate",
        outcome: "result_too_large",
        bytes: bodyBytes,
        decisionId: decision.decisionId,
        duration_ms: Date.now() - startedAt,
      });
      return toResponse(failure(500, "result_too_large", "Decision document exceeds the demo budget."));
    }
    // Persistence is deliberately NOT passed to the evaluator: the decision is
    // appended here, after it has been rendered and proven returnable, so a
    // request that times out, crashes or overflows cannot leave a record
    // behind, and a late completion can never append anything.
    try {
      persist(decision, ledgerPath);
    } catch (error) {
      safeLog(logger, {
        requestId,
        route: "/api/evaluate",
        outcome: "persistence_failed",
        duration_ms: Date.now() - startedAt,
        exception: exceptionDetail(error),
      });
      return toResponse(
        failure(503, "persistence_failed", publicReason(error), {
          note: "The decision was computed but could not be recorded, so it is not reported as one.",
        }),
      );
    }
    return toResponse({ status: 200, body: bodyJson, headers: JSON_HEADERS });
  }

  /** The active trust configuration as an operator (or the page) can read it. */
  function trustSnapshotView(): Record<string, unknown> {
    const verification = resolveTrustSnapshot(activeTrust, new Date(runtimeNow()).toISOString());
    const base = { source: activeTrust.source, head: activeTrust.head };
    return verification.ok
      ? {
          ...base,
          status: "active",
          epoch: verification.epoch,
          digest: verification.digest,
          issuedAt: verification.issuedAt,
          expiresAt: verification.expiresAt,
          authorityKeyId: verification.authorityKeyId,
          activeKeyIds: verification.keys.map((key) => key.keyId),
          revokedKeyIds: verification.revokedKeyIds,
        }
      : {
          ...base,
          status: "invalid",
          code: verification.code,
          detail: verification.detail,
          epoch: verification.epoch,
          documentDigest: verification.documentDigest,
          problems: verification.problems,
        };
  }

  /**
   * Issue #62: accepts a new signed snapshot.
   *
   * There is no authentication at the transport level on purpose: the Ed25519
   * signature by a pinned snapshot authority IS the authorization, and the
   * monotonic epoch against the persisted head is the anti-rollback check. The
   * body is bounded, strictly parsed (unknown fields and duplicate keys are
   * refused) and verified before anything is swapped.
   */
  async function handleTrustSnapshot(request: Request, requestId: string): Promise<Response> {
    const mediaType = request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
    if (mediaType !== "application/json") {
      return toResponse(failure(415, "unsupported_media_type", "Send application/json."));
    }
    const body = await readBoundedBody(request, MAX_TRUST_SNAPSHOT_BYTES);
    if (!body.ok) {
      return toResponse(
        failure(
          413,
          "request_too_large",
          `Trust snapshot body exceeds ${String(MAX_TRUST_SNAPSHOT_BYTES)} bytes.`,
        ),
      );
    }
    let snapshot: ReturnType<typeof parseTrustSnapshotText>;
    try {
      snapshot = parseTrustSnapshotText(body.text, "trust snapshot");
    } catch (error) {
      return toResponse(
        failure(400, "ERR_TRUST_SNAPSHOT_INVALID", error instanceof Error ? error.message : String(error), {
          problems: error instanceof TrustSnapshotError ? error.problems : [],
        }),
      );
    }

    const candidate: TrustSnapshotRuntime = { ...activeTrust, snapshot, loadProblem: null };
    // The request's instant, read once: the reload is judged at the time it
    // arrives, not at the demo's pinned scenario time.
    const requestInstant = new Date(runtimeNow()).toISOString();
    const verification = resolveTrustSnapshot(candidate, requestInstant);
    if (!verification.ok) {
      safeLog(logger, {
        requestId,
        route: "/api/trust-snapshot",
        outcome: "refused",
        code: verification.code,
        epoch: verification.epoch,
      });
      // A rollback or a stale snapshot is a conflict with current state (409);
      // a malformed/unauthorized one is a bad request (400). Both change nothing.
      const status = verification.code === "ERR_TRUST_SNAPSHOT_INVALID" ? 400 : 409;
      return toResponse(
        failure(status, verification.code, verification.detail, { problems: verification.problems }),
      );
    }

    // Durable head BEFORE the swap. A crash after this line replays the head on
    // restart (the old snapshot is then refused as a rollback); a crash before
    // it loses nothing.
    try {
      persistTrustSnapshot(
        {
          digest: verification.digest,
          epoch: verification.epoch,
          issuedAt: verification.issuedAt,
          expiresAt: verification.expiresAt,
          // The signed document travels WITH its head in one ledger record: that
          // is what makes restart recovery possible without an extra delivery.
          snapshot,
          reason: "hot-reload",
        },
        ledgerPath,
      );
    } catch (error) {
      safeLog(logger, {
        requestId,
        route: "/api/trust-snapshot",
        outcome: "persistence_failed",
        exception: exceptionDetail(error),
      });
      return toResponse(
        failure(503, "trust_snapshot_persistence_failed", publicReason(error), {
          note: "The snapshot was valid but its head could not be recorded, so it was not activated.",
        }),
      );
    }

    activeTrust = { ...candidate, head: { epoch: verification.epoch, digest: verification.digest } };
    safeLog(logger, {
      requestId,
      route: "/api/trust-snapshot",
      outcome: "accepted",
      epoch: verification.epoch,
      digest: verification.digest,
      authorityKeyId: verification.authorityKeyId,
      activeKeys: verification.keys.length,
    });
    return toResponse(
      json(200, {
        accepted: true,
        epoch: verification.epoch,
        digest: verification.digest,
        authorityKeyId: verification.authorityKeyId,
        activeKeyIds: verification.keys.map((key) => key.keyId),
        revokedKeyIds: verification.revokedKeyIds,
      }),
    );
  }

  function trustBasisView(): Record<string, unknown> {
    try {
      const registry = loadAssessorRegistry(REPO_ROOT);
      return {
        trustedAssessors: trustedAssessorIds(registry),
        assessorRegistry: registry.source,
        gatewayDomain: GATEWAY_DOMAIN,
        note: "Trust in these assessors is a local demo assumption recorded in the assessor registry, not a protocol or global trust decision.",
      };
    } catch (error) {
      return {
        trustedAssessors: [],
        assessorRegistry: "unreadable",
        gatewayDomain: GATEWAY_DOMAIN,
        note: `The assessor registry could not be read (${error instanceof AssessorRegistryError ? error.name : "error"}); no assessor is trusted and every required proof will fail closed.`,
      };
    }
  }

  async function handle(request: Request, requestId: string): Promise<Response> {
    const url = new URL(request.url);
    const route = url.pathname;
    const method = request.method.toUpperCase();

    // Same-origin only: a cross-origin page must not be able to spend the demo's
    // CPU or read the ledger. This runs before routing, so a refused request
    // costs nothing and never reaches the evaluator.
    // A Request built in tests carries no Host header, so the URL is the
    // fallback for "who was this addressed to"; a real server always sends Host.
    const origin = request.headers.get("origin");
    const host = request.headers.get("host") ?? (request.headers.has("origin") ? url.host : null);
    if (origin !== null && host !== null) {
      let sameHost = false;
      try {
        sameHost = new URL(origin).host === host;
      } catch {
        sameHost = false;
      }
      if (!sameHost) {
        return toResponse(failure(403, "forbidden_origin", "Cross-origin requests are not served."));
      }
    }

    try {
      // Issue #135: the human page negotiates too — HTML by default (browsers
      // send text/html), markdown on request, and the directory JSON for
      // ?format=json so an agent holding only this URL can act.
      if (route === "/members") {
        if (method !== "GET" && method !== "HEAD") {
          return toResponse(failure(405, "method_not_allowed", "GET and HEAD only."));
        }
        try {
          const representation = selectPageRepresentation(url.searchParams, request.headers.get("accept"));
          if (representation === "html") {
            return new Response(method === "HEAD" ? null : Bun.file(path.join(PUBLIC_DIR, "members.html")), {
              headers: {
                ...HTML_HEADERS,
                vary: "accept",
                link: '</federation/participants>; rel="alternate"; type="application/json", </federation/participants?format=text>; rel="alternate"; type="text/markdown"',
              },
            });
          }
          const query = parseParticipantDirectoryQuery(url.searchParams);
          const page = buildParticipantDirectoryPage(admissionStore, query, GATEWAY_DOMAIN);
          const payload =
            representation === "json"
              ? serializeParticipantDirectoryPage(page)
              : serializeParticipantDirectoryText(page);
          return negotiatedResponse({
            method,
            ifNoneMatch: request.headers.get("if-none-match"),
            body: payload.body,
            etag: payload.etag,
            contentType:
              representation === "json" ? "application/json; charset=utf-8" : MARKDOWN_CONTENT_TYPE,
            cacheControl: PARTICIPANT_DIRECTORY_CACHE_CONTROL,
          });
        } catch (error) {
          const handled = memberSurfaceFailure(error);
          if (handled !== null) return handled;
          throw error;
        }
      }
      const staticFile = STATIC_FILES[route];
      if (staticFile !== undefined) {
        if (method !== "GET" && method !== "HEAD") {
          return toResponse(failure(405, "method_not_allowed", "GET only."));
        }
        return new Response(Bun.file(path.join(PUBLIC_DIR, staticFile.file)), {
          headers: { ...staticFile.headers },
        });
      }
      if (route === "/api/scenarios") {
        if (method !== "GET") {
          return toResponse(failure(405, "method_not_allowed", "GET only."));
        }
        return toResponse(
          json(200, {
            scenarios: DEMO_SCENARIOS,
            registry: {
              taskRefs: listTaskRefs(),
              targetRefs: listTargetRefs(),
              policyProfiles: ["demo.strict"],
            },
            // Issue #22: the trust basis shown to a visitor is the one the
            // evaluation actually used — read from the registry, not compiled in.
            trustBasis: trustBasisView(),
          }),
        );
      }
      // Live Wellknown candidates (separate feature, separate switch).
      //
      // Off by default and never part of the evaluation path: the core demo must
      // not gain a network dependency. When the switch is off this route says so
      // explicitly instead of pretending there are no agents.
      if (route === "/api/live-candidates") {
        if (method !== "GET") {
          return toResponse(failure(405, "method_not_allowed", "GET only."));
        }
        if (!liveDiscoveryEnabled(env)) {
          return toResponse(
            json(200, {
              outcome: "disabled",
              reason: `Live discovery is off in this deployment. Set ${LIVE_DISCOVERY_FLAG}=1 to enable it.`,
              limitations: LIVE_LIMITATIONS,
              source: "wellknown.network (public index)",
              readAt: new Date().toISOString(),
            }),
          );
        }
        const query = (url.searchParams.get("q") ?? "analysis").trim().slice(0, 80);
        const rawLimit = Number.parseInt(url.searchParams.get("limit") ?? "5", 10);
        const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(rawLimit, 1), 10) : 5;
        try {
          return toResponse(json(200, await liveCandidates(query, limit)));
        } catch (error) {
          // A network or adapter failure is a state, not a crash and not a
          // finding about any agent.
          return toResponse(
            json(200, {
              outcome: "error",
              reason: `Live discovery failed: ${error instanceof Error ? error.name : "unknown"}. The core demo is unaffected.`,
              limitations: LIVE_LIMITATIONS,
              source: "wellknown.network (public index)",
              readAt: new Date().toISOString(),
            }),
          );
        }
      }
      // Issue #87: participant admission registry (separate verifier-only path).
      // Not part of evaluate_delegation; no authority, token or signing key is
      // ever issued by these routes.
      if (route === "/federation/challenge") {
        if (method !== "GET") {
          return toResponse(failure(405, "method_not_allowed", "GET only."));
        }
        const rate = federationRateLimiter.take(clientSourceOf(request));
        if (!rate.allowed) {
          return toResponse(
            failure(
              429,
              "too_many_requests",
              ADMISSION_RATE_LIMIT_MESSAGE,
              {},
              { "retry-after": String(rate.retryAfterSeconds) },
            ),
          );
        }
        const issued = admission.issueChallenge();
        if (!issued.ok) return admissionRefusalResponse(issued);
        return toResponse(json(200, { nonce: issued.nonce, expiresAt: issued.expiresAt }));
      }
      if (route === "/federation/register") {
        if (method !== "POST") {
          return toResponse(failure(405, "method_not_allowed", "POST only."));
        }
        // Per-source pre-verification budget: before body read/parse, fetch or
        // nonce reservation. A refused request consumes no nonce and starts no
        // work; the /join/* limiter is a separate instance.
        const rate = federationRateLimiter.take(clientSourceOf(request));
        if (!rate.allowed) {
          return toResponse(
            failure(
              429,
              "too_many_requests",
              ADMISSION_RATE_LIMIT_MESSAGE,
              {},
              { "retry-after": String(rate.retryAfterSeconds) },
            ),
          );
        }
        const authorization = request.headers.get("authorization");
        const mediaType = request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
        if (mediaType !== "application/json") {
          return toResponse(failure(415, "unsupported_media_type", "Send application/json."));
        }
        const body = await readBoundedBody(request, MAX_ADMISSION_BODY_BYTES);
        if (!body.ok) {
          return toResponse(
            failure(
              413,
              "request_too_large",
              `Request body exceeds ${String(MAX_ADMISSION_BODY_BYTES)} bytes.`,
            ),
          );
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(body.text);
        } catch {
          // A body that is not JSON cannot be an inline v1 or resolved v2
          // request; preserve the Slice 1 operator gate refusal first when the
          // request is not authorized for the token-gated path.
          const gate = admission.registrationGate(authorization);
          if (gate !== null) return admissionRefusalResponse(gate);
          return toResponse(failure(400, "invalid_json", "Request body is not valid JSON."));
        }
        // AdmissionRegistry selects the v1 inline path (operator token gate)
        // or the v2 resolved path (no operator token) from the request shape.
        const outcome = await admission.register(parsed, authorization);
        if (!outcome.ok) return admissionRefusalResponse(outcome);
        return toResponse(json(200, outcome.record));
      }

      // Issue #118: read-only member directory over the local acceptance store.
      // A row is an acceptance, not a person; no "current" version is chosen,
      // nothing is ranked, and an unreadable store is a 503 rather than an empty
      // list. Design: docs/MEMBER-DISCOVERY.md.
      if (route === "/federation/participants") {
        if (method !== "GET" && method !== "HEAD") {
          return toResponse(failure(405, "method_not_allowed", "GET and HEAD only."));
        }
        try {
          const representation = selectApiRepresentation(url.searchParams, request.headers.get("accept"));
          const query = parseParticipantDirectoryQuery(url.searchParams);
          const page = buildParticipantDirectoryPage(admissionStore, query, GATEWAY_DOMAIN);
          const payload =
            representation === "markdown"
              ? serializeParticipantDirectoryText(page)
              : serializeParticipantDirectoryPage(page);
          return negotiatedResponse({
            method,
            ifNoneMatch: request.headers.get("if-none-match"),
            body: payload.body,
            etag: payload.etag,
            contentType:
              representation === "markdown" ? MARKDOWN_CONTENT_TYPE : "application/json; charset=utf-8",
            cacheControl: PARTICIPANT_DIRECTORY_CACHE_CONTROL,
          });
        } catch (error) {
          const handled = memberSurfaceFailure(error);
          if (handled !== null) return handled;
          throw error;
        }
      }
      // Issue #122: a separate declarations representation over the same
      // admitted rows. Filtering by capability or role narrows one page of
      // acceptances; it never becomes a second membership rule.
      if (route === "/federation/participants/declarations") {
        if (method !== "GET" && method !== "HEAD") {
          return toResponse(failure(405, "method_not_allowed", "GET and HEAD only."));
        }
        let serialized: SerializedParticipantDeclarations;
        try {
          const representation = selectApiRepresentation(url.searchParams, request.headers.get("accept"));
          const query = parseParticipantDeclarationsQuery(url.searchParams);
          const page = await declarationResolver.page(query);
          if (representation === "markdown") {
            return negotiatedResponse({
              method,
              ifNoneMatch: request.headers.get("if-none-match"),
              body: renderParticipantDeclarationsText(page),
              contentType: MARKDOWN_CONTENT_TYPE,
              cacheControl: "no-store",
            });
          }
          // HEAD still resolves the page (same bounded fan-out and cache as
          // GET). It is a freshness check with a stable ETag, not a cheap one.
          serialized = serializeParticipantDeclarationsPage(page);
        } catch (error) {
          const handled = memberSurfaceFailure(error);
          if (handled !== null) return handled;
          throw error;
        }
        if (etagMatches(request.headers.get("if-none-match"), serialized.etag)) {
          return new Response(null, {
            status: 304,
            headers: { etag: serialized.etag, "cache-control": PARTICIPANT_DIRECTORY_CACHE_CONTROL },
          });
        }
        const headers = {
          ...JSON_HEADERS,
          "content-type": "application/json; charset=utf-8",
          "content-length": String(serialized.body.byteLength),
          etag: serialized.etag,
          "cache-control": PARTICIPANT_DIRECTORY_CACHE_CONTROL,
          vary: "accept",
        };
        return new Response(method === "HEAD" ? null : serialized.body, { status: 200, headers });
      }
      // Streamable-HTTP MCP surface (same tools as the stdio server).
      //
      // Stateless by design: no session id, so nothing accumulates per client —
      // a paid-for hosting slot cannot be exhausted by opening many clients. Each
      // request gets its own server instance, which is what makes that safe.
      //
      // The tools are the ones this project actually implements. `evaluate_delegation`
      // returns a decision and its evidence; it does not certify anyone, and the
      // endpoint description says so rather than letting the transport imply more.
      if (route === "/mcp") {
        if (method !== "POST") {
          // GET/DELETE belong to a stateful session; there is none here.
          return toResponse(
            failure(405, "method_not_allowed", "POST only: this gateway exposes a stateless MCP endpoint."),
          );
        }
        // A Web-standard transport, not the Node one: the demo server is a Fetch
        // server, so the request is already the right shape and no adapter sits
        // between the transport and the response.
        //
        // Stateless: no session generator, so nothing accumulates per client and
        // a hosting slot cannot be exhausted by opening sessions. Each request
        // gets its own server instance, which is what makes that safe.
        // The same roots the HTTP evaluation path uses. Without them the MCP
        // surface would rediscover checkouts by walking the filesystem, which
        // works in a dev workspace and fails in the image.
        const mcpServer = createMcpGatewayServer({
          cbRepoRoot: options.cbRepoRoot,
          uiaRoot: options.uiaRoot,
          admissionStore,
        });
        // `enableJsonResponse`: answer each JSON-RPC request with a plain JSON
        // body instead of an SSE stream. Streaming buys nothing for a stateless
        // server whose tools reply in one shot, and the demo server behind a
        // reverse proxy should not hold connections open for a single answer.
        const transport = new WebStandardStreamableHTTPServerTransport({ enableJsonResponse: true });
        try {
          await mcpServer.connect(transport);
          const response = await transport.handleRequest(request);
          return response;
        } catch (error) {
          return toResponse(
            failure(
              500,
              "mcp_failed",
              `The MCP request could not be handled (${error instanceof Error ? error.name : "unknown"}).`,
            ),
          );
        } finally {
          // Close per request: the transport is stateless, and a leaked server
          // per call would be a slow resource leak under any real traffic.
          void mcpServer.close().catch(() => undefined);
          void transport.close().catch(() => undefined);
        }
      }
      if (route === "/api/evaluate") {
        if (method !== "POST") {
          return toResponse(failure(405, "method_not_allowed", "POST only."));
        }
        return await handleEvaluate(request, requestId);
      }
      // Issue #62: the trust-configuration surface. GET is a read-only view of
      // the active snapshot; POST is the signed hot reload.
      if (route === "/api/trust-snapshot") {
        if (method === "GET") {
          return toResponse(json(200, trustSnapshotView()));
        }
        if (method !== "POST") {
          return toResponse(failure(405, "method_not_allowed", "GET or POST only."));
        }
        return await handleTrustSnapshot(request, requestId);
      }
      if (route === "/api/audit" || route === "/api/audit/") {
        if (method !== "GET") {
          return toResponse(failure(405, "method_not_allowed", "GET only."));
        }
        let format: "json" | "lines";
        try {
          format = linesFormat(url.searchParams);
        } catch (error) {
          const mapped = memberSurfaceFailure(error);
          if (mapped !== null) return mapped;
          throw error;
        }
        const tail = parseTail(url);
        if (tail === null) {
          return toResponse(
            failure(
              400,
              "invalid_request",
              `"limit" must be an integer between 1 and ${String(MAX_AUDIT_TAIL)}.`,
            ),
          );
        }
        const audit = auditView(ledgerPath, tail);
        if (format === "lines") {
          return new Response(renderAuditLines(audit, inFlight), {
            status: 200,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "cache-control": "no-store",
              "x-content-type-options": "nosniff",
            },
          });
        }
        return toResponse(json(200, { ...ledgerView(audit), in_flight: inFlight }));
      }
      if (route === "/.well-known/agent-card.json") {
        if (method !== "GET") {
          return toResponse(failure(405, "method_not_allowed", "GET only."));
        }
        if (!existsSync(AGENT_CARD_PATH)) {
          return toResponse(failure(404, "not_found", "Agent card is not part of this build."));
        }
        return new Response(readFileSync(AGENT_CARD_PATH, "utf8"), {
          headers: { ...JSON_HEADERS, "content-type": "application/json" },
        });
      }
      // Issue #148: hosted builder for the participant's identity.json and
      // profile.json from public inputs only. It parses the public key before
      // calling the same buildJoinInit library as the CLI, refuses private key
      // material statically, and never fetches, stores, logs bodies or
      // publishes anything. It shares the slice 2 limiter instance so both join
      // POST routes draw from one per-source budget.
      if (route === "/join/init") {
        const transport = await readJoinPost(
          request,
          method,
          JOIN_INIT_MAX_BODY_BYTES,
          "Too many join init requests from this source; retry later.",
        );
        if (!transport.ok) return transport.response;
        const parsed = parseJoinInitBody(transport.bytes);
        if (!parsed.ok) {
          return toResponse(failure(400, parsed.error, parsed.message));
        }
        try {
          const uia = await loadUia(REPO_ROOT, { uiaRoot: options.uiaRoot });
          const outcome = buildJoinInitResponse(parsed.value, uia, { now: validationNow() });
          if (!outcome.ok) {
            return toResponse(
              failure(admissionRefusalHttpStatus(outcome.reason), outcome.reason, outcome.message),
            );
          }
          return toResponse(json(200, outcome.value));
        } catch (error) {
          safeLog(logger, {
            requestId,
            route: "/join/init",
            outcome: "join_init_failed",
            exception: exceptionDetail(error),
          });
          return toResponse(
            failure(500, "internal_error", "The join init operation could not be completed."),
          );
        }
      }
      // Issue #147: read-only dry-run of an assembled document set. Fetches no
      // participant URL, touches no admission store, consumes no nonce, writes
      // nothing; 200 carries the closed findings result for both valid and
      // invalid outcomes. Rate limiting runs before body work and is shared
      // with slice 3's POST /join/init.
      if (route === "/join/validate") {
        let format: "json" | "lines";
        try {
          format = linesFormat(url.searchParams);
        } catch (error) {
          const mapped = memberSurfaceFailure(error);
          if (mapped !== null) return mapped;
          throw error;
        }
        const transport = await readJoinPost(
          request,
          method,
          JOIN_VALIDATE_MAX_BODY_BYTES,
          "Too many join validation requests from this source; retry later.",
        );
        if (!transport.ok) return transport.response;
        const parsed = parseJoinValidateBody(transport.bytes);
        if (!parsed.ok) {
          return toResponse(failure(400, parsed.error, parsed.message));
        }
        try {
          const uia = await loadUia(REPO_ROOT, { uiaRoot: options.uiaRoot });
          const result = validateJoinDocuments(parsed.value, uia, { now: validationNow() });
          if (format === "lines") {
            return new Response(renderJoinValidateLines(result), {
              status: 200,
              headers: {
                "content-type": "text/plain; charset=utf-8",
                "cache-control": "no-store",
                "x-content-type-options": "nosniff",
              },
            });
          }
          return toResponse(json(200, result));
        } catch (error) {
          safeLog(logger, {
            requestId,
            route: "/join/validate",
            outcome: "join_validate_failed",
            exception: exceptionDetail(error),
          });
          return toResponse(failure(500, "internal_error", "The join validation could not be completed."));
        }
      }
      // Issue #146: the join recipe. Unlike the member surfaces there is nothing
      // to negotiate: every Accept (including curl's `*/*`) receives the same
      // markdown representation. The strong ETag is over the served bytes;
      // `If-None-Match` gets a 304, and HEAD returns the same headers with no
      // body. No computation, validation, key handling or POST lives here.
      if (route === "/join") {
        if (method !== "GET" && method !== "HEAD") {
          return toResponse(failure(405, "method_not_allowed", "GET and HEAD only."));
        }
        const headers: Record<string, string> = {
          "content-type": MARKDOWN_CONTENT_TYPE,
          "cache-control": JOIN_RECIPE_CACHE_CONTROL,
          "content-length": JOIN_RECIPE_CONTENT_LENGTH,
          etag: JOIN_RECIPE_ETAG,
        };
        if (etagMatches(request.headers.get("if-none-match"), JOIN_RECIPE_ETAG)) {
          const notModifiedHeaders: Record<string, string> = {
            "content-type": MARKDOWN_CONTENT_TYPE,
            "cache-control": JOIN_RECIPE_CACHE_CONTROL,
            etag: JOIN_RECIPE_ETAG,
          };
          return new Response(null, { status: 304, headers: notModifiedHeaders });
        }
        return new Response(method === "HEAD" ? null : JOIN_RECIPE_MARKDOWN, {
          status: 200,
          headers,
        });
      }
      // Issue #96: gateway discovery surfaces. Read-only checked-in documents
      // that name the live admission endpoints (GET /federation/challenge,
      // POST /federation/register), the join path, the participant profile URL
      // and the demo caveat. They carry no token, credential or signing key.
      if (route === "/llms.txt") {
        if (method !== "GET") {
          return toResponse(failure(405, "method_not_allowed", "GET only."));
        }
        if (!existsSync(LLMS_TXT_PATH)) {
          return toResponse(failure(404, "not_found", "llms.txt is not part of this build."));
        }
        return new Response(readFileSync(LLMS_TXT_PATH, "utf8"), {
          headers: { ...TEXT_HEADERS },
        });
      }
      if (route === "/.well-known/agent-federation.json") {
        if (method !== "GET") {
          return toResponse(failure(405, "method_not_allowed", "GET only."));
        }
        if (!existsSync(FEDERATION_MANIFEST_PATH)) {
          return toResponse(failure(404, "not_found", "Federation manifest is not part of this build."));
        }
        return new Response(readFileSync(FEDERATION_MANIFEST_PATH, "utf8"), {
          headers: { ...JSON_HEADERS, "content-type": "application/json" },
        });
      }
      if (route === "/.well-known/agent-federation/profile.json") {
        if (method !== "GET") {
          return toResponse(failure(405, "method_not_allowed", "GET only."));
        }
        if (!existsSync(PARTICIPANT_PROFILE_PATH)) {
          return toResponse(failure(404, "not_found", "Participant profile is not part of this build."));
        }
        return new Response(readFileSync(PARTICIPANT_PROFILE_PATH, "utf8"), {
          headers: { ...JSON_HEADERS, "content-type": "application/json" },
        });
      }
      if (route === "/healthz") {
        return toResponse(json(200, { status: "ok", version: DEMO_SERVER_VERSION, in_flight: inFlight }));
      }
      return toResponse(failure(404, "not_found", "No such route."));
    } catch (error) {
      safeLog(logger, {
        requestId,
        route,
        outcome: "unhandled_route_error",
        exception: exceptionDetail(error),
      });
      return toResponse(failure(500, "internal_error", "the request could not be handled"));
    }
  }

  // Every response — including the ones the routing layer builds on an error
  // path — carries the same hardening headers; a missing one here would be a
  // gap in exactly the responses an attacker can provoke. Every response also
  // carries the request's correlation id, and every non-200 outcome gets a
  // structured log line (Issue #38).
  return async (request: Request) => {
    const requestId = newRequestId();
    const startedAt = Date.now();
    const response = await handle(request, requestId);
    response.headers.set("x-content-type-options", "nosniff");
    response.headers.set("referrer-policy", "no-referrer");
    response.headers.set("x-request-id", requestId);
    if (response.status !== 200) {
      safeLog(logger, {
        requestId,
        route: new URL(request.url).pathname,
        method: request.method.toUpperCase(),
        status: response.status,
        code: errorCode(await response.clone().text()),
        duration_ms: Date.now() - startedAt,
      });
    }
    return response;
  };
}

/** Starts the demo server; throws (and does not listen) when the pins are missing. */
export function startDemoServer(options: DemoServerOptions = {}, deps: DemoServerDeps = {}): DemoServer {
  // `deps.env` lets a test drive startup without mutating the process
  // environment: the environment decides which trust roots are accepted, so it
  // must be possible to test its absence without editing global state.
  const env = deps.env ?? (Bun.env as Record<string, string | undefined>);
  const problems = demoEnvironmentProblems(env);
  if (problems.length > 0) {
    throw new Error(problems.join(" "));
  }
  const roots = resolveAdapterRoots(env);
  const requestSources = new WeakMap<Request, string>();
  const handler = createHandler(
    {
      ...options,
      cbRepoRoot: options.cbRepoRoot ?? roots.cbRepoRoot,
      uiaRoot: options.uiaRoot ?? roots.uiaRoot,
    },
    {
      ...deps,
      clientSource:
        deps.clientSource ?? ((request) => joinSourceKeyFrom(request, requestSources.get(request))),
    },
  );
  const port = options.port ?? Number(env.PORT ?? 8080);
  const hostname = options.hostname ?? env.HOST ?? "0.0.0.0";
  const server = Bun.serve({
    port,
    hostname,
    idleTimeout: 60,
    fetch: (request, server) => {
      const address = server.requestIP(request)?.address;
      if (address !== undefined) requestSources.set(request, address);
      return handler(request);
    },
  });
  return {
    url: server.url.href,
    stop: async () => {
      await server.stop(true);
    },
  };
}

if (import.meta.main) {
  const server = startDemoServer();
  console.log(`Trust-aware Agent Gateway — hosted demo: ${server.url}`);
  console.log(`  GATEWAY_CB_ROOT=${Bun.env.GATEWAY_CB_ROOT ?? ""}`);
  console.log(`  GATEWAY_UIA_ROOT=${Bun.env.GATEWAY_UIA_ROOT ?? ""}`);
  console.log("  core demo is network-free; live Wellknown stays opt-in and is never enabled here");
}
