// Hosted demo page (Issue #20).
//
// Plain module, no framework and no dependency. It renders what the API
// returns and decides nothing itself: verdict colours, rule outcomes and the
// audit verdict all come from the gateway.
//
// Every rendered value goes through textContent or a created element — the
// page never assigns markup built from a response.

const DECISION_TEXT = {
  accepted: {
    word: "Accepted",
    why: "Every required rule is satisfied by appropriate evidence.",
  },
  rejected: {
    word: "Rejected",
    why: "A required rule is demonstrably violated. A violation dominates an unestablishable rule.",
  },
  needs_review: {
    word: "Needs human review",
    why: "No required rule is violated, but at least one required condition cannot be established. This is a meaningful outcome, not an error.",
  },
};

const STATUS_TEXT = {
  ok: "ok",
  failed: "failed",
  insufficient: "insufficient",
  unavailable: "unavailable",
  error: "error",
  not_requested: "not requested",
  unknown: "unknown",
};

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

/**
 * The check family this decision actually turned on. Everything the page says
 * about "why" is read off the decision: an unestablishable required check is
 * what sends a case to a human.
 */
function blockingChecks(decision) {
  const unmet = decision.policy?.unmetRules ?? [];
  const unmetNames = new Set(unmet.map((rule) => rule.rule));
  return (decision.checks ?? []).filter((check) => unmetNames.has(check.check));
}

function humanReason(decision) {
  const blocking = blockingChecks(decision).filter(
    (check) => check.status !== "failed" && check.status !== "ok",
  );
  if (blocking.length === 0) return null;
  return blocking
    .map((check) => {
      const detail = (check.diagnostics ?? [])[0];
      return `"${check.check}" cannot be established (${STATUS_TEXT[check.status] ?? check.status}, from ${check.source})${
        detail ? `: ${detail}` : "."
      }`;
    })
    .join(" ");
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function statusPill(status) {
  const pill = el("span", "pill", STATUS_TEXT[status] ?? status);
  pill.dataset.status = status;
  return pill;
}

function sourceLabel(check) {
  const wrap = el("span");
  wrap.append(el("code", null, check.source));
  if (check.sourceRevision) {
    wrap.append(document.createTextNode(` · ${check.sourceRevision}`));
  }
  return wrap;
}

function refsCell(refs) {
  const cell = el("td");
  if (!refs || refs.length === 0) {
    cell.append(el("span", "muted", "none"));
    return cell;
  }
  const list = el("ul", "rulelist");
  for (const ref of refs) {
    const item = el("li");
    item.append(el("code", null, ref));
    list.append(item);
  }
  cell.append(list);
  return cell;
}

function diagnosticsCell(diagnostics) {
  const cell = el("td");
  if (!diagnostics || diagnostics.length === 0) {
    cell.append(el("span", "muted", "none"));
    return cell;
  }
  for (const diagnostic of diagnostics) {
    cell.append(el("span", "diag", diagnostic));
  }
  return cell;
}

const OPTIONAL_CHECKS = new Set(["discovery_observation"]);

function renderChecks(checks) {
  const body = $("checks-body");
  clear(body);
  if (!checks || checks.length === 0) {
    const row = el("tr");
    const cell = el("td", "muted", "No evidence checks: the request did not resolve against the registry, so nothing was evaluated.");
    cell.colSpan = 5;
    row.append(cell);
    body.append(row);
    return;
  }
  for (const check of checks) {
    const row = el("tr");
    const checkCell = el("td");
    checkCell.append(el("code", null, check.check));
    if (OPTIONAL_CHECKS.has(check.check)) {
      checkCell.append(el("span", "optional", "optional — never affects the decision"));
    }
    const statusCell = el("td");
    statusCell.append(statusPill(check.status));
    const sourceCell = el("td");
    sourceCell.append(sourceLabel(check));
    row.append(checkCell, statusCell, sourceCell, refsCell(check.evidenceRefs), diagnosticsCell(check.diagnostics));
    body.append(row);
  }
}

function renderRules(policy) {
  const matched = $("matched-rules");
  const unmet = $("unmet-rules");
  const empty = $("rules-empty");
  clear(matched);
  clear(unmet);
  if (!policy) {
    empty.hidden = false;
    return;
  }
  empty.hidden = true;
  for (const rule of policy.matchedRules ?? []) {
    const item = el("li");
    item.append(el("span", "rule", rule.rule), statusPill(rule.status), el("span", "muted", "required · matched"));
    matched.append(item);
  }
  for (const rule of policy.unmetRules ?? []) {
    const item = el("li");
    item.append(el("span", "rule", rule.rule), statusPill(rule.status));
    if (rule.reason) item.append(el("span", "muted", rule.reason));
    unmet.append(item);
  }
}

function renderList(node, values, emptyText) {
  clear(node);
  if (!values || values.length === 0) {
    if (emptyText) node.append(el("li", "muted", emptyText));
    return;
  }
  for (const value of values) node.append(el("li", null, value));
}

function renderReproducibility(decision) {
  const dl = $("reproducibility");
  clear(dl);
  const repro = decision.reproducibility ?? {};
  const rows = [
    ["Policy", `${decision.policyProfile} @ ${decision.policyRevision}`],
    ["Evaluated at", decision.evaluatedAt],
    ["Task", decision.taskRef],
    ["Target", decision.targetRef],
    ["Trusted assessor", repro.trustedAssessor],
    ["Gateway domain", repro.gatewayDomain],
    ["Contract Builder", repro.cbSource],
    ["UIA", repro.uiaSource],
    ["Wellknown", repro.wellknownSource],
    ["Gateway", repro.gatewaySource],
  ];
  for (const [key, value] of rows) {
    if (value === undefined || value === null) continue;
    dl.append(el("dt", null, key), el("dd", null, value));
  }
  $("trust-note").textContent = repro.note ?? "";
  $("decision-id").textContent = decision.decisionId ?? "—";
  const copy = $("copy-decision");
  copy.hidden = !decision.decisionId;
  copy.dataset.value = decision.decisionId ?? "";
  if (repro.trustedAssessor) $("assessor").textContent = repro.trustedAssessor;
}

function renderDecision(decision, scenario) {
  $("placeholder").hidden = true;
  const result = $("result");
  result.hidden = false;
  const verdict = $("verdict");
  verdict.dataset.decision = decision.decision;
  $("verdict-word").textContent = DECISION_TEXT[decision.decision]?.word ?? decision.decision;
  verdict.setAttribute("aria-label", `Decision: ${DECISION_TEXT[decision.decision]?.word ?? decision.decision}`);
  $("verdict-expected").textContent = scenario
    ? `Scenario: ${scenario.title}`
    : "Custom request";

  const human = $("why-human");
  clear(human);
  if (decision.decision === "needs_review") {
    human.hidden = false;
    const reason = humanReason(decision);
    human.append(
      el("strong", null, "Why a human is needed"),
      el("p", null, DECISION_TEXT.needs_review.why),
    );
    if (reason) {
      human.append(el("p", null, `In this case the blocked check is ${reason}`));
    }
  } else {
    human.hidden = true;
  }

  renderList($("reasons"), decision.reasons, "No reasons: every required rule matched.");
  renderChecks(decision.checks);
  renderRules(decision.policy);
  renderList($("limitations"), decision.limitations, "No limitations recorded for this decision.");
  renderList($("resolution-errors"), decision.resolutionErrors, "None: every reference resolved.");

  const confCard = $("conformance-card");
  if (confCard) {
    const c = decision.conformance;
    if (c) {
      confCard.hidden = false;
      const out = $("conformance-outcome");
      if (out) {
        out.textContent = c.outcome === "compared"
          ? `compared — conformant: ${String(c.conformant)}`
          : `inconclusive — ${c.reason}`;
      }
      const diffNode = $("conformance-diffs");
      if (diffNode) {
        clear(diffNode);
        const diffs = c.diffs ?? [];
        if (diffs.length === 0) {
          diffNode.append(el("li", null, "No deltas."));
        } else {
          for (const d of diffs) {
            diffNode.append(el("li", null, `${d.kind ?? d.rule ?? JSON.stringify(d)}`));
          }
        }
      }
      renderList($("conformance-limitations"), c.limitations ?? [], "No limitations.");
    } else {
      confCard.hidden = true;
    }
  }
  renderReproducibility(decision);
  const raw = $("raw-json");
  if (raw) raw.textContent = JSON.stringify(decision, null, 2);

  result.classList.remove("flash");
  void result.offsetWidth;
  result.classList.add("flash");
  result.scrollIntoView({ behavior: "smooth", block: "start" });
  if (decision.decisionId) {
    try { history.replaceState(null, "", `#decision=${encodeURIComponent(decision.decisionId)}`); } catch { /* ignore */ }
  }
}

function setStatus(text, kind) {
  const node = $("run-status");
  node.textContent = text;
  node.dataset.kind = kind ?? "";
}

function setBusy(busy) {
  for (const button of $("scenario-buttons").querySelectorAll("button")) {
    button.disabled = busy;
  }
}

async function loadScenarios() {
  const response = await fetch("/api/scenarios", { headers: { accept: "application/json" } });
  if (!response.ok) throw new Error(`scenarios: HTTP ${response.status}`);
  const body = await response.json();
  return body.scenarios;
}

function renderButtons(scenarios) {
  const container = $("scenario-buttons");
  clear(container);
  for (const scenario of scenarios) {
    const button = el("button");
    button.type = "button";
    button.className = "scenario";
    button.dataset.expected = scenario.expected;
    button.append(
      el("span", "t", scenario.title),
      el("span", "s", scenario.summary),
      el("span", "e", `expected: ${scenario.expected}`),
    );
    button.addEventListener("click", () => void run(scenario));
    container.append(button);
  }
}

async function run(scenario) {
  setBusy(true);
  setStatus(`Evaluating "${scenario.title}": running the real Contract Builder and the real UIA proof…`);
  try {
    const started = performance.now();
    const response = await fetch("/api/evaluate", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(scenario.request),
    });
    const body = await response.json();
    const elapsed = Math.round(performance.now() - started);
    if (!response.ok) {
      setStatus(`The request was refused: ${body.error?.message ?? `HTTP ${response.status}`}`, "error");
      return;
    }
    renderDecision(body.decision, scenario);
    const matched = body.decision.decision === scenario.expected;
    setStatus(
      `${matched ? "As expected" : "UNEXPECTED"}: ${scenario.expected} → ${body.decision.decision} in ${elapsed} ms · decision ${body.decision.decisionId}`,
      matched ? "" : "error",
    );
    await loadAudit();
  } catch (error) {
    setStatus(`Could not evaluate: ${error.message}`, "error");
  } finally {
    setBusy(false);
  }
}

async function loadAudit() {
  const response = await fetch("/api/audit?limit=20", { headers: { accept: "application/json" } });
  if (!response.ok) return;
  const body = await response.json();
  const badge = $("chain-badge");
  badge.dataset.chain = body.chain;
  badge.textContent = `chain ${body.chain}`;
  // The server reports a logical ledger name, never the host path.
  $("chain-detail").textContent =
    `${body.records} record(s) in the ${body.ledger} · ${body.chainDetail}` +
    (body.in_flight > 0 ? ` · ${body.in_flight} evaluation(s) running` : "");
  const tbody = $("audit-body");
  clear(tbody);
  if (!body.records_shown || body.records_shown.length === 0) {
    const row = el("tr");
    const cell = el("td", "muted", "No decisions recorded yet. Run a scenario.");
    cell.colSpan = 6;
    row.append(cell);
    tbody.append(row);
    return;
  }
  for (const record of body.records_shown) {
    const row = el("tr");
    // Two record kinds share the chain: decisions and accepted trust-snapshot
    // heads (Issue #62). The head row says what it is instead of rendering as a
    // decision with missing fields.
    const isDecision = typeof record.decision === "string";
    const label = isDecision ? record.decision : "trust-snapshot";
    const decisionCell = el("td", "decision-cell", label);
    decisionCell.dataset.decision = label;
    // The ids are long by design; the full values stay available on hover.
    const identity = isDecision ? record.decisionId : record.trustSnapshotDigest;
    const decisionId = el("td", null, identity ?? "—");
    decisionId.title = identity ?? "";
    const digest = el("td", null, record.digest);
    digest.title = record.digest;
    row.append(
      el("td", null, record.seq),
      el("td", null, record.recordedAt),
      decisionCell,
      el(
        "td",
        null,
        isDecision
          ? record.targetRef
          : `trust head epoch ${record.trustSnapshotEpoch} (${record.reason})`,
      ),
      decisionId,
      digest,
    );
    tbody.append(row);
  }
}

async function copyDecisionId() {
  const button = $("copy-decision");
  try {
    await navigator.clipboard.writeText(button.dataset.value ?? "");
    button.textContent = "Copied";
    setTimeout(() => {
      button.textContent = "Copy";
    }, 1500);
  } catch {
    button.textContent = "Select manually";
  }
}

/** Until a scenario runs there is no decision to show: hide the empty frame. */
function showPlaceholder() {
  $("placeholder").hidden = false;
  $("result").hidden = true;
}

/**
 * Live Wellknown candidates.
 *
 * Data from an external index: every field arrives from someone else's service,
 * so it goes through textContent and created elements like everything else —
 * never innerHTML. A handle or summary is attacker-controlled text.
 *
 * The panel reports "disabled", "unavailable" and "error" as ordinary states:
 * a network problem must not look like "no agents exist", and it must never look
 * like a verdict about any agent.
 */
async function loadLiveCandidates() {
  const query = $("live-query").value.trim() || "analysis";
  const list = $("live-results");
  list.replaceChildren();
  $("live-limits").hidden = true;
  setLiveStatus("Reading the public index…", "pending");
  $("live-run").disabled = true;
  try {
    const response = await fetch(`/api/live-candidates?q=${encodeURIComponent(query)}&limit=5`, {
      headers: { accept: "application/json" },
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const body = await response.json();

    if (body.outcome !== "candidates") {
      setLiveStatus(body.reason ?? `Live discovery is ${body.outcome}.`, body.outcome === "disabled" ? "idle" : "error");
    } else if (!body.candidates || body.candidates.length === 0) {
      setLiveStatus(`No live agents matched "${query}".`, "idle");
    } else {
      setLiveStatus(
        `${body.candidates.length} candidate(s) from the public index, read at ${body.readAt}.`,
        "ok",
      );
      for (const candidate of body.candidates) list.append(liveCandidateNode(candidate));
    }

    // The limits travel with the data, so they are shown next to it rather than
    // assumed to have been read in the docs.
    const limits = body.limitations ?? [];
    if (limits.length > 0) {
      const node = $("live-limits");
      node.replaceChildren();
      node.append(el("p", "live-limits-title", "What this list does not mean"));
      const items = el("ul", "live-limits-list");
      for (const limit of limits) items.append(el("li", undefined, limit));
      node.append(items);
      node.hidden = false;
    }
  } catch (error) {
    setLiveStatus(`The live index could not be read (${error.message}). The scenarios above are unaffected.`, "error");
  } finally {
    $("live-run").disabled = false;
  }
}

function liveCandidateNode(candidate) {
  const item = el("li", "live-candidate");
  const head = el("div", "live-candidate-head");
  head.append(el("span", "live-handle", candidate.handle));
  head.append(el("span", `live-status-dot live-${String(candidate.observed?.status ?? "unknown")}`, candidate.observed?.status ?? "unknown"));
  item.append(head);
  item.append(el("p", "live-name", candidate.name ?? ""));
  if (candidate.summary) item.append(el("p", "live-summary", candidate.summary));
  const facts = el("p", "live-facts");
  facts.append(el("span", "live-label-inline", "publisher: "));
  facts.append(el("span", undefined, candidate.declared?.publisher ?? "unknown"));
  if (candidate.observed?.reason) {
    facts.append(el("span", "live-sep", " · "));
    facts.append(el("span", "live-label-inline", "observed: "));
    facts.append(el("span", undefined, candidate.observed.reason));
  }
  item.append(facts);
  return item;
}

function setLiveStatus(text, kind) {
  const node = $("live-status");
  node.textContent = text;
  node.dataset.kind = kind ?? "";
}

async function main() {
  showPlaceholder();
  $("refresh-audit").addEventListener("click", () => void loadAudit());
  $("copy-decision").addEventListener("click", () => void copyDecisionId());

  document.addEventListener("keydown", (event) => {
    const target = event.target;
    if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) {
      return;
    }
    if (event.key === "1" || event.key === "2" || event.key === "3") {
      const buttons = $("scenario-buttons").querySelectorAll("button");
      const idx = Number(event.key) - 1;
      if (buttons[idx]) { buttons[idx].click(); event.preventDefault(); }
    } else if (event.key === "/") {
      const input = $("live-query");
      if (input) { input.focus(); event.preventDefault(); }
    } else if (event.key === "Escape") {
      const details = document.querySelector(".raw-json");
      if (details && details.open) { details.open = false; }
    }
  });
  $("live-run").addEventListener("click", () => void loadLiveCandidates());
  $("live-query").addEventListener("keydown", (event) => {
    if (event.key === "Enter") void loadLiveCandidates();
  });
  try {
    renderButtons(await loadScenarios());
  } catch (error) {
    setStatus(`Could not load the scenarios: ${error.message}`, "error");
  }
  await loadAudit();
}

void main();