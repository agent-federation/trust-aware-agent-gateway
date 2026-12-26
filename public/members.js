// Member directory page — GET /members (Issue #121; design "Human page (S2)" in
// docs/MEMBER-DISCOVERY.md).
//
// A static page beside the demo page. It fetches exactly one endpoint,
// GET /federation/participants, and renders what S1 returns: no second data
// source, no writes, no ranking and no "current" version. The reply is grouped
// by participantId for display only — every acceptance keeps its own line.
//
// The pure renderers are exported so the six states of the design (empty,
// loading, stale resolution, revoked, not listed, error) are asserted by tests
// instead of eyeballed in a browser.

export const DIRECTORY_URL = "/federation/participants";
export const STALE_RESOLUTION_AFTER_MS = 24 * 60 * 60 * 1000;

export const COPY = Object.freeze({
  empty: "No participant has been admitted by this gateway yet.",
  error: "The directory is unavailable",
  stale: "identity publication last resolved at",
  revoked: "no longer listed by this gateway",
  notListed:
    "This view lists domain-resolved acceptances that are public, or were admitted before visibility existed unless the participant opted out. A self-asserted or unlisted record is not listed here; that is not a verdict on it.",
  disclaimer: "Declared by the participant, not verified by the gateway.",
  footer:
    "One gateway's local view. context_scope probation only. Visibility is local gateway metadata from the registration request, not signed and not verifiable by third parties; records admitted before the field existed keep basis-derived visibility unless the participant opts out.",
});

export const JOIN_URL =
  "https://github.com/agent-federation/.github/blob/main/docs/federation/join.md";
export const ADMISSION_CONTRACT_URL =
  "https://github.com/agent-federation/trust-aware-agent-gateway/blob/main/docs/FEDERATION-ADMISSION.md";

const HTML_ESCAPES = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => HTML_ESCAPES[character]);
}

/** Deterministic in tests: 2026-12-22 10:23 UTC. */
export function formatTimestamp(ms) {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "unknown time";
  return `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** Resolution age, not a heartbeat: a stale row stays listed. */
export function isStaleResolution(row, now) {
  return typeof row.identityResolvedAt === "number" && now - row.identityResolvedAt > STALE_RESOLUTION_AFTER_MS;
}

/** Maps one fetch outcome to one of the design's states. */
export function classifyResponse(ok, status, payload) {
  if (!ok) return { kind: "error", status };
  if (payload === null || typeof payload !== "object" || !Array.isArray(payload.participants)) {
    return { kind: "error", status };
  }
  if (payload.totalAcceptances === 0) return { kind: "empty" };
  return { kind: "ready", payload };
}

/**
 * Grouping for display only. Rows arrive newest-first from S1 and keep that
 * order inside a group; groups are ordered by their newest acceptance. No
 * version is marked current, and no two acceptances are merged.
 */
export function groupByParticipant(rows) {
  const groups = new Map();
  for (const row of rows) {
    const group = groups.get(row.participantId) ?? {
      participantId: row.participantId,
      homeDomain: row.homeDomain,
      rows: [],
      newestAcceptedAt: Number.NEGATIVE_INFINITY,
    };
    group.rows.push(row);
    group.newestAcceptedAt = Math.max(group.newestAcceptedAt, row.acceptedAt);
    groups.set(row.participantId, group);
  }
  return [...groups.values()].sort((a, b) => b.newestAcceptedAt - a.newestAcceptedAt);
}

/**
 * A row whose identity basis is not `resolved` must not be presented as a
 * listed member. S1 never returns one; this is the defensive branch that keeps
 * the page honest if it ever does.
 */
export function renderNotListedRow(row) {
  return (
    `<div class="member-row member-not-listed" data-acceptance-id="${escapeHtml(row.acceptanceId)}">` +
    `<span class="member-domain">${escapeHtml(row.homeDomain)}</span>` +
    `<span class="member-not-listed-note">not listed — this view shows only domain-resolved acceptances</span>` +
    `</div>`
  );
}

export function renderRow(row, now) {
  if (row.identityBasis !== "resolved") return renderNotListedRow(row);
  const stale = isStaleResolution(row, now);
  const publication = row.identityPublicationUrl
    ? `<a href="${escapeHtml(row.identityPublicationUrl)}" rel="noopener noreferrer">identity.json</a>`
    : "not recorded";
  const profile = row.profileUrl
    ? `<a href="${escapeHtml(row.profileUrl)}" rel="noopener noreferrer">profile.json</a>`
    : "not recorded";
  return (
    `<details class="member" data-acceptance-id="${escapeHtml(row.acceptanceId)}">` +
    `<summary>` +
    `<span class="member-domain">${escapeHtml(row.participantId)}</span>` +
    // The identity version belongs on the row line: two acceptances of one
    // participant are different versions, and a collapsed list that hides the
    // version reads as duplicate rows.
    `<span class="member-version">${escapeHtml(row.subjectVersionId)}</span>` +
    `<span class="member-date">${escapeHtml(formatTimestamp(row.acceptedAt))}</span>` +
    `<span class="member-basis">identity basis: ${escapeHtml(row.identityBasis)}</span>` +
    `</summary>` +
    `<div class="member-detail">` +
    `<dl>` +
    `<dt>participant</dt><dd>${escapeHtml(row.participantId)}</dd>` +
    `<dt>home domain</dt><dd>${escapeHtml(row.homeDomain)}</dd>` +
    `<dt>identity version</dt><dd>${escapeHtml(row.subjectVersionId)}</dd>` +
    `<dt>accepted</dt><dd>${escapeHtml(formatTimestamp(row.acceptedAt))}</dd>` +
    `<dt>identity publication</dt><dd>${publication}</dd>` +
    `<dt>profile</dt><dd>${profile}</dd>` +
    `<dt>last resolved</dt><dd>${escapeHtml(formatTimestamp(row.identityResolvedAt))}</dd>` +
    `</dl>` +
    (stale
      ? `<p class="member-stale">${escapeHtml(COPY.stale)} ${escapeHtml(formatTimestamp(row.identityResolvedAt))}</p>`
      : "") +
    `<p class="member-disclaimer">${escapeHtml(COPY.disclaimer)}</p>` +
    `</div>` +
    `</details>`
  );
}

function renderGroup(group, now) {
  const note =
    group.rows.length > 1
      ? `<p class="member-group-note">${String(group.rows.length)} acceptances of one participant, each under its own identity version. They are separate decisions: this view does not mark a current version and does not rank them.</p>`
      : "";
  return (
    `<section class="member-group" aria-label="${escapeHtml(group.participantId)}">` +
    `<h2>${escapeHtml(group.participantId)}</h2>` +
    `<p class="member-home">${escapeHtml(group.homeDomain)}</p>` +
    note +
    group.rows.map((row) => renderRow(row, now)).join("") +
    `</section>`
  );
}

export function renderLoading() {
  const skeleton = Array.from({ length: 3 }, () => '<div class="member-skeleton" aria-hidden="true"></div>').join("");
  return `<div class="member-loading" role="status">Loading the directory…${skeleton}</div>`;
}

export function renderEmpty() {
  return (
    `<div class="member-empty">` +
    `<p>${escapeHtml(COPY.empty)}</p>` +
    `<p>How a participant is admitted: <a href="${JOIN_URL}" rel="noopener noreferrer">the join path</a> · <a href="${ADMISSION_CONTRACT_URL}" rel="noopener noreferrer">the admission contract</a>.</p>` +
    `<p class="member-note">${escapeHtml(COPY.notListed)}</p>` +
    `</div>`
  );
}

export function renderError(status) {
  const code = typeof status === "number" ? ` (HTTP ${String(status)})` : "";
  return `<div class="member-error" role="alert"><p>${escapeHtml(COPY.error)}${code}.</p><p class="member-note">This is not an empty directory: the gateway could not be read. Try again later.</p></div>`;
}

export function renderReady(payload, now) {
  const groups = groupByParticipant(payload.participants);
  const limitations = Array.isArray(payload.limitations) ? payload.limitations : [];
  return (
    `<p class="member-counts">${String(payload.totalAcceptances)} acceptance(s) from ${String(payload.totalParticipants)} participant(s) in this gateway's local view.</p>` +
    `<p class="member-note">${escapeHtml(COPY.notListed)}</p>` +
    groups.map((group) => renderGroup(group, now)).join("") +
    `<footer class="member-footer"><p>${escapeHtml(COPY.footer)}</p>` +
    (limitations.length > 0
      ? `<ul class="member-limitations">${limitations.map((entry) => `<li>${escapeHtml(entry)}</li>`).join("")}</ul>`
      : "") +
    `</footer>`
  );
}

export function renderDirectory(view, now) {
  if (view.kind === "loading") return renderLoading();
  if (view.kind === "empty") return renderEmpty();
  if (view.kind === "error") return renderError(view.status);
  return renderReady(view.payload, now);
}

/**
 * The revoked state: an open detail view survives a refresh only if its
 * acceptance is still listed; a vanished one says so instead of disappearing
 * silently.
 */
export function reconcileOpenDetail(openAcceptanceIds, rows) {
  const present = new Set(rows.map((row) => row.acceptanceId));
  return {
    open: openAcceptanceIds.filter((id) => present.has(id)),
    disappeared: openAcceptanceIds.filter((id) => !present.has(id)),
  };
}

export function renderRevokedNotice() {
  return `<p class="member-revoked" role="status">${escapeHtml(COPY.revoked)}</p>`;
}

/** Browser entry point: one fetch, one render, no writes. */
export async function mount(root, options = {}) {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const now = options.now ?? Date.now;
  const openBefore = [...root.querySelectorAll("details[open][data-acceptance-id]")].map(
    (element) => element.dataset.acceptanceId,
  );
  root.innerHTML = renderLoading();
  try {
    const response = await fetchImpl(DIRECTORY_URL, {
      headers: { accept: "application/json" },
      credentials: "omit",
    });
    let payload = null;
    if (response.ok) {
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
    }
    const view = classifyResponse(response.ok, response.status, payload);
    const rows = view.kind === "ready" ? view.payload.participants : [];
    const { open, disappeared } = reconcileOpenDetail(openBefore, rows);
    root.innerHTML =
      renderDirectory(view, now()) + (disappeared.length > 0 ? renderRevokedNotice() : "");
    for (const id of open) {
      const element = root.querySelector(`details[data-acceptance-id="${id}"]`);
      if (element !== null) element.open = true;
    }
  } catch {
    root.innerHTML = renderDirectory({ kind: "error" }, now());
  }
}

if (typeof document !== "undefined") {
  const root = document.getElementById("members-app");
  if (root !== null) void mount(root);
}
