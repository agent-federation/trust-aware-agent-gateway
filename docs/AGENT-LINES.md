# Agent lines — the tagged text projection (Issue #156)

`[SCOPE][subject][code] key=value …`

One self-contained fact per line, for streams a script and a model both skim. It is a **rendering** of
payloads whose closed vocabularies already exist (`check`, `code`, `path`, ledger `decision`), never a
second schema: JSON stays canonical, and signed artifacts never carry this presentation.

## Why

Structured JSON is right for acting; a wall of JSON is expensive to read and to skim. A tagged line is
grep-able, cheap in tokens, safe to cut (every line stands alone) and stable to parse. It is the
"anchor" idea without the ambiguity: the tag says *where* and *what*, the code says *which* closed
outcome, the fields carry only machine-readable values.

## Grammar

Two line forms, both starting with the scope tag:

```
[SCOPE][subject] key=value …                    # a summary or a result
[SCOPE][subject][code] key=value …              # one item with its closed code
```

- Tags are concatenated with no separator between them; fields follow after one space.
- `SCOPE` is uppercase and must be one of the closed scopes below. `subject`/`code` are the lowercase
  closed names of the payload (`profile_hash`, `profile_hash_mismatch`, `decision`, `snapshot`).
- Tag shape: `[A-Za-z][A-Za-z0-9_-]{0,31}`; the first tag must be a known scope.
- Field keys: `[a-z][a-z0-9_]{0,31}`, emitted in the declared order.
- Values: numbers bare; strings bare only when they hold no space, quote or backslash, otherwise
  quoted with JSON-style escapes; the empty string is `""`.
- Escaping follows the PAP verifier's normative text format (RFC §9.6): C0/C1 and format characters
  become `\t`, `\r`, `\n`, `\uXXXX` or `\u{...}`, so package- or participant-controlled text cannot
  start a line or move a cursor.
- One line carries no `message`: prose lives in JSON. No emoji, no locale-dependent formatting, no
  secrets.
- Ledger values are untrusted input to the renderer: a decision or snapshot reason outside its closed
  set degrades to `unknown`, a non-finite `seq`/`epoch` degrades to `0`, and the line is still
  emitted — a tampered ledger must not turn the text route into a `500`.

## Requesting lines

- `?format=lines` selects the projection; `?format=json` or no parameter keeps the canonical JSON.
- Parsing follows the Issue #135 rules: the value is case-insensitive (`LINES` works) and an
  explicitly empty `format=` is unknown, not a silent default.
- `text` is **not** an alias here: it keeps its Issue #135 meaning (markdown) on the member surfaces.
  On these two routes `text`, `markdown` and any other value are a `400`
  `"format" must be one of: json, lines.` — the failure is raised before the body or the ledger is
  read.
- The projection carries `text/plain; charset=utf-8` and `Cache-Control: no-store`.

## Closed scopes

| Scope | Emitted from | Lines |
|---|---|---|
| `JOIN-VALIDATE` | `POST /join/validate?format=lines` | one three-tag line per finding (`check`, `code`, `path`) in the JSON order, then a two-tag `[JOIN-VALIDATE][result]` with `mode`, `valid`, `findings`, `skipped` |
| `AUDIT` | `GET /api/audit?format=lines` | a two-tag `[AUDIT][chain]` summary (`verified`, `records`, `shown`, `in_flight`), then per shown record a `[AUDIT][decision][…]` line (`seq`, `decision_id`, `task`, `target`, `policy`, `at`) or an `[AUDIT][snapshot][…]` line (`reason`, `seq`, `epoch`, `digest`, `at`) |

Examples:

```
[JOIN-VALIDATE][profile_hash][profile_hash_mismatch] path=identity_version_descriptor.profile_ref.hash.value
[JOIN-VALIDATE][result] mode=lint valid=false findings=1 skipped=none
[AUDIT][chain] verified=true records=3 shown=3 in_flight=0
[AUDIT][decision][accepted] seq=2 decision_id=decision:sha256:2222 task=task:demo.analysis target=target:demo.analysis-agent policy=demo.strict at=2026-12-26T12:00:00.000Z
[AUDIT][snapshot][startup] seq=3 epoch=7 digest=sha256:3333 at=2026-12-26T11:30:00.000Z
```

Adding a scope means: a new emitter that projects an existing canonical payload, an entry in this
table, and a parity test (same order, same codes, same count as the JSON response).

## Not a replacement

- `pap-verifier`'s report text is **normative** (RFC §9.6): it keeps its `VERDICT:`/`key: value`
  format. This grammar does not touch it; it only reuses its escaping rules.
- Canonical JSON bodies and signed artifacts keep their bytes; the line projection is never the only
  representation.
- The projection covers the ledger view; `in_flight` is carried in the `[AUDIT][chain]` line rather
  than omitted.
