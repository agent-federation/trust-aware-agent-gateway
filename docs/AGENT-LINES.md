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

```
[SCOPE][subject][code] key=value key=value
```

- Tags are concatenated with no separator between them; fields follow after one space.
- `SCOPE` is uppercase by convention. Subject and code are the lowercase closed names of the payload
  (`profile_hash`, `profile_hash_mismatch`).
- Tag shape: `[A-Za-z][A-Za-z0-9_-]{0,31}` — at least two tags (scope + code).
- Field keys: `[a-z][a-z0-9_]{0,31}`, emitted in the declared order.
- Values: numbers bare; strings bare only when they hold no space, quote or backslash, otherwise
  quoted with JSON-style escapes.
- Escaping follows the PAP verifier's normative text format (RFC §9.6): C0/C1 and format characters
  become `\t`, `\r`, `\n`, `\uXXXX` or `\u{...}`, so package- or participant-controlled text cannot
  start a line or move a cursor.
- One line carries no `message`: prose lives in JSON. No emoji, no locale-dependent formatting, no
  secrets.

## Closed scopes

| Scope | Emitted from | Lines |
|---|---|---|
| `JOIN-VALIDATE` | `POST /join/validate?format=text` | one line per finding (`check`, `code`, `path`) in the JSON order, then `[JOIN-VALIDATE][result]` with `mode`, `valid`, `findings`, `skipped` |
| `AUDIT` | `GET /api/audit?format=text` | `[AUDIT][chain]` summary, then one `[AUDIT][decision][…]` line per shown record (`seq`, `decision_id`, `task`, `target`, `policy`, `at`) |

Adding a scope means: a new emitter that projects an existing canonical payload, an entry in this
table, and a parity test (same order, same codes, same count as the JSON response).

## Not a replacement

- `pap-verifier`'s report text is **normative** (RFC §9.6): it keeps its `VERDICT:`/`key: value`
  format. This grammar does not touch it.
- Canonical JSON bodies and signed artifacts keep their bytes; the line projection is never the only
  representation.
- `?format=text|lines` is explicit; an unknown `format` is `400`; the JSON default is unchanged.
