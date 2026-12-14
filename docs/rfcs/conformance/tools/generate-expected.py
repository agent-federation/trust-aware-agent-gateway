#!/usr/bin/env python3
"""Regenerate the expected values for the digest-bearing vectors.

This is an independent generator, not the reference gateway. It implements the
normative definitions from docs/rfcs/trust-aware-agent-gateway-evolution.md
(JCS over I-JSON, domain-separated SHA-256, UTF-16 key ordering) using only the
Python standard library.

Run from anywhere:
    python3 docs/rfcs/conformance/tools/generate-expected.py
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def utf16_key(value: str) -> bytes:
    # Python sorts str by code point; RFC 8785 requires UTF-16 code units.
    return value.encode("utf-16-be")


def jcs(value: object) -> bytes:
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        if abs(value) > 2**53 - 1:
            raise ValueError("unsafe-integer")
        return str(value).encode()
    if isinstance(value, str):
        if value.encode("utf-16", "surrogatepass").decode("utf-16", "surrogatepass") != value:
            raise ValueError("unpaired-surrogate")
        if __import__("unicodedata").normalize("NFC", value) != value:
            raise ValueError("not-nfc")
        return json.dumps(value, ensure_ascii=False).encode()
    if isinstance(value, list):
        return b"[" + b",".join(jcs(item) for item in value) + b"]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=utf16_key)
        return b"{" + b",".join(jcs(key) + b":" + jcs(value[key]) for key in keys) + b"}"
    raise ValueError(f"unsupported: {type(value)!r}")


def H(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def DS(tag: str) -> bytes:
    return tag.encode() + b"\x00"


def dg(tag: str, value: object) -> str:
    return "urn:hash:sha256:" + H(DS(tag) + jcs(value))


def regenerate_fingerprint() -> None:
    path = ROOT / "vectors" / "fingerprint-001.json"
    vector = json.loads(path.read_text())
    inp = vector["input"]
    request_digest = dg("tagw.request.v1", inp["request"])
    manifest = sorted(inp["manifest_entries"], key=lambda e: (e["kind"], e["id"]))
    inputs_manifest_digest = dg("tagw.inputs-manifest.v1", manifest)
    temporal_inputs_digest = dg("tagw.temporal-inputs.v1", inp["temporal"])
    rule_outcome_digests = [
        dg("tagw.rule-outcome.v1", rule)
        for rule in sorted(inp["rule_outcomes"], key=lambda r: r["rule"])
    ]
    decision_fingerprint = dg(
        "tagw.decision-fingerprint.v1",
        {
            "schema": "tagw.decision-fingerprint/1",
            "request_digest": request_digest,
            "evidence_digests": sorted(inp["evidence_digests"]),
            "inputs_manifest_digest": inputs_manifest_digest,
            "trust_policy_digest": inp["trust_policy_digest"],
            "temporal_inputs_digest": temporal_inputs_digest,
            "policy_profile_digest": inp["policy_profile_digest"],
            "outcome": inp["outcome"],
            "rule_outcome_digests": rule_outcome_digests,
        },
    )
    evaluation_event_id = dg(
        "tagw.evaluation-event.v1",
        {
            "decision_fingerprint": decision_fingerprint,
            "event_time": inp["event"]["event_time"],
            "evaluator_instance_id": inp["event"]["evaluator_instance_id"],
            "nonce": inp["event"]["nonce"],
        },
    )
    vector["expected"] = {
        "request_digest": request_digest,
        "inputs_manifest_digest": inputs_manifest_digest,
        "temporal_inputs_digest": temporal_inputs_digest,
        "rule_outcome_digests": rule_outcome_digests,
        "decision_fingerprint": decision_fingerprint,
        "evaluation_event_id": evaluation_event_id,
    }
    path.write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n")


def regenerate_record_digest() -> None:
    path = ROOT / "vectors" / "record-digest-001.json"
    vector = json.loads(path.read_text())
    canonical = jcs(vector["body"]).decode()
    digest = "urn:hash:sha256:" + H(DS(vector["tag"]) + canonical.encode())
    vector["expected"] = {"canonical": canonical, "digest": digest}
    path.write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    regenerate_fingerprint()
    regenerate_record_digest()
    print("regenerated fingerprint-001 and record-digest-001 expected values")
