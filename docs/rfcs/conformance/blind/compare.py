#!/usr/bin/env python3
"""Owner-side comparison of a blind implementation's output.json against the
held-out expected values in ../vectors/. Do not ship this file, or ../vectors/,
to the blind implementer.

Usage:
    python3 compare.py path/to/output.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VECTORS = ROOT.parent / "vectors"


def expected_results() -> dict[str, object]:
    expected: dict[str, object] = {}
    for path in sorted(VECTORS.glob("*.json")):
        vector = json.loads(path.read_text())
        kind = vector["kind"]
        vid = vector["id"]
        if kind in ("fingerprint-vector", "record-digest-vector"):
            expected[vid] = vector["expected"]
        elif kind == "temporal-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = case["expected"]
        elif kind == "policy-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = case["expected"]
        elif kind == "profile-validity-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = case["expected"]
        elif kind == "canonical-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = case["expected"]
        elif kind == "strict-json-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = case["expected"]
        elif kind == "pae-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = case["expectedHex"]
        elif kind == "binding-attestation-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = {
                    "digest": case["expected_digest"],
                    **case["expected"],
                }
        elif kind == "snapshot-auth-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = {
                    "digest": case["expected_digest"],
                    "status": case["expected"],
                }
        elif kind == "evidence-ref-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = case["expected"]
        elif kind == "decision-record-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = case["expected"]
        elif kind == "correction-witness-cases":
            for case in vector["cases"]:
                expected[f"{vid}.{case['id']}"] = case["expected"]
        else:
            raise SystemExit(f"unknown vector kind {kind} in {path}")
    return expected


def read_output(raw_path: str) -> dict[str, object]:
    """Read output.json from a regular file inside the current directory.

    compare.py is owner-side tooling run from the blind snapshot directory. It
    only needs the implementer's output.json, so path arguments that escape the
    current directory (including through symlinks) are rejected.
    """
    root = Path.cwd().resolve()
    path = (root / raw_path).resolve()
    if root != path and root not in path.parents:
        raise SystemExit(f"refusing to read outside {root}: {path}")
    if not path.is_file():
        raise SystemExit(f"not a regular file: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 64
    output = read_output(sys.argv[1])
    results = output.get("results", {})
    expected = expected_results()

    findings: list[str] = []
    for key, want in expected.items():
        if key not in results:
            findings.append(f"MISSING {key}")
            continue
        got = results[key]
        if got != want:
            findings.append(f"MISMATCH {key}: expected {json.dumps(want, ensure_ascii=False)} got {json.dumps(got, ensure_ascii=False)}")
    extras = sorted(set(results) - set(expected))
    for key in extras:
        findings.append(f"UNEXPECTED {key}")

    for finding in findings:
        print(finding)
    print(f"matched {len(expected) - len([f for f in findings if not f.startswith('UNEXPECTED')])}/{len(expected)}")
    if findings:
        print(f"FAIL: {len(findings)} finding(s)")
        return 1
    print("PASS: blind implementation matches every expected value")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
