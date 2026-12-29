#!/usr/bin/env python3
"""Aggregate scan-100 results and emit review samples. Stdlib only."""

import collections
import json
import random
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN = ROOT / "reports" / "scans-100"


def load_passports(directory):
    out = {}
    for path in sorted(Path(directory).glob("*.agent-passport.json")):
        p = json.loads(path.read_text())
        out[p["server"].get("registry_name", path.name)] = p
    return out


def summarize(results, passports):
    scanned = [r for r in results if r["status"] == "scanned"]
    failed = [r for r in results if r["status"] != "scanned"]
    tools = [t for p in passports.values() for t in p["tools"]]
    by_stratum = {}
    for stratum in sorted({r["stratum"] for r in results}):
        rs = [r for r in results if r["stratum"] == stratum]
        ps = [passports[r["registry_name"]] for r in rs if r["registry_name"] in passports]
        ts = [t for p in ps for t in p["tools"]]
        by_stratum[stratum] = {
            "attempted": len(rs),
            "scanned": sum(1 for r in rs if r["status"] == "scanned"),
            "tools": len(ts),
            "annotated": sum(1 for t in ts if t["annotations"]),
            "unknown": sum(1 for t in ts if t["capability"] == "unknown"),
            "by_capability": dict(collections.Counter(t["capability"] for t in ts)),
        }
    findings = collections.Counter(
        f["kind"] for p in passports.values() for f in p["findings"]
    )
    return {
        "attempted": len(results),
        "scanned": len(scanned),
        "failed": len(failed),
        "failure_categories": dict(collections.Counter(r.get("failure_category") for r in failed)),
        "failures_by_type": dict(collections.Counter(r["registry_type"] for r in failed)),
        "scanned_by_type": dict(collections.Counter(r["registry_type"] for r in scanned)),
        "tools": len(tools),
        "annotated_tools": sum(1 for t in tools if t["annotations"]),
        "by_capability": dict(collections.Counter(t["capability"] for t in tools)),
        "by_confidence": dict(collections.Counter(t["confidence"] for t in tools)),
        "findings": dict(findings),
        "servers_with_findings": sum(1 for p in passports.values() if p["findings"]),
        "zero_tool_servers": [r["registry_name"] for r in scanned if r["tool_count"] == 0],
        "tool_count_median": statistics.median([r["tool_count"] for r in scanned]) if scanned else None,
        "tool_count_max": max([r["tool_count"] for r in scanned], default=None),
        "duration_median_s": statistics.median([r["duration_s"] for r in results]) if results else None,
        "by_stratum": by_stratum,
        "unannotated_destructive_or_external_servers": sorted(
            name for name, p in passports.items()
            if any(t["capability"] in ("destructive", "external") and not t["annotations"]
                   for t in p["tools"])
        ),
        "suspicious_description_examples": [
            {"server": name, "tool": f["tool"], "detail": f["detail"]}
            for name, p in sorted(passports.items()) for f in p["findings"]
            if f["kind"] == "suspicious_description"
        ],
    }


def review_sample(passports, seed=20261230, target=160):
    """All unknown/low-confidence tools plus a stratified random fill."""
    rows = []
    for name, p in sorted(passports.items()):
        for t in p["tools"]:
            rows.append({
                "server": name, "tool": t["name"],
                "description": (t["description"] or "")[:300],
                "capability": t["capability"], "confidence": t["confidence"],
                "annotated": bool(t["annotations"]),
                "annotations": t["annotations"],
                "reasons": t["classification_reasons"],
            })
    priority = [r for r in rows if r["capability"] == "unknown" or r["confidence"] == "low"]
    rest = [r for r in rows if r not in priority]
    rng = random.Random(seed)
    rng.shuffle(rest)
    # Stratify fill by capability roughly evenly.
    fill, by_cap = [], collections.defaultdict(list)
    for r in rest:
        by_cap[r["capability"]].append(r)
    while len(priority) + len(fill) < target and any(by_cap.values()):
        for cap in ("read", "write", "destructive", "external", "unknown"):
            if by_cap[cap] and len(priority) + len(fill) < target:
                fill.append(by_cap[cap].pop())
    return priority + fill


if __name__ == "__main__":
    import sys
    directory = sys.argv[1] if len(sys.argv) > 1 else str(SCAN)
    results = [json.loads(l) for l in (SCAN / "results.jsonl").read_text().splitlines() if l.strip()]
    passports = load_passports(directory)
    print(json.dumps(summarize(results, passports), indent=2))
    sample = review_sample(passports)
    (SCAN / "review-sample.json").write_text(json.dumps(sample, indent=2) + "\n")
    print(f"review sample: {len(sample)} tools", file=sys.stderr)
