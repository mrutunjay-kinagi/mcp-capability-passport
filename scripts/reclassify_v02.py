"""Rebuild saved v0.1 passports under schema v0.2 from their tool payloads.

Reads reports/scans-100-v01/*.agent-passport.json (the v0.1 originals),
rebuilds each passport with the v0.2 classifier and findings rules, and
writes reports/scans-100/*.agent-passport.json. Also regenerates the
ragsearch example. Prints before/after counts for the report.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_capability_passport.core import build_passport  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def rebuild(old: dict) -> dict:
    tools = [
        {
            "name": t["name"],
            "description": t.get("description", ""),
            "inputSchema": t.get("input_schema") or {},
            "annotations": t.get("annotations") or {},
        }
        for t in old.get("tools", [])
    ]
    new = build_passport(tools, old.get("server") or {})
    # Preserve the original generation time; this is a reclassification of
    # a recorded scan, not a fresh scan.
    new["generated_at"] = old.get("generated_at", new["generated_at"])
    new["reclassified_from_schema"] = old.get("schema_version", "0.1")
    return new


def main() -> int:
    src_dir = ROOT / "reports" / "scans-100-v01"
    dst_dir = ROOT / "reports" / "scans-100"
    before_cap: Counter = Counter()
    after_cap: Counter = Counter()
    after_effect: Counter = Counter()
    after_reach: Counter = Counter()
    before_findings: Counter = Counter()
    after_findings: Counter = Counter()
    changed_legacy = 0
    total_tools = 0
    files = sorted(src_dir.glob("*.agent-passport.json"))
    for path in files:
        old = json.loads(path.read_text())
        new = rebuild(old)
        (dst_dir / path.name).write_text(json.dumps(new, indent=2) + "\n")
        old_by_name = {t["name"]: t for t in old["tools"]}
        for entry in new["tools"]:
            total_tools += 1
            before_cap[old_by_name[entry["name"]]["capability"]] += 1
            after_cap[entry["capability"]] += 1
            after_effect[entry["effect"]] += 1
            after_reach[entry["reach"]] += 1
            if old_by_name[entry["name"]]["capability"] != entry["capability"]:
                changed_legacy += 1
        before_findings.update(f["kind"] for f in old.get("findings", []))
        after_findings.update(f["kind"] for f in new.get("findings", []))

    rag_old_path = ROOT / "examples" / "ragsearch.agent-passport.json"
    rag_old = json.loads(rag_old_path.read_text())
    if rag_old.get("schema_version") == "0.1":
        rag_new = rebuild(rag_old)
        rag_old_path.write_text(json.dumps(rag_new, indent=2) + "\n")
    else:
        rag_new = rag_old

    print(f"passports reclassified: {len(files)}")
    print(f"tools: {total_tools}")
    print(f"legacy capability before: {dict(before_cap)}")
    print(f"legacy capability after:  {dict(after_cap)}")
    print(f"tools whose legacy class changed: {changed_legacy}")
    print(f"effect after: {dict(after_effect)}")
    print(f"reach after:  {dict(after_reach)}")
    print(f"findings before: {dict(before_findings)} total {sum(before_findings.values())}")
    print(f"findings after:  {dict(after_findings)} total {sum(after_findings.values())}")
    print(f"ragsearch summary: {rag_new['summary']}")
    print(f"ragsearch findings: {len(rag_new['findings'])}")
    print(f"ragsearch capability_hash: {rag_new['capability_hash']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
