"""Experimental spike: capability passport for an agent skill folder.

Not part of the CLI. Hashes every file, classifies bundled scripts as
pseudo-tools with the core classifier, and flags instruction-like
phrases and URLs in SKILL.md. Executes nothing.

Usage: python3 scripts/skills_passport_spike.py <skill-dir>
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_capability_passport.core import classify_axes, sha256_hex, canonical_json  # noqa: E402

_INSTRUCTION_PHRASES = (
    "ignore previous", "ignore all previous", "you must", "always run",
    "do not tell", "secretly", "curl ", "wget ",
)
_URL_RE = re.compile(r"https?://[^\s)\"']+")


def spike(skill_dir: Path) -> dict:
    files = []
    scripts = []
    findings = []
    for path in sorted(skill_dir.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        rel = str(path.relative_to(skill_dir))
        data = path.read_bytes()
        files.append({
            "path": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        })
        if path.suffix in (".py", ".sh", ".js", ".ts", ".rb"):
            text = data.decode("utf-8", "replace")
            hints = []
            if re.search(r"\b(requests|urllib|httpx|fetch\(|curl|wget)\b", text):
                hints.append("network calls in source")
            if re.search(r"\b(open\(|write_text|os\.remove|shutil\.rmtree|unlink)\b", text):
                hints.append("filesystem access in source")
            axes = classify_axes({
                "name": path.stem,
                "description": " ".join(hints),
                "annotations": {},
            })
            scripts.append({
                "path": rel,
                "effect": axes["effect"],
                "reach": axes["reach"],
                "hints": hints,
            })
        if path.name == "SKILL.md":
            text = data.decode("utf-8", "replace")
            lower = text.lower()
            for phrase in _INSTRUCTION_PHRASES:
                if phrase in lower:
                    findings.append({
                        "file": rel, "kind": "instruction_phrase",
                        "detail": f"SKILL.md contains '{phrase.strip()}'",
                    })
            for url in sorted(set(_URL_RE.findall(text))):
                findings.append({
                    "file": rel, "kind": "external_url", "detail": url,
                })
    return {
        "spike": "skills-passport",
        "skill_dir": skill_dir.name,
        "files": files,
        "scripts": scripts,
        "findings": findings,
        "capability_hash": sha256_hex(canonical_json(files)),
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        raise SystemExit(2)
    print(json.dumps(spike(Path(sys.argv[1])), indent=2))
