"""Policy profiles: turn a passport into an approval gate.

A policy is a small JSON-shaped dict. Built-in profiles cover the common
approval questions; a custom policy file can deny effects, reaches,
effect+reach combinations or named tools, and can require annotations.

Unknown effect is treated conservatively where it matters: a tool whose
effect cannot be determined cannot prove it is read-only, so strict
profiles flag it instead of waving it through.
"""

from __future__ import annotations

import json

BUILTIN_POLICIES: dict[str, dict] = {
    "read-only-local": {
        "name": "read-only-local",
        "description": "Every tool must read, and must stay local.",
        "allow_effects": ["read"],
        "allow_reach": ["local"],
    },
    "no-destructive": {
        "name": "no-destructive",
        "description": "No tool may delete, overwrite or irreversibly change state.",
        "deny_effects": ["destructive"],
    },
    "no-external-write": {
        "name": "no-external-write",
        "description": "Tools may read from outside, but may not write or destroy outside.",
        "deny_combinations": [
            {"effect": "write", "reach": "external"},
            {"effect": "destructive", "reach": "external"},
            {"effect": "unknown", "reach": "external"},
        ],
    },
    "annotated-only": {
        "name": "annotated-only",
        "description": "Every tool must carry MCP annotations; no heuristic-only approvals.",
        "require_annotations": True,
    },
}


def load_policy(name_or_path: str) -> dict:
    if name_or_path in BUILTIN_POLICIES:
        return dict(BUILTIN_POLICIES[name_or_path])
    with open(name_or_path, encoding="utf-8") as fh:
        policy = json.load(fh)
    if not isinstance(policy, dict):
        raise ValueError("policy file must contain a JSON object")
    policy.setdefault("name", name_or_path)
    return policy


def _entry_axes(entry: dict) -> tuple[str, str]:
    if entry.get("effect") and entry.get("reach"):
        return entry["effect"], entry["reach"]
    legacy = {
        "read": ("read", "local"),
        "write": ("write", "local"),
        "destructive": ("destructive", "local"),
        "external": ("unknown", "external"),
        "unknown": ("unknown", "unknown"),
    }
    return legacy.get(entry.get("capability"), ("unknown", "unknown"))


def check_passport(passport: dict, policy: dict) -> dict:
    """Return {policy, violations, warnings, ok} for a passport."""
    violations: list[dict] = []
    warnings: list[dict] = []
    allow_tools = set(policy.get("allow_tools") or [])
    deny_tools = set(policy.get("deny_tools") or [])

    for entry in passport.get("tools", []):
        name = entry.get("name", "")
        effect, reach = _entry_axes(entry)

        def violate(reason: str):
            violations.append({"tool": name, "effect": effect, "reach": reach, "reason": reason})

        if name in allow_tools:
            continue
        if name in deny_tools:
            violate("tool is on the policy deny list")
            continue
        if policy.get("allow_effects") is not None and effect not in policy["allow_effects"]:
            violate(f"effect '{effect}' is not allowed by this policy")
        if policy.get("allow_reach") is not None and reach not in policy["allow_reach"]:
            violate(f"reach '{reach}' is not allowed by this policy")
        if effect in (policy.get("deny_effects") or []):
            violate(f"effect '{effect}' is denied by this policy")
        if reach in (policy.get("deny_reach") or []):
            violate(f"reach '{reach}' is denied by this policy")
        for combo in policy.get("deny_combinations") or []:
            if effect == combo.get("effect") and reach == combo.get("reach"):
                violate(f"combination {effect}+{reach} is denied by this policy")
        if policy.get("require_annotations") and not entry.get("annotations"):
            violate("tool has no MCP annotations")
        if effect == "unknown" and not any(v["tool"] == name for v in violations):
            warnings.append({
                "tool": name, "effect": effect, "reach": reach,
                "reason": "effect could not be determined; review manually",
            })

    return {
        "policy": policy.get("name", "custom"),
        "description": policy.get("description", ""),
        "violations": violations,
        "warnings": warnings,
        "ok": not violations,
    }


def format_check(result: dict, passport_label: str) -> str:
    lines = [f"Policy check: {passport_label} against '{result['policy']}'"]
    if result.get("description"):
        lines.append(result["description"])
    for violation in result["violations"]:
        lines.append(
            f"VIOLATION  {violation['tool']}  "
            f"{violation['effect']}/{violation['reach']}  {violation['reason']}"
        )
    for warning in result["warnings"]:
        lines.append(
            f"WARNING    {warning['tool']}  "
            f"{warning['effect']}/{warning['reach']}  {warning['reason']}"
        )
    if result["ok"]:
        lines.append("PASS: no policy violations.")
    else:
        lines.append(f"FAIL: {len(result['violations'])} policy violation(s).")
    return "\n".join(lines)
