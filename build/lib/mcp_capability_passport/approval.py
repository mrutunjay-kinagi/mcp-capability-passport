"""Approval records and annotation suggestions.

An approved passport is a passport plus an `approval` block: who
approved it, when, until when, and for what scope, bound to the
capability hash that was approved. It is a review record, not a
signature; see docs/signing.md for why signing is deferred.

Annotation suggestions turn a passport back into a patch a maintainer
can apply: suggested MCP hints per tool, with confidence and reasons.
This is the distribution loop for silent servers: scan, suggest, one PR.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

from .core import classify_axes


def approve_passport(
    passport: dict,
    approver: str,
    scope: str = "",
    expires_days: int = 90,
    now: datetime | None = None,
) -> dict:
    approved = copy.deepcopy(passport)
    now = now or datetime.now(timezone.utc)
    approved["approval"] = {
        "approver": approver,
        "approved_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (now + timedelta(days=expires_days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope": scope,
        "capability_hash": passport.get("capability_hash"),
        "schema_version": passport.get("schema_version"),
        "server": (passport.get("server") or {}).get("name"),
    }
    return approved


def approval_status(passport: dict, now: datetime | None = None) -> dict | None:
    """None if no approval block, else {approver, expires_at, expired, hash_matches}."""
    approval = passport.get("approval")
    if not isinstance(approval, dict):
        return None
    now = now or datetime.now(timezone.utc)
    expired = None
    expires_at = approval.get("expires_at")
    if expires_at:
        try:
            expiry = datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc
            )
            expired = now > expiry
        except ValueError:
            expired = None
    return {
        "approver": approval.get("approver"),
        "approved_at": approval.get("approved_at"),
        "expires_at": expires_at,
        "scope": approval.get("scope", ""),
        "expired": expired,
        "hash_matches": approval.get("capability_hash") == passport.get("capability_hash"),
    }


def suggest_annotations(passport: dict) -> dict:
    """Patch-ready suggested MCP annotations per tool.

    Returns {tool_name: {annotations, confidence, reasons, already_annotated}}.
    Unknown effect or reach yields no hint for that axis rather than a guess.
    """
    suggestions: dict[str, dict] = {}
    transport = (passport.get("server") or {}).get("transport")
    for entry in passport.get("tools", []):
        if entry.get("effect") and entry.get("reach"):
            effect, reach = entry["effect"], entry["reach"]
            effect_conf = entry.get("effect_confidence", "low")
            reach_conf = entry.get("reach_confidence", "low")
            reasons = (entry.get("effect_reasons") or []) + (entry.get("reach_reasons") or [])
        else:
            axes = classify_axes(
                {
                    "name": entry.get("name", ""),
                    "description": entry.get("description", ""),
                    "annotations": entry.get("annotations") or {},
                },
                transport=transport,
            )
            effect, reach = axes["effect"], axes["reach"]
            effect_conf, reach_conf = axes["effect_confidence"], axes["reach_confidence"]
            reasons = axes["effect_reasons"] + axes["reach_reasons"]

        annotations: dict[str, bool] = {}
        if effect == "read":
            annotations["readOnlyHint"] = True
            annotations["destructiveHint"] = False
        elif effect == "write":
            annotations["readOnlyHint"] = False
            annotations["destructiveHint"] = False
        elif effect == "destructive":
            annotations["readOnlyHint"] = False
            annotations["destructiveHint"] = True
        if reach == "external":
            annotations["openWorldHint"] = True
        elif reach == "local":
            annotations["openWorldHint"] = False

        rank = {"low": 0, "medium": 1, "high": 2}
        confidence = min((effect_conf, reach_conf), key=lambda c: rank.get(c, 0))
        suggestions[entry.get("name", "")] = {
            "annotations": annotations,
            "effect": effect,
            "reach": reach,
            "confidence": confidence,
            "reasons": reasons,
            "already_annotated": bool(entry.get("annotations")),
        }
    return suggestions
