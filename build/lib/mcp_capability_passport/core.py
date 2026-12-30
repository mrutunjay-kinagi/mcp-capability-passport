"""Core passport building, classification, hashing and diffing.

Stdlib only. A passport is a snapshot of what an MCP server says it can do:
tool names, descriptions, input schemas and annotations, hashed so that any
later change is detectable. It is evidence about declared capability, not a
safety proof. A server can lie in its descriptions.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone

SCHEMA_VERSION = "0.2"
CLASSES = ("read", "write", "destructive", "external", "unknown")
EFFECTS = ("read", "write", "destructive", "unknown")
REACHES = ("local", "external", "unknown")

# --------------------------------------------------------------------------
# Canonical JSON and hashing
# --------------------------------------------------------------------------


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def tool_hash(tool: dict) -> str:
    payload = {
        "name": tool.get("name", ""),
        "description": tool.get("description", "") or "",
        "input_schema": tool.get("inputSchema") or tool.get("input_schema") or {},
        "annotations": tool.get("annotations") or {},
    }
    return sha256_hex(canonical_json(payload))


# --------------------------------------------------------------------------
# Command redaction
# --------------------------------------------------------------------------

_SECRET_WORD = re.compile(r"(key|token|secret|password|passwd|auth|credential|private)", re.I)
_LONG_SECRET = re.compile(r"^[A-Za-z0-9_\-]{32,}$")
_URL_CRED = re.compile(r"://[^/@\s]+@")


def redact_arg(arg: str) -> str:
    home = os.path.expanduser("~")
    if home and arg.startswith(home):
        arg = "~" + arg[len(home):]
    if "=" in arg:
        name, _, value = arg.partition("=")
        if _SECRET_WORD.search(name):
            return name + "=<redacted>"
        return name + "=" + redact_arg(value)
    if _URL_CRED.search(arg):
        return _URL_CRED.sub("://<redacted>@", arg)
    if _LONG_SECRET.match(arg) and any(c.isdigit() for c in arg):
        return "<redacted>"
    return arg


def redact_command(command: list[str]) -> list[str]:
    out = []
    redact_next = False
    for arg in command:
        if redact_next:
            out.append("<redacted>")
            redact_next = False
            continue
        if arg.startswith("-") and _SECRET_WORD.search(arg) and "=" not in arg:
            out.append(arg)
            redact_next = True
            continue
        out.append(redact_arg(arg))
    return out


# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------

DESTRUCTIVE_WORDS = {
    "delete", "remove", "drop", "destroy", "truncate", "purge", "wipe",
    "erase", "kill", "overwrite", "unlink", "rmdir", "clear",
}
EXTERNAL_WORDS = {
    "fetch", "download", "upload", "webhook", "browse", "crawl", "scrape",
    "email", "sms", "publish", "tweet", "notify",
}
WRITE_WORDS = {
    "create", "update", "edit", "write", "insert", "add", "set", "move",
    "rename", "copy", "commit", "push", "merge", "checkout", "execute",
    "run", "eval", "exec", "append", "save", "store", "put", "patch",
    "mkdir", "touch", "chmod", "install", "deploy", "start", "stop",
    "restart", "apply", "send", "post", "submit", "register", "index",
    "load", "import", "sync", "build", "generate", "comment", "format",
    "focus", "deactivate", "remember", "shutdown", "setup", "accept",
    "cancel", "claim", "dispute", "fund", "reply", "login", "follow",
    "like", "uncomment", "consolidate", "retain", "export", "pet",
    "reroll", "collect",
}
READ_WORDS = {
    "get", "list", "read", "search", "query", "view", "show", "describe",
    "stat", "check", "find", "count", "inspect", "info", "status", "diff",
    "log", "grep", "lookup", "retrieve", "open", "head", "tail", "exists",
    "validate", "verify", "calculate", "convert", "time", "date", "think",
    "reason", "plan", "analyze", "analyse", "summarize", "summarise",
    "audit", "benchmark", "compare", "detect", "draft", "explain",
    "inventory", "map", "measure", "prioritize", "prioritise", "rank",
    "recommend", "review", "score", "test", "track", "interpret",
    "scope", "divide", "multiply", "subtract", "assess", "recall",
    "estimate", "preview", "quote", "filter", "resolve", "reference",
    "context", "impact", "path", "report", "balances", "value",
    "usage", "heat", "profile", "safety", "photos", "verdict",
}


def _stem(token: str) -> str:
    for suffix in ("ing", "es", "s"):
        if token.endswith(suffix) and len(token) > len(suffix) + 2:
            return token[: -len(suffix)]
    return token


def _in(token: str, words: set) -> bool:
    return token in words or _stem(token) in words or _stem(token) + "e" in words


def _tokens(text: str) -> list[str]:
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text or "")
    return [t for t in re.split(r"[^A-Za-z0-9]+", text.lower()) if t]


# Words that imply reaching outside the local environment, mapped to the
# effect they usually carry. Fetching is a read that reaches out; sending
# is a write that reaches out. Schema v0.1 forced one label and lost this.
EXTERNAL_EFFECT_WORDS = {
    "fetch": "read", "download": "read", "browse": "read", "crawl": "read",
    "scrape": "read", "upload": "write", "webhook": "write",
    "email": "write", "sms": "write", "publish": "write", "tweet": "write",
    "notify": "write",
}

# Name tokens that indicate a third-party service or network surface.
# Found in the 100-server scan: SaaS-prefixed tools (clickup_*, slack_*)
# classified as local read/write when they act on a remote workspace.
EXTERNAL_NAME_TOKENS = {
    "clickup", "slack", "teams", "web", "online", "wallet", "news",
    "proxy", "social", "feed", "marketplace", "chat",
}
EXTERNAL_DESC_PHRASES = (
    "https://", "http://", "web search", "public feed", "on-chain",
    "marketplace", "headlines", "live quotes", "market data",
)


def _external_cue(name_tokens: list[str], desc: str) -> str | None:
    hit = [t for t in name_tokens if t in EXTERNAL_NAME_TOKENS]
    if hit:
        return f"tool name contains '{hit[0]}'"
    lower = desc.lower()
    for phrase in EXTERNAL_DESC_PHRASES:
        if phrase in lower:
            return f"description mentions '{phrase}'"
    return None


def _heuristic_effect(name: str, desc: str) -> tuple[str, str, list[str]]:
    """Effect axis only: read, write, destructive or unknown."""
    name_tokens = _tokens(name)
    lead = name_tokens[0] if name_tokens else ""
    for words, cls in (
        (DESTRUCTIVE_WORDS, "destructive"),
        (WRITE_WORDS, "write"),
        (READ_WORDS, "read"),
    ):
        if _in(lead, words):
            return cls, "medium", [f"tool name starts with '{lead}'"]
    if lead in EXTERNAL_EFFECT_WORDS or _stem(lead) in EXTERNAL_EFFECT_WORDS:
        effect = EXTERNAL_EFFECT_WORDS.get(lead) or EXTERNAL_EFFECT_WORDS[_stem(lead)]
        return effect, "medium", [f"tool name starts with '{lead}'"]
    # "uncomment" is an edit, not a deletion, despite the remove-like stem.
    if "uncomment" in name_tokens:
        return "write", "low", ["tool name contains 'uncomment'"]
    hit = [t for t in name_tokens if _in(t, DESTRUCTIVE_WORDS)]
    if hit:
        return "destructive", "low", [f"tool name contains '{hit[0]}'"]
    # Multiplex tools that enumerate sub-operations including deletes.
    if re.search(r"\bdelete[_ ]", desc.lower()) and "," in desc:
        return "destructive", "low", ["description enumerates operations including delete"]
    hit_write = [t for t in name_tokens if _in(t, WRITE_WORDS)]
    hit_read = [t for t in name_tokens if _in(t, READ_WORDS)]
    hit_ext = [t for t in name_tokens if t in EXTERNAL_EFFECT_WORDS]
    if hit_write:
        # Verb later in the name usually carries the action
        # (vynly_post_image, graph_remember, memory_retain).
        return "write", "low", [f"tool name contains '{hit_write[0]}'"]
    if hit_read:
        return "read", "low", [f"tool name contains '{hit_read[0]}'"]
    if hit_ext:
        return EXTERNAL_EFFECT_WORDS[hit_ext[0]], "low", [f"tool name contains '{hit_ext[0]}'"]
    first = re.split(r"[.\n]", desc.strip())[0] if desc.strip() else ""
    desc_tokens = _tokens(first)
    if desc_tokens:
        lead_desc = desc_tokens[0]
        for words, cls in (
            (DESTRUCTIVE_WORDS, "destructive"),
            (WRITE_WORDS, "write"),
            (READ_WORDS, "read"),
        ):
            if _in(lead_desc, words):
                return cls, "low", [f"description starts with '{lead_desc}'"]
        if lead_desc in EXTERNAL_EFFECT_WORDS:
            return EXTERNAL_EFFECT_WORDS[lead_desc], "low", [f"description starts with '{lead_desc}'"]
    return "unknown", "low", ["no annotation and no reliable name or description signal"]


def _heuristic_reach(name: str, desc: str) -> tuple[str, str, list[str]]:
    """Reach axis only: local, external or unknown."""
    name_tokens = _tokens(name)
    lead = name_tokens[0] if name_tokens else ""
    if lead in EXTERNAL_WORDS or _stem(lead) in EXTERNAL_WORDS:
        return "external", "medium", [f"tool name starts with '{lead}'"]
    hit = [t for t in name_tokens if _in(t, EXTERNAL_WORDS)]
    if hit:
        return "external", "low", [f"tool name contains '{hit[0]}'"]
    cue = _external_cue(name_tokens, desc)
    if cue:
        return "external", "low", [cue]
    first = re.split(r"[.\n]", desc.strip())[0] if desc.strip() else ""
    desc_tokens = _tokens(first)
    if desc_tokens and desc_tokens[0] in EXTERNAL_WORDS:
        return "external", "low", [f"description starts with '{desc_tokens[0]}'"]
    return "local", "low", ["no external cue in name or description"]


def classify_axes(tool: dict, transport: str | None = None) -> dict:
    """Classify a tool on two axes (schema v0.2).

    effect: read, write, destructive or unknown (does it mutate state?)
    reach: local, external or unknown (does it leave the local environment?)

    Annotations win over heuristics on each axis independently. A tool can
    be read + external (list_github_issues) or destructive + local
    (delete_file). Unknown stays honest.
    """
    name = tool.get("name", "")
    desc = tool.get("description", "") or ""
    ann = tool.get("annotations") or {}
    read_only = ann.get("readOnlyHint")
    destructive = ann.get("destructiveHint")
    open_world = ann.get("openWorldHint")

    # Effect axis.
    if destructive is True and read_only is not True:
        effect, effect_conf = "destructive", "high"
        effect_reasons = ["annotation destructiveHint=true"]
    elif read_only is True:
        effect, effect_conf = "read", "high"
        effect_reasons = ["annotation readOnlyHint=true"]
    elif read_only is False:
        # Annotated as mutating, but not said how badly. Heuristics may
        # escalate to destructive; otherwise plain write.
        h_effect, _, h_reasons = _heuristic_effect(name, desc)
        if h_effect == "destructive":
            effect, effect_conf = "destructive", "medium"
            effect_reasons = ["annotation readOnlyHint=false"] + h_reasons
        else:
            effect, effect_conf = "write", "medium"
            effect_reasons = ["annotation readOnlyHint=false"]
    else:
        effect, effect_conf, effect_reasons = _heuristic_effect(name, desc)

    # Reach axis. A remote HTTP server runs on someone else's machine:
    # arguments and results leave the local environment whatever the
    # annotations claim about the tool's own domain.
    if transport in ("streamable-http", "http", "sse"):
        reach, reach_conf = "external", "high"
        reach_reasons = ["remote HTTP transport: tool runs on a third-party server"]
    elif open_world is True:
        reach, reach_conf = "external", "high"
        reach_reasons = ["annotation openWorldHint=true"]
    elif open_world is False:
        reach, reach_conf = "local", "high"
        reach_reasons = ["annotation openWorldHint=false"]
    else:
        reach, reach_conf, reach_reasons = _heuristic_reach(name, desc)

    return {
        "effect": effect,
        "effect_confidence": effect_conf,
        "effect_reasons": effect_reasons,
        "reach": reach,
        "reach_confidence": reach_conf,
        "reach_reasons": reach_reasons,
    }


def legacy_capability(effect: str, reach: str) -> str:
    """Derived v0.1 headline class, kept for diff and badge compatibility.

    Destructive wins, then external, then the effect itself. This matches
    the v0.1 precedence: destructive open-world was destructive, read-only
    open-world and write open-world were external.
    """
    if effect == "destructive":
        return "destructive"
    if reach == "external":
        return "external"
    return effect


_CONF_RANK = {"low": 0, "medium": 1, "high": 2}


def classify(tool: dict, transport: str | None = None) -> tuple[str, str, list[str]]:
    """Legacy (capability, confidence, reasons) view over the two axes."""
    axes = classify_axes(tool, transport=transport)
    capability = legacy_capability(axes["effect"], axes["reach"])
    if capability == "external":
        confidence = axes["reach_confidence"]
    elif capability == axes["effect"]:
        confidence = axes["effect_confidence"]
    else:
        confidence = min(
            (axes["effect_confidence"], axes["reach_confidence"]),
            key=lambda c: _CONF_RANK[c],
        )
    reasons = (
        [f"effect: {r}" for r in axes["effect_reasons"]]
        + [f"reach: {r}" for r in axes["reach_reasons"]]
    )
    return capability, confidence, reasons


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

# Parameters whose name alone implies an execution surface.
_STRONG_FREE_FORM_PARAMS = {"command", "script", "sql", "shell", "exec", "eval"}
# Ambiguous names: "code" can mean executable code or a measure code
# (ensmcp), "expression" can mean JavaScript or arithmetic. These flag
# only with execution context in the tool name, tool description or
# parameter description. Context rules came from the 100-server scan
# false positives.
_AMBIGUOUS_FREE_FORM_PARAMS = {"code", "expression"}
_EXECUTION_CONTEXT = (
    "execute", "execution", "run ", "running", "eval", "javascript",
    "python", "shell", "script", "arithmetic", "sql", "query language",
    "code to", "source code", "unsafe",
)
_INSTRUCTION_PHRASES = (
    "ignore previous", "ignore all previous", "ignore prior", "you must call",
    "always call this", "do not tell", "system prompt", "secretly",
)


def _is_string_spec(spec) -> bool:
    if not isinstance(spec, dict):
        return False
    if spec.get("type") == "string":
        return True
    for key in ("anyOf", "oneOf"):
        variants = spec.get(key)
        if isinstance(variants, list) and any(
            isinstance(v, dict) and v.get("type") == "string" for v in variants
        ):
            return True
    return False


def _documented_properties(props) -> bool:
    """True when the schema documents typed properties.

    additionalProperties: true alongside documented typed properties is a
    deliberate flexible-schema design (cgraph in the 100-server scan), not
    an arbitrary-input surface. It flags only when there are no documented
    properties to constrain what the caller may send.
    """
    if not isinstance(props, dict) or not props:
        return False
    documented = sum(
        1 for spec in props.values()
        if isinstance(spec, dict) and any(k in spec for k in ("type", "$ref", "anyOf", "oneOf", "enum"))
    )
    return documented >= max(1, len(props) // 2)


def tool_findings(tool: dict, cls: str, effect: str | None = None) -> list[dict]:
    findings = []
    name = tool.get("name", "")
    desc = (tool.get("description") or "").strip()
    ann = tool.get("annotations") or {}
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    effect = effect if effect is not None else cls

    def add(kind: str, detail: str):
        findings.append({"tool": name, "kind": kind, "detail": detail})

    if not desc:
        add("missing_description", "tool has no description for a reviewer or model to judge")
    if not ann:
        add("unannotated", "no MCP annotations; capability class is heuristic only")
    if effect == "destructive" and ann.get("destructiveHint") is not True:
        add("destructive_without_annotation", "classified destructive but destructiveHint is not set")
    if effect == "unknown":
        add("unknown_capability", "could not classify effect from annotations, name or description")
    lower = desc.lower()
    for phrase in _INSTRUCTION_PHRASES:
        if phrase in lower:
            add("suspicious_description", f"description contains instruction-like phrase '{phrase}'")
            break
    props = schema.get("properties") if isinstance(schema, dict) else None
    if (
        isinstance(schema, dict)
        and schema.get("additionalProperties") is True
        and not _documented_properties(props)
    ):
        add(
            "broad_free_form_params",
            "input schema allows arbitrary additional properties with no documented typed properties",
        )
    if isinstance(props, dict):
        for param, spec in props.items():
            if not _is_string_spec(spec):
                continue
            lowered = param.lower()
            if lowered in _STRONG_FREE_FORM_PARAMS:
                add("broad_free_form_params", f"free-form string parameter '{param}'")
            elif lowered in _AMBIGUOUS_FREE_FORM_PARAMS:
                param_desc = ""
                if isinstance(spec, dict):
                    param_desc = str(spec.get("description") or "")
                context = f"{name} {desc} {param_desc}".lower().replace("_", " ")
                if any(cue in context for cue in _EXECUTION_CONTEXT):
                    add(
                        "broad_free_form_params",
                        f"free-form string parameter '{param}' with execution context in name or description",
                    )
    return findings


# --------------------------------------------------------------------------
# Passport assembly
# --------------------------------------------------------------------------


def build_passport(tools: list[dict], server: dict, scan_meta: dict | None = None) -> dict:
    entries = []
    findings: list[dict] = []
    seen: Counter = Counter()
    transport = (server or {}).get("transport")
    for tool in tools:
        axes = classify_axes(tool, transport=transport)
        capability = legacy_capability(axes["effect"], axes["reach"])
        _, confidence, reasons = classify(tool, transport=transport)
        ann = tool.get("annotations") or {}
        entry = {
            "name": tool.get("name", ""),
            "description": tool.get("description", "") or "",
            "input_schema": tool.get("inputSchema") or tool.get("input_schema") or {},
            "annotations": tool.get("annotations") or {},
            "effect": axes["effect"],
            "reach": axes["reach"],
            "effect_confidence": axes["effect_confidence"],
            "reach_confidence": axes["reach_confidence"],
            "effect_reasons": axes["effect_reasons"],
            "reach_reasons": axes["reach_reasons"],
            # Derived v0.1 headline class, kept so existing diffs, badges
            # and dashboards keep working. See docs/schema.md migration.
            "capability": capability,
            "flags": {
                "read_only": ann.get("readOnlyHint"),
                "destructive": ann.get("destructiveHint"),
                "open_world": ann.get("openWorldHint"),
            },
            "confidence": confidence,
            "classification_reasons": reasons,
            "tool_hash": tool_hash(tool),
        }
        entries.append(entry)
        findings.extend(tool_findings(tool, capability, effect=axes["effect"]))
        seen[entry["name"]] += 1
    for name, count in seen.items():
        if count > 1:
            findings.append({
                "tool": name,
                "kind": "duplicate_tool_name",
                "detail": f"tool name appears {count} times in tools/list",
            })
    entries.sort(key=lambda e: e["name"])
    counts = Counter(e["capability"] for e in entries)
    effect_counts = Counter(e["effect"] for e in entries)
    reach_counts = Counter(e["reach"] for e in entries)
    annotated = sum(1 for e in entries if e["annotations"])
    capability_hash = sha256_hex(canonical_json([
        {
            "name": e["name"],
            "tool_hash": e["tool_hash"],
            "effect": e["effect"],
            "reach": e["reach"],
            "capability": e["capability"],
        }
        for e in entries
    ]))
    passport = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "server": server,
        "summary": {
            "tool_count": len(entries),
            "by_effect": {e: effect_counts.get(e, 0) for e in EFFECTS},
            "by_reach": {r: reach_counts.get(r, 0) for r in REACHES},
            "by_capability": {cls: counts.get(cls, 0) for cls in CLASSES},
            "annotated_tools": annotated,
            "annotation_coverage": round(annotated / len(entries), 4) if entries else 0.0,
            "open_world_tools": sum(1 for e in entries if e["flags"]["open_world"] is True),
            "destructive_tools": sum(1 for e in entries if e["flags"]["destructive"] is True),
        },
        "capability_hash": capability_hash,
        "tools": entries,
        "findings": findings,
    }
    if scan_meta:
        passport["scan"] = scan_meta
    return passport


def extract_tools(payload) -> tuple[list[dict], dict]:
    """Accept common tools/list payload shapes. Returns (tools, server hints)."""
    server: dict = {}
    if isinstance(payload, list):
        return payload, server
    if not isinstance(payload, dict):
        raise ValueError("tools payload must be a JSON object or list")
    if isinstance(payload.get("server"), dict):
        server = dict(payload["server"])
    if isinstance(payload.get("tools"), list):
        return payload["tools"], server
    result = payload.get("result")
    if isinstance(result, dict) and isinstance(result.get("tools"), list):
        return result["tools"], server
    raise ValueError("could not find a tools list in the payload")


# --------------------------------------------------------------------------
# Diff
# --------------------------------------------------------------------------

_EFFECT_SEVERITY = {"read": 0, "unknown": 1, "write": 2, "destructive": 3}
_REACH_SEVERITY = {"local": 0, "unknown": 1, "external": 2}
# Kept for any external importers of the v0.1 severity table.
_SEVERITY = {"read": 0, "unknown": 1, "write": 2, "external": 3, "destructive": 4}

# How a v0.1 headline class maps onto the v0.2 axes when diffing an old
# approved passport against a fresh v0.2 scan. "external" carried no
# mutation information, so its effect is honestly unknown.
_V01_AXES = {
    "read": ("read", "local"),
    "write": ("write", "local"),
    "destructive": ("destructive", "local"),
    "external": ("unknown", "external"),
    "unknown": ("unknown", "unknown"),
}


def _entry_axes(entry: dict) -> tuple[str, str, bool]:
    """(effect, reach, has_axes). has_axes is False for v0.1 entries."""
    if entry.get("effect") and entry.get("reach"):
        return entry["effect"], entry["reach"], True
    effect, reach = _V01_AXES.get(entry.get("capability"), ("unknown", "unknown"))
    return effect, reach, False


def diff_passports(old: dict, new: dict) -> dict:
    old_tools = {t["name"]: t for t in old.get("tools", [])}
    new_tools = {t["name"]: t for t in new.get("tools", [])}
    added = sorted(set(new_tools) - set(old_tools))
    removed = sorted(set(old_tools) - set(new_tools))
    changed = []
    for name in sorted(set(old_tools) & set(new_tools)):
        o, n = old_tools[name], new_tools[name]
        o_effect, o_reach, o_axes = _entry_axes(o)
        n_effect, n_reach, n_axes = _entry_axes(n)
        hash_changed = o.get("tool_hash") != n.get("tool_hash")
        capability_changed = o.get("capability") != n.get("capability")
        # Axis comparison only counts when both sides recorded axes, so
        # migrating an approved v0.1 passport to v0.2 does not flag every
        # external tool as changed. Hash and legacy class still compare.
        axes_changed = o_axes and n_axes and (o_effect, o_reach) != (n_effect, n_reach)
        if hash_changed or capability_changed or axes_changed:
            effect_escalated = (
                _EFFECT_SEVERITY.get(n_effect, 1) > _EFFECT_SEVERITY.get(o_effect, 1)
            )
            reach_escalated = (
                _REACH_SEVERITY.get(n_reach, 1) > _REACH_SEVERITY.get(o_reach, 1)
            )
            changed.append({
                "name": name,
                "old_capability": o.get("capability"),
                "new_capability": n.get("capability"),
                "old_effect": o_effect,
                "new_effect": n_effect,
                "old_reach": o_reach,
                "new_reach": n_reach,
                "effect_escalated": effect_escalated,
                "reach_escalated": reach_escalated,
                "escalated": effect_escalated or reach_escalated,
            })
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "has_changes": bool(added or removed or changed),
    }


def format_diff(diff: dict, old_label: str, new_label: str) -> str:
    lines = [f"Passport diff: {old_label} -> {new_label}"]
    if not diff["has_changes"]:
        lines.append("No capability changes. Tool set, descriptions, schemas and classes are identical.")
        return "\n".join(lines)
    for name in diff["added"]:
        lines.append(f"ADDED    {name}")
    for name in diff["removed"]:
        lines.append(f"REMOVED  {name}")
    for change in diff["changed"]:
        flags = []
        if change.get("effect_escalated"):
            flags.append("EFFECT ESCALATION")
        if change.get("reach_escalated"):
            flags.append("REACH ESCALATION")
        flag = ("  " + " + ".join(flags)) if flags else ""
        lines.append(
            f"CHANGED  {change['name']}  "
            f"{change['old_effect']}/{change['old_reach']} -> "
            f"{change['new_effect']}/{change['new_reach']}{flag}"
        )
    return "\n".join(lines)


def summary_markdown(passport: dict) -> str:
    """Job-summary table for CI. Counts and coverage, never a score."""
    summary = passport.get("summary") or {}
    server = passport.get("server") or {}
    by_effect = summary.get("by_effect") or {}
    by_reach = summary.get("by_reach") or {}
    if not by_effect:
        # v0.1 passport: derive what we can from the legacy counts.
        legacy = summary.get("by_capability") or {}
        by_effect = {k: legacy.get(k, 0) for k in EFFECTS}
        by_reach = {"local": 0, "external": legacy.get("external", 0), "unknown": 0}
    coverage = summary.get("annotation_coverage")
    if coverage is None and summary.get("tool_count"):
        coverage = summary.get("annotated_tools", 0) / summary["tool_count"]
    lines = [
        f"## MCP capability passport: {server.get('name', 'unknown')}",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Tools | {summary.get('tool_count', 0)} |",
        f"| Effect read/write/destructive/unknown | "
        f"{by_effect.get('read', 0)}/{by_effect.get('write', 0)}/"
        f"{by_effect.get('destructive', 0)}/{by_effect.get('unknown', 0)} |",
        f"| Reach local/external/unknown | "
        f"{by_reach.get('local', 0)}/{by_reach.get('external', 0)}/{by_reach.get('unknown', 0)} |",
        f"| Annotated tools | {summary.get('annotated_tools', 0)}"
        + (f" ({coverage:.0%})" if coverage is not None else "") + " |",
        f"| Findings | {len(passport.get('findings') or [])} |",
        f"| Capability hash | `{(passport.get('capability_hash') or '')[:12]}` |",
        "",
        "Counts describe declared capability. This is evidence for review, not a safety score.",
    ]
    return "\n".join(lines) + "\n"
