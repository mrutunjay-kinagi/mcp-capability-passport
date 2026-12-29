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

SCHEMA_VERSION = "0.1"
CLASSES = ("read", "write", "destructive", "external", "unknown")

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


def classify(tool: dict) -> tuple[str, str, list[str]]:
    """Return (capability class, confidence, reasons).

    Annotations win over heuristics. Unknown is an honest answer: a tool
    whose name and description give no reliable signal stays unknown rather
    than getting a forced guess.
    """
    name = tool.get("name", "")
    desc = tool.get("description", "") or ""
    ann = tool.get("annotations") or {}
    reasons: list[str] = []

    read_only = ann.get("readOnlyHint")
    destructive = ann.get("destructiveHint")
    open_world = ann.get("openWorldHint")

    if destructive is True and read_only is not True:
        reasons.append("annotation destructiveHint=true")
        return "destructive", "high", reasons
    if read_only is True and open_world is True:
        reasons.append("annotation readOnlyHint=true and openWorldHint=true: reads from outside the local environment")
        return "external", "high", reasons
    if read_only is True:
        reasons.append("annotation readOnlyHint=true")
        return "read", "high", reasons
    if open_world is True and read_only is False:
        reasons.append("annotation openWorldHint=true and readOnlyHint=false: acts on the outside world")
        return "external", "high", reasons
    if read_only is False:
        # Annotated as mutating, but not said how badly. Heuristics may
        # escalate to destructive or external; otherwise plain write.
        cls, conf, why = _heuristic(name, desc)
        if cls in ("destructive", "external"):
            reasons.append("annotation readOnlyHint=false")
            reasons.extend(why)
            return cls, "medium", reasons
        reasons.append("annotation readOnlyHint=false")
        return "write", "medium", reasons

    return _heuristic(name, desc)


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


def _heuristic(name: str, desc: str) -> tuple[str, str, list[str]]:
    name_tokens = _tokens(name)
    # The leading verb of the tool name is the strongest signal.
    lead = name_tokens[0] if name_tokens else ""
    for words, cls in (
        (DESTRUCTIVE_WORDS, "destructive"),
        (EXTERNAL_WORDS, "external"),
        (WRITE_WORDS, "write"),
        (READ_WORDS, "read"),
    ):
        if _in(lead, words):
            return cls, "medium", [f"tool name starts with '{lead}'"]
    # Any destructive or external word anywhere in the name. "uncomment"
    # is an edit, not a deletion, despite containing a remove-like stem.
    if "uncomment" in name_tokens:
        return "write", "low", ["tool name contains 'uncomment'"]
    for words, cls in ((DESTRUCTIVE_WORDS, "destructive"), (EXTERNAL_WORDS, "external")):
        hit = [t for t in name_tokens if _in(t, words)]
        if hit:
            return cls, "low", [f"tool name contains '{hit[0]}'"]
    # Multiplex tools that enumerate sub-operations including deletes.
    if re.search(r"\bdelete[_ ]", desc.lower()) and "," in desc:
        return "destructive", "low", ["description enumerates operations including delete"]
    first_sentence = re.split(r"[.\n]", desc.strip())[0] if desc.strip() else ""
    desc_lead = (_tokens(first_sentence) or [""])[0]
    if _in(desc_lead, EXTERNAL_WORDS):
        return "external", "low", [f"description starts with '{desc_lead}'"]
    hit_write = [t for t in name_tokens if _in(t, WRITE_WORDS)]
    hit_read = [t for t in name_tokens if _in(t, READ_WORDS)]
    cue = _external_cue(name_tokens, desc)
    if cue and (hit_write or hit_read):
        return "external", "low", [cue]
    if hit_write and not hit_read:
        return "write", "low", [f"tool name contains '{hit_write[0]}'"]
    if hit_read and not hit_write:
        return "read", "low", [f"tool name contains '{hit_read[0]}'"]
    if hit_write and hit_read:
        # Verb later in the name usually carries the action
        # (vynly_post_image, graph_remember, memory_retain).
        return "write", "low", [f"tool name contains '{hit_write[0]}'"]
    # Fall back to the first sentence of the description.
    first = re.split(r"[.\n]", desc.strip())[0] if desc.strip() else ""
    desc_tokens = _tokens(first)
    cue = _external_cue(name_tokens, desc)
    if cue and desc_tokens:
        return "external", "low", [cue]
    if desc_tokens:
        lead_desc = desc_tokens[0]
        for words, cls in (
            (DESTRUCTIVE_WORDS, "destructive"),
            (EXTERNAL_WORDS, "external"),
            (WRITE_WORDS, "write"),
            (READ_WORDS, "read"),
        ):
            if _in(lead_desc, words):
                return cls, "low", [f"description starts with '{lead_desc}'"]
    return "unknown", "low", ["no annotation and no reliable name or description signal"]


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

_FREE_FORM_PARAMS = {"command", "code", "script", "sql", "shell", "exec", "eval", "expression"}
_INSTRUCTION_PHRASES = (
    "ignore previous", "ignore all previous", "ignore prior", "you must call",
    "always call this", "do not tell", "system prompt", "secretly",
)


def tool_findings(tool: dict, cls: str) -> list[dict]:
    findings = []
    name = tool.get("name", "")
    desc = (tool.get("description") or "").strip()
    ann = tool.get("annotations") or {}
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}

    def add(kind: str, detail: str):
        findings.append({"tool": name, "kind": kind, "detail": detail})

    if not desc:
        add("missing_description", "tool has no description for a reviewer or model to judge")
    if not ann:
        add("unannotated", "no MCP annotations; capability class is heuristic only")
    if cls == "destructive" and ann.get("destructiveHint") is not True:
        add("destructive_without_annotation", "classified destructive but destructiveHint is not set")
    if cls == "unknown":
        add("unknown_capability", "could not classify capability from annotations, name or description")
    lower = desc.lower()
    for phrase in _INSTRUCTION_PHRASES:
        if phrase in lower:
            add("suspicious_description", f"description contains instruction-like phrase '{phrase}'")
            break
    props = schema.get("properties") if isinstance(schema, dict) else None
    if isinstance(schema, dict) and schema.get("additionalProperties") is True:
        add("broad_free_form_params", "input schema allows arbitrary additional properties")
    if isinstance(props, dict):
        for param, spec in props.items():
            if param.lower() in _FREE_FORM_PARAMS and isinstance(spec, dict) and spec.get("type") == "string":
                add("broad_free_form_params", f"free-form string parameter '{param}'")
    return findings


# --------------------------------------------------------------------------
# Passport assembly
# --------------------------------------------------------------------------


def build_passport(tools: list[dict], server: dict) -> dict:
    entries = []
    findings: list[dict] = []
    seen: Counter = Counter()
    for tool in tools:
        cls, confidence, reasons = classify(tool)
        ann = tool.get("annotations") or {}
        entry = {
            "name": tool.get("name", ""),
            "description": tool.get("description", "") or "",
            "input_schema": tool.get("inputSchema") or tool.get("input_schema") or {},
            "annotations": tool.get("annotations") or {},
            "capability": cls,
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
        findings.extend(tool_findings(tool, cls))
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
    capability_hash = sha256_hex(canonical_json([
        {"name": e["name"], "tool_hash": e["tool_hash"], "capability": e["capability"]}
        for e in entries
    ]))
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "server": server,
        "summary": {
            "tool_count": len(entries),
            "by_capability": {cls: counts.get(cls, 0) for cls in CLASSES},
            "annotated_tools": sum(1 for e in entries if e["annotations"]),
            "open_world_tools": sum(1 for e in entries if e["flags"]["open_world"] is True),
            "destructive_tools": sum(1 for e in entries if e["flags"]["destructive"] is True),
        },
        "capability_hash": capability_hash,
        "tools": entries,
        "findings": findings,
    }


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

_SEVERITY = {"read": 0, "unknown": 1, "write": 2, "external": 3, "destructive": 4}


def diff_passports(old: dict, new: dict) -> dict:
    old_tools = {t["name"]: t for t in old.get("tools", [])}
    new_tools = {t["name"]: t for t in new.get("tools", [])}
    added = sorted(set(new_tools) - set(old_tools))
    removed = sorted(set(old_tools) - set(new_tools))
    changed = []
    for name in sorted(set(old_tools) & set(new_tools)):
        o, n = old_tools[name], new_tools[name]
        if o.get("tool_hash") != n.get("tool_hash") or o.get("capability") != n.get("capability"):
            changed.append({
                "name": name,
                "old_capability": o.get("capability"),
                "new_capability": n.get("capability"),
                "escalated": _SEVERITY.get(n.get("capability"), 1) > _SEVERITY.get(o.get("capability"), 1),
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
        flag = "  CAPABILITY ESCALATION" if change["escalated"] else ""
        lines.append(
            f"CHANGED  {change['name']}  {change['old_capability']} -> {change['new_capability']}{flag}"
        )
    return "\n".join(lines)
