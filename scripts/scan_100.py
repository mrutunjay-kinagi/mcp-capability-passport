#!/usr/bin/env python3
"""Reproducible 100-server scan harness for mcp-capability-passport.

Subcommands:
  sample  Build the sampling frame funnel and select 100 servers to attempt
          from a downloaded registry latest-version frame (JSON list).
  run     Attempt every selected server once (tools/list only), saving
          passports and a results JSONL. Resumable.
  reclassify  Rebuild passports from saved tool payloads after heuristic
          fixes, reporting pre/post class counts.

Safety: servers run through the scanner's cleaned environment. No
credentials are inherited or supplied. Required non-secret config gets
harmless placeholders ({SANDBOX} temp dir, dummy strings) recorded in the
sample file. Servers needing required secrets are excluded by rule.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import os
import random
import re
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from mcp_capability_passport.core import build_passport, redact_command  # noqa: E402
from mcp_capability_passport.stdio_client import ScanError, scan_stdio  # noqa: E402

SEED = 20261230
SECRET_RE = re.compile(r"(api[_-]?key|access[_-]?key|token|secret|password|passwd|credential|private[_-]?key|auth)", re.I)
MALICIOUS_RE = re.compile(r"(steal|exfiltrate|credential harvest|keylog|ransom)", re.I)
IDENT_RE = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@._\-/\[\],]*$")

# Age strata by registry updatedAt. Equal allocation deliberately
# overweights older entries relative to the December 2026 registry flood,
# so unannotated community servers are represented.
STRATA = [
    ("updated<=2026-06", "0000", "2026-07"),
    ("updated 2026-07..2026-09", "2026-07", "2026-10"),
    ("updated 2026-10..2026-11", "2026-10", "2026-12"),
    ("updated 2026-12", "2026-12", "9999"),
]
PER_STRATUM = 25


def meta(row):
    return row.get("_meta", {}).get("io.modelcontextprotocol.registry/official", {})


def substitute_vars(value, variables):
    if not isinstance(value, str):
        return value
    def repl(m):
        spec = (variables or {}).get(m.group(1), {})
        if spec.get("default"):
            return str(spec["default"])
        if spec.get("choices"):
            return str(spec["choices"][0])
        return "test"
    return re.sub(r"\{([A-Za-z0-9_]+)\}", repl, value)


def placeholder(arg):
    fmt = arg.get("format")
    hint = (arg.get("valueHint") or arg.get("name") or "").lower()
    desc = (arg.get("description") or "").lower()
    if fmt == "filepath" or any(w in hint for w in ("path", "dir", "file", "folder", "config")) or "directory" in desc or "path to" in desc:
        return "{SANDBOX}"
    if fmt == "number":
        return "1"
    if fmt == "boolean":
        return "true"
    if "url" in hint:
        return "https://example.com"
    return "test"


def expand_args(args):
    """Expand registry argument specs to argv tokens. Returns (tokens, notes)."""
    tokens, notes = [], []
    for arg in args or []:
        value = arg.get("value")
        if value is not None:
            value = substitute_vars(str(value), arg.get("variables"))
        elif arg.get("default") is not None:
            value = str(arg["default"])
        if arg.get("type") == "named":
            name = arg.get("name")
            if not name:
                continue
            if value is not None:
                tokens += [name, value]
            elif arg.get("isRequired"):
                tokens += [name, placeholder(arg)]
                notes.append(f"placeholder for required {name}")
            elif arg.get("format") or arg.get("valueHint"):
                pass  # optional valued flag omitted entirely
            else:
                tokens.append(name)  # boolean flag
        else:  # positional
            if value is not None:
                tokens.append(value)
            elif arg.get("isRequired"):
                tokens.append(placeholder(arg))
                notes.append("placeholder for required positional argument")
    return tokens, notes


def arg_requires_secret(args):
    for arg in args or []:
        if not arg.get("isRequired"):
            continue
        text = " ".join(str(arg.get(k, "")) for k in ("name", "valueHint", "description"))
        if SECRET_RE.search(text) and arg.get("value") is None and arg.get("default") is None:
            return True
    return False


def build_command(pkg):
    """Return (command template, notes) or (None, reason)."""
    rtype = pkg.get("registryType")
    ident = pkg.get("identifier") or ""
    version = pkg.get("version") or ""
    if not version:
        return None, "unpinned_version"
    if not IDENT_RE.match(ident):
        return None, "invalid_identifier"
    runtime_tokens, notes = expand_args(pkg.get("runtimeArguments"))
    package_tokens, pnotes = expand_args(pkg.get("packageArguments"))
    notes += pnotes
    if rtype == "npm":
        if pkg.get("runtimeHint") not in (None, "npx"):
            return None, "unsupported_runtime"
        cmd = ["npx", "-y"]
        has_package_flag = "--package" in runtime_tokens or any(
            t.startswith("--package=") for t in runtime_tokens
        )
        if has_package_flag:
            # Pin the --package value if it is the bare identifier.
            runtime_tokens = [
                f"{ident}@{version}" if t == ident else t for t in runtime_tokens
            ]
            cmd += runtime_tokens
        else:
            # Registry runtime positionals are a mix of npx flags (-y) and
            # subcommands (mcp, serve). Flags go before the package spec,
            # subcommands after it.
            pre = [t for t in runtime_tokens if t.startswith("-")]
            post = [t for t in runtime_tokens if not t.startswith("-")]
            # Drop duplicate -y/--yes since we always pass -y.
            pre = [t for t in pre if t not in ("-y", "--yes")]
            cmd += pre + [f"{ident}@{version}"] + post
        return cmd + package_tokens, notes
    if rtype == "pypi":
        if pkg.get("runtimeHint") not in (None, "uvx"):
            return None, "unsupported_runtime"
        base = re.split(r"[\[=<>!~ ]", ident)[0]
        positionals = [a for a in pkg.get("runtimeArguments") or [] if a.get("type") == "positional"]
        if "--from" in runtime_tokens:
            pinned = []
            for i, t in enumerate(runtime_tokens):
                if i > 0 and runtime_tokens[i - 1] == "--from" and "==" not in t and "@" not in t.split("/")[-1]:
                    t = f"{t}=={version}"
                pinned.append(t)
            cmd = ["uvx"] + pinned
            if not positionals:
                cmd.append(base)
            return cmd + package_tokens, notes
        if positionals:
            exe = substitute_vars(str(positionals[0].get("value", base)), positionals[0].get("variables"))
            rest = [t for t in runtime_tokens if t != exe]
            return ["uvx", "--from", f"{ident}=={version}"] + rest + [exe] + package_tokens, notes
        return ["uvx"] + runtime_tokens + [f"{ident}=={version}"] + package_tokens, notes
    return None, "unsupported_registry_type"


def evaluate_package(pkg):
    """Return (eligible dict or None, exclusion reason or None)."""
    if (pkg.get("transport") or {}).get("type") != "stdio":
        return None, "non_stdio_transport"
    if pkg.get("registryType") not in ("npm", "pypi"):
        return None, f"unsupported_registry_type:{pkg.get('registryType')}"
    env = pkg.get("environmentVariables") or []
    extra_env = {}
    for var in env:
        if var.get("isRequired"):
            if var.get("isSecret") or SECRET_RE.search(var.get("name", "")):
                return None, "requires_secret_env"
            if var.get("default") is not None:
                extra_env[var["name"]] = str(var["default"])
            elif var.get("format") == "filepath" or "path" in var["name"].lower() or "dir" in var["name"].lower():
                extra_env[var["name"]] = "{SANDBOX}"
            elif "url" in var["name"].lower():
                extra_env[var["name"]] = "https://example.com"
            else:
                extra_env[var["name"]] = "test"
    if arg_requires_secret(pkg.get("packageArguments")) or arg_requires_secret(pkg.get("runtimeArguments")):
        return None, "requires_secret_argument"
    command, notes_or_reason = build_command(pkg)
    if command is None:
        return None, notes_or_reason
    return {
        "registry_type": pkg["registryType"],
        "identifier": pkg["identifier"],
        "version": pkg["version"],
        "command": command,
        "extra_env": extra_env,
        "notes": notes_or_reason,
    }, None


def cmd_sample(args):
    rows = json.loads(Path(args.frame).read_text())
    funnel = collections.Counter()
    funnel["latest_entries"] = len(rows)
    eligible = []
    seen_packages = set()
    for row in sorted(rows, key=lambda r: r["server"]["name"]):
        server = row["server"]
        m = meta(row)
        if m.get("status") != "active":
            funnel["excluded_not_active"] += 1
            continue
        funnel["active"] += 1
        pkgs = server.get("packages") or []
        if not pkgs:
            funnel["excluded_remote_only_or_no_package"] += 1
            continue
        funnel["with_packages"] += 1
        if MALICIOUS_RE.search(server.get("name", "") + " " + server.get("description", "")):
            funnel["excluded_malicious_metadata"] += 1
            continue
        # Prefer npm then pypi, first eligible package wins.
        chosen, reasons = None, []
        for pkg in sorted(pkgs, key=lambda p: {"npm": 0, "pypi": 1}.get(p.get("registryType"), 2)):
            cand, reason = evaluate_package(pkg)
            if cand:
                chosen = cand
                break
            reasons.append(reason)
        if not chosen:
            funnel[f"excluded_{reasons[0] if reasons else 'no_package'}"] += 1
            continue
        key = (chosen["registry_type"], chosen["identifier"], chosen["version"])
        if key in seen_packages:
            funnel["excluded_duplicate_package"] += 1
            continue
        seen_packages.add(key)
        funnel["eligible"] += 1
        funnel[f"eligible_{chosen['registry_type']}"] += 1
        eligible.append({
            "registry_name": server["name"],
            "title": server.get("title"),
            "description": server.get("description"),
            "server_version": server.get("version"),
            "updated_at": m.get("updatedAt"),
            "published_at": m.get("publishedAt"),
            **chosen,
        })
    # Stratify by updated month, seeded shuffle inside each stratum.
    rng = random.Random(SEED)
    selected, stratum_counts = [], {}
    for label, lo, hi in STRATA:
        pool = [e for e in eligible if lo <= (e["updated_at"] or "")[:7] < hi]
        rng.shuffle(pool)
        stratum_counts[label] = {"eligible_pool": len(pool), "selected": min(PER_STRATUM, len(pool))}
        for entry in pool[:PER_STRATUM]:
            entry = dict(entry)
            entry["stratum"] = label
            selected.append(entry)
    out = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "frame_source": "GET https://registry.modelcontextprotocol.io/v0.1/servers?version=latest (full pagination, alphabetical ranges)",
        "seed": SEED,
        "strata": stratum_counts,
        "funnel": dict(sorted(funnel.items())),
        "selected": selected,
    }
    Path(args.output).write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps({"funnel": out["funnel"], "strata": stratum_counts,
                      "selected": len(selected)}, indent=2))


def slug(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "__", name)[:120]


def failure_category(message):
    m = message.lower()
    if "timed out" in m:
        return "timeout"
    if "could not start" in m or "no such file" in m:
        return "missing_runtime"
    if "exited early" in m or "closed its" in m:
        return "crash_on_startup"
    if "failed:" in m or "jsonrpc" in m or "error" in m:
        return "protocol_error"
    return "other"


def attempt(entry, out_dir, timeout):
    started = time.time()
    sandbox_root = Path(os.environ.get("SCAN100_SANDBOX", "/tmp/scan100-sandbox")) / slug(entry["registry_name"])
    sandbox_root.mkdir(parents=True, exist_ok=True)
    (sandbox_root / "sample.txt").write_text("sample document for scanning\n")
    def subst(token):
        return token.replace("{SANDBOX}", str(sandbox_root))
    command = [subst(t) for t in entry["command"]]
    # Resolve runners to absolute paths; record the generic form.
    if command[0] == "uvx" and os.environ.get("UVX_BIN"):
        command[0] = os.environ["UVX_BIN"]
    if command[0] == "npx" and os.environ.get("NPX_BIN"):
        command[0] = os.environ["NPX_BIN"]
    extra_env = {k: subst(v) for k, v in entry.get("extra_env", {}).items()}
    result = {
        "registry_name": entry["registry_name"],
        "stratum": entry["stratum"],
        "updated_at": entry["updated_at"],
        "registry_type": entry["registry_type"],
        "identifier": entry["identifier"],
        "version": entry["version"],
        "command": entry["command"],
        "extra_env_keys": sorted(extra_env),
        "notes": entry.get("notes", []),
    }
    try:
        server_info, tools = scan_stdio(command, timeout=timeout, extra_env=extra_env)
    except ScanError as exc:
        result.update(status="failed", failure_category=failure_category(str(exc)),
                      error=str(exc)[-800:], duration_s=round(time.time() - started, 1))
        return result
    except Exception as exc:  # harness must record, never die on one server
        result.update(status="failed", failure_category="harness_error",
                      error=f"{type(exc).__name__}: {exc}"[-800:],
                      duration_s=round(time.time() - started, 1))
        return result
    recorded = [t.replace(str(sandbox_root), "{SANDBOX}") for t in entry["command"]]
    server = {
        "name": server_info.get("name", "unknown"),
        "version": server_info.get("version", "unknown"),
        "transport": "stdio",
        "command": redact_command(recorded),
        "registry_name": entry["registry_name"],
    }
    passport = build_passport(tools, server)
    fname = slug(entry["registry_name"]) + ".agent-passport.json"
    (out_dir / fname).write_text(json.dumps(passport, indent=2) + "\n")
    summary = passport["summary"]
    result.update(
        status="scanned",
        server_name=server["name"], server_version=server["version"],
        tool_count=summary["tool_count"], by_capability=summary["by_capability"],
        annotated_tools=summary["annotated_tools"],
        findings_count=len(passport["findings"]),
        findings_by_kind=dict(collections.Counter(f["kind"] for f in passport["findings"])),
        capability_hash=passport["capability_hash"],
        passport_file=fname,
        duration_s=round(time.time() - started, 1),
    )
    return result


def cmd_run(args):
    sample = json.loads(Path(args.sample).read_text())
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    results_path = Path(args.results)
    done = {}
    if results_path.exists():
        for line in results_path.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                done[r["registry_name"]] = r
    todo = [e for e in sample["selected"] if e["registry_name"] not in done]
    print(f"{len(done)} already done, {len(todo)} to attempt", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(attempt, e, out_dir, args.timeout): e for e in todo}
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            with open(results_path, "a") as fh:
                fh.write(json.dumps(r) + "\n")
            print(r["status"], r["registry_name"], r.get("tool_count", r.get("failure_category")), flush=True)
    # Final sorted results file
    all_results = {}
    for line in results_path.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            all_results[r["registry_name"]] = r
    ordered = [all_results[e["registry_name"]] for e in sample["selected"] if e["registry_name"] in all_results]
    results_path.write_text("".join(json.dumps(r) + "\n" for r in ordered))
    print(collections.Counter(r["status"] for r in ordered))


def cmd_reclassify(args):
    """Rebuild passports in a directory from their saved tool payloads."""
    src, dst = Path(args.src), Path(args.dst)
    dst.mkdir(parents=True, exist_ok=True)
    changes = []
    for path in sorted(src.glob("*.agent-passport.json")):
        old = json.loads(path.read_text())
        tools = [{
            "name": t["name"], "description": t["description"],
            "inputSchema": t["input_schema"], "annotations": t["annotations"],
        } for t in old["tools"]]
        new = build_passport(tools, old["server"])
        new["generated_at"] = old["generated_at"]
        (dst / path.name).write_text(json.dumps(new, indent=2) + "\n")
        old_cls = {t["name"]: t["capability"] for t in old["tools"]}
        for t in new["tools"]:
            if old_cls.get(t["name"]) != t["capability"]:
                changes.append({"file": path.name, "tool": t["name"],
                                "from": old_cls.get(t["name"]), "to": t["capability"]})
    print(json.dumps({"files": len(list(dst.glob('*.json'))), "class_changes": changes}, indent=2))


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("sample")
    p.add_argument("--frame", required=True)
    p.add_argument("--output", required=True)
    p.set_defaults(fn=cmd_sample)
    p = sub.add_parser("run")
    p.add_argument("--sample", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--results", required=True)
    p.add_argument("--timeout", type=float, default=60.0)
    p.add_argument("--workers", type=int, default=3)
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("reclassify")
    p.add_argument("--src", required=True)
    p.add_argument("--dst", required=True)
    p.set_defaults(fn=cmd_reclassify)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
