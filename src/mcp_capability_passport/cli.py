"""mcp-passport command line interface."""

from __future__ import annotations

import argparse
import json
import sys

from .approval import approval_status, approve_passport, suggest_annotations
from .badge import badge_svg
from .core import (
    build_passport,
    diff_passports,
    extract_tools,
    format_diff,
    redact_command,
    summary_markdown,
)
from .http_client import redact_url, scan_http
from .policy import BUILTIN_POLICIES, check_passport, format_check, load_policy
from .stdio_client import ScanError, scan_stdio_timed

VERSION = "0.2.0"


def _write_passport(passport: dict, output: str | None) -> None:
    text = json.dumps(passport, indent=2, ensure_ascii=False) + "\n"
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
        summary = passport["summary"]
        effect = summary["by_effect"]
        reach = summary["by_reach"]
        print(
            f"Wrote {output}: {summary['tool_count']} tools "
            f"(effect read {effect['read']}, write {effect['write']}, "
            f"destructive {effect['destructive']}, unknown {effect['unknown']}; "
            f"reach local {reach['local']}, external {reach['external']}), "
            f"{len(passport['findings'])} findings"
        )
    else:
        sys.stdout.write(text)


def cmd_scan(argv: list[str]) -> int:
    if "--" in argv:
        split = argv.index("--")
        opts, command = argv[:split], argv[split + 1:]
    else:
        opts, command = argv, []
    parser = argparse.ArgumentParser(prog="mcp-passport scan")
    parser.add_argument("--tools-json", help="build a passport from a saved tools/list payload")
    parser.add_argument("--url", help="scan a streamable HTTP MCP server at this URL")
    parser.add_argument("--auth-env", metavar="ENV_VAR",
                        help="env var holding a bearer token for --url; the value is never recorded")
    parser.add_argument("--header-env", action="append", default=[], metavar="HEADER=ENV_VAR",
                        help="send header HEADER with the value of env var ENV_VAR (repeatable)")
    parser.add_argument("--output", "-o", help="write passport JSON here instead of stdout")
    parser.add_argument("--timeout", type=float, default=60.0, help="seconds per MCP request (default 60)")
    parser.add_argument("--name", help="server name to record (overrides serverInfo)")
    parser.add_argument("--env", action="append", default=[], metavar="NAME=VALUE",
                        help="explicit environment variable for the server (repeatable); nothing else is inherited")
    args = parser.parse_args(opts)

    modes = sum(bool(x) for x in (args.tools_json, args.url, command))
    if modes != 1:
        parser.error("pass exactly one of --tools-json FILE, --url URL, or a server command after --")

    scan_meta = None
    if args.tools_json:
        with open(args.tools_json, encoding="utf-8") as fh:
            payload = json.load(fh)
        tools, hints = extract_tools(payload)
        server = {
            "name": args.name or hints.get("name", "unknown"),
            "version": hints.get("version", "unknown"),
            "transport": "tools-json",
            "command": [],
        }
    elif args.url:
        header_env = {}
        for item in args.header_env:
            if "=" not in item:
                parser.error(f"--header-env expects HEADER=ENV_VAR, got {item!r}")
            header, env_name = item.split("=", 1)
            header_env[header] = env_name
        try:
            server_info, tools, scan_meta = scan_http(
                args.url, timeout=args.timeout,
                auth_env=args.auth_env, header_env=header_env,
            )
        except ScanError as exc:
            print(f"scan failed: {exc}", file=sys.stderr)
            return 2
        server = {
            "name": args.name or server_info.get("name", "unknown"),
            "version": server_info.get("version", "unknown"),
            "transport": "streamable-http",
            "url": redact_url(args.url),
        }
        if args.auth_env:
            server["auth_env"] = args.auth_env
        if header_env:
            server["header_env"] = {h: e for h, e in header_env.items()}
    else:
        try:
            extra_env = dict(item.split("=", 1) for item in args.env if "=" in item)
            server_info, tools, scan_meta = scan_stdio_timed(
                command, timeout=args.timeout, extra_env=extra_env
            )
        except ScanError as exc:
            print(f"scan failed: {exc}", file=sys.stderr)
            return 2
        server = {
            "name": args.name or server_info.get("name", "unknown"),
            "version": server_info.get("version", "unknown"),
            "transport": "stdio",
            "command": redact_command(command),
        }
    passport = build_passport(tools, server, scan_meta=scan_meta)
    _write_passport(passport, args.output)
    return 0


def _load_passport(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def cmd_diff(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mcp-passport diff")
    parser.add_argument("old", help="approved passport JSON")
    parser.add_argument("new", help="fresh passport JSON")
    args = parser.parse_args(argv)
    try:
        old = _load_passport(args.old)
        new = _load_passport(args.new)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"diff failed: {exc}", file=sys.stderr)
        return 2
    diff = diff_passports(old, new)
    print(format_diff(diff, args.old, args.new))
    status = approval_status(old)
    expired = False
    if status:
        print(
            f"Approved by {status['approver']} at {status['approved_at']}, "
            f"expires {status['expires_at']}"
            + (f", scope: {status['scope']}" if status["scope"] else "")
        )
        if status["hash_matches"] is False:
            print("WARNING: approval hash does not match the approved passport hash.")
        if status["expired"]:
            print("EXPIRED: approval has lapsed; re-approve before relying on this diff.")
            expired = True
    return 1 if (diff["has_changes"] or expired) else 0


def cmd_badge(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mcp-passport badge")
    parser.add_argument("passport", help="passport JSON")
    parser.add_argument("--output", "-o", help="write SVG here instead of stdout")
    args = parser.parse_args(argv)
    try:
        passport = _load_passport(args.passport)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"badge failed: {exc}", file=sys.stderr)
        return 2
    svg = badge_svg(passport)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(svg)
        print(f"Wrote {args.output}")
    else:
        sys.stdout.write(svg)
    return 0


def cmd_summary(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mcp-passport summary")
    parser.add_argument("passport", help="passport JSON")
    args = parser.parse_args(argv)
    try:
        passport = _load_passport(args.passport)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"summary failed: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(summary_markdown(passport))
    return 0


def cmd_check(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mcp-passport check")
    parser.add_argument("passport", help="passport JSON")
    parser.add_argument(
        "--policy", required=True,
        help="built-in profile (" + ", ".join(sorted(BUILTIN_POLICIES)) + ") or policy JSON file",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)
    try:
        passport = _load_passport(args.passport)
        policy = load_policy(args.policy)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"check failed: {exc}", file=sys.stderr)
        return 2
    result = check_passport(passport, policy)
    status = approval_status(passport)
    if status and status["expired"]:
        result["warnings"].append({
            "tool": "(approval)", "effect": "-", "reach": "-",
            "reason": f"approval by {status['approver']} expired {status['expires_at']}",
        })
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(format_check(result, args.passport))
    return 0 if result["ok"] else 1


def cmd_approve(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mcp-passport approve")
    parser.add_argument("passport", help="passport JSON to approve")
    parser.add_argument("--approver", required=True, help="who is approving (name or team)")
    parser.add_argument("--scope", default="", help="what this approval covers")
    parser.add_argument("--expires-days", type=int, default=90,
                        help="approval lifetime in days (default 90)")
    parser.add_argument("--output", "-o", default="approved-passport.json",
                        help="where to write the approved passport")
    args = parser.parse_args(argv)
    try:
        passport = _load_passport(args.passport)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"approve failed: {exc}", file=sys.stderr)
        return 2
    approved = approve_passport(
        passport, approver=args.approver, scope=args.scope,
        expires_days=args.expires_days,
    )
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(approved, indent=2, ensure_ascii=False) + "\n")
    approval = approved["approval"]
    print(
        f"Wrote {args.output}: approved by {approval['approver']} "
        f"until {approval['expires_at']}, hash {str(approval['capability_hash'])[:12]}"
    )
    return 0


def cmd_suggest_annotations(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mcp-passport suggest-annotations")
    parser.add_argument("passport", help="passport JSON")
    parser.add_argument("--output", "-o", help="write JSON here instead of stdout")
    parser.add_argument("--only-unannotated", action="store_true",
                        help="only suggest for tools with no annotations")
    args = parser.parse_args(argv)
    try:
        passport = _load_passport(args.passport)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"suggest-annotations failed: {exc}", file=sys.stderr)
        return 2
    suggestions = suggest_annotations(passport)
    if args.only_unannotated:
        suggestions = {
            name: s for name, s in suggestions.items() if not s["already_annotated"]
        }
    text = json.dumps(suggestions, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote {args.output}: suggestions for {len(suggestions)} tools")
    else:
        sys.stdout.write(text)
    return 0


_USAGE = """mcp-passport: Know Your Agent for MCP servers.

Usage:
  mcp-passport scan [--output FILE] [--timeout N] -- <server command...>
  mcp-passport scan --url https://example.com/mcp [--auth-env ENV_VAR]
  mcp-passport scan --tools-json FILE [--output FILE]
  mcp-passport diff OLD.json NEW.json
  mcp-passport badge PASSPORT.json [--output badge.svg]
  mcp-passport summary PASSPORT.json
  mcp-passport check PASSPORT.json --policy read-only-local
  mcp-passport approve PASSPORT.json --approver NAME [--scope TEXT]
  mcp-passport suggest-annotations PASSPORT.json

scan lists a server's tools (never calls one) and writes a capability
passport. diff exits non-zero on any change. badge renders counts,
annotation coverage and hash as SVG, never a safety score.
"""


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(_USAGE)
        return 0
    if argv[0] in ("-V", "--version"):
        print(f"mcp-passport {VERSION}")
        return 0
    commands = {
        "scan": cmd_scan,
        "diff": cmd_diff,
        "badge": cmd_badge,
        "summary": cmd_summary,
        "check": cmd_check,
        "approve": cmd_approve,
        "suggest-annotations": cmd_suggest_annotations,
    }
    handler = commands.get(argv[0])
    if handler is None:
        print(f"unknown command: {argv[0]}", file=sys.stderr)
        return 2
    return handler(argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
