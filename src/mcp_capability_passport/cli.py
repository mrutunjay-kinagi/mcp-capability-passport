"""mcp-passport command line interface."""

from __future__ import annotations

import argparse
import json
import sys

from .core import build_passport, diff_passports, extract_tools, format_diff, redact_command
from .stdio_client import ScanError, scan_stdio

VERSION = "0.1.0"


def _write_passport(passport: dict, output: str | None) -> None:
    text = json.dumps(passport, indent=2, ensure_ascii=False) + "\n"
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
        summary = passport["summary"]
        counts = summary["by_capability"]
        print(
            f"Wrote {output}: {summary['tool_count']} tools "
            f"(read {counts['read']}, write {counts['write']}, "
            f"destructive {counts['destructive']}, external {counts['external']}, "
            f"unknown {counts['unknown']}), {len(passport['findings'])} findings"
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
    parser.add_argument("--output", "-o", help="write passport JSON here instead of stdout")
    parser.add_argument("--timeout", type=float, default=60.0, help="seconds per MCP request (default 60)")
    parser.add_argument("--name", help="server name to record (overrides serverInfo)")
    parser.add_argument("--env", action="append", default=[], metavar="NAME=VALUE",
                        help="explicit environment variable for the server (repeatable); nothing else is inherited")
    args = parser.parse_args(opts)

    if args.tools_json:
        if command:
            parser.error("pass either --tools-json or a server command after --, not both")
        with open(args.tools_json, encoding="utf-8") as fh:
            payload = json.load(fh)
        tools, hints = extract_tools(payload)
        server = {
            "name": args.name or hints.get("name", "unknown"),
            "version": hints.get("version", "unknown"),
            "transport": "tools-json",
            "command": [],
        }
    else:
        if not command:
            parser.error("give a server command after --, or use --tools-json FILE")
        try:
            extra_env = dict(item.split("=", 1) for item in args.env if "=" in item)
            server_info, tools = scan_stdio(command, timeout=args.timeout, extra_env=extra_env)
        except ScanError as exc:
            print(f"scan failed: {exc}", file=sys.stderr)
            return 2
        server = {
            "name": args.name or server_info.get("name", "unknown"),
            "version": server_info.get("version", "unknown"),
            "transport": "stdio",
            "command": redact_command(command),
        }
    passport = build_passport(tools, server)
    _write_passport(passport, args.output)
    return 0


def cmd_diff(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mcp-passport diff")
    parser.add_argument("old", help="approved passport JSON")
    parser.add_argument("new", help="fresh passport JSON")
    args = parser.parse_args(argv)
    try:
        with open(args.old, encoding="utf-8") as fh:
            old = json.load(fh)
        with open(args.new, encoding="utf-8") as fh:
            new = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"diff failed: {exc}", file=sys.stderr)
        return 2
    diff = diff_passports(old, new)
    print(format_diff(diff, args.old, args.new))
    return 1 if diff["has_changes"] else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(
            "mcp-passport: Know Your Agent for MCP servers.\n\n"
            "Usage:\n"
            "  mcp-passport scan [--output FILE] [--timeout N] -- <server command...>\n"
            "  mcp-passport scan --tools-json FILE [--output FILE]\n"
            "  mcp-passport diff OLD.json NEW.json\n\n"
            "scan spawns the server, lists its tools (never calls one), and\n"
            "writes a capability passport. diff exits non-zero on any change."
        )
        return 0
    if argv[0] in ("-V", "--version"):
        print(f"mcp-passport {VERSION}")
        return 0
    if argv[0] == "scan":
        return cmd_scan(argv[1:])
    if argv[0] == "diff":
        return cmd_diff(argv[1:])
    print(f"unknown command: {argv[0]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
