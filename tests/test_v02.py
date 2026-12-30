import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from mcp_capability_passport.badge import badge_svg, badge_text
from mcp_capability_passport.cli import main
from mcp_capability_passport.core import (
    build_passport,
    classify_axes,
    diff_passports,
    legacy_capability,
    summary_markdown,
    tool_findings,
)
from mcp_capability_passport.http_client import parse_sse, redact_url, scan_http
from mcp_capability_passport.stdio_client import ScanError, detect_runner, scan_stdio_timed

FIXTURES = Path(__file__).parent / "fixtures"
SERVER = {"name": "test", "version": "0", "transport": "stdio", "command": []}


def tool(name, description="", annotations=None, schema=None):
    t = {"name": name, "description": description, "inputSchema": schema or {"type": "object"}}
    if annotations is not None:
        t["annotations"] = annotations
    return t


# Two-axis classification ----------------------------------------------------

@pytest.mark.parametrize("name,description,annotations,effect,reach", [
    # Read-only but reaching out: the case v0.1 could not express.
    ("list_github_issues", "List issues", {"readOnlyHint": True, "openWorldHint": True}, "read", "external"),
    ("search_docs", "Search docs", {"readOnlyHint": True, "openWorldHint": False}, "read", "local"),
    ("delete_file", "Delete a file", {"destructiveHint": True, "openWorldHint": False}, "destructive", "local"),
    ("delete_remote_post", "Delete a post", {"destructiveHint": True, "openWorldHint": True}, "destructive", "external"),
    ("fetch_url", "Fetch a URL", None, "read", "external"),
    ("send_email", "Send an email", None, "write", "external"),
    ("clickup_create_task", "Create a task in a list.", None, "write", "external"),
    ("slack_list_channels", "List Slack channels.", None, "read", "external"),
    ("read_file", "Read a file", None, "read", "local"),
    ("frobnicate", "Does something unspecified", None, "unknown", "local"),
])
def test_axes(name, description, annotations, effect, reach):
    axes = classify_axes(tool(name, description, annotations))
    assert axes["effect"] == effect
    assert axes["reach"] == reach
    assert axes["effect_reasons"] and axes["reach_reasons"]


def test_legacy_capability_precedence():
    assert legacy_capability("destructive", "external") == "destructive"
    assert legacy_capability("read", "external") == "external"
    assert legacy_capability("write", "external") == "external"
    assert legacy_capability("write", "local") == "write"
    assert legacy_capability("unknown", "local") == "unknown"


def test_passport_v02_summary():
    tools = [
        tool("search", "Search", {"readOnlyHint": True}),
        tool("list_issues", "List", {"readOnlyHint": True, "openWorldHint": True}),
        tool("delete_file", "Delete"),
    ]
    passport = build_passport(tools, SERVER)
    assert passport["schema_version"] == "0.2"
    assert passport["summary"]["by_effect"] == {
        "read": 2, "write": 0, "destructive": 1, "unknown": 0}
    assert passport["summary"]["by_reach"]["external"] == 1
    assert passport["summary"]["by_capability"]["external"] == 1
    assert passport["summary"]["annotation_coverage"] == round(2 / 3, 4)
    entry = {t["name"]: t for t in passport["tools"]}["list_issues"]
    assert entry["effect"] == "read" and entry["reach"] == "external"
    assert entry["capability"] == "external"


# Diff across schema versions --------------------------------------------------

def _v01_passport(entries):
    return {"schema_version": "0.1", "tools": entries}


def test_diff_v01_to_v02_no_migration_noise():
    tools = [tool("list_issues", "List", {"readOnlyHint": True, "openWorldHint": True})]
    new = build_passport(tools, SERVER)
    old_entry = dict(new["tools"][0])
    for key in ("effect", "reach", "effect_confidence", "reach_confidence",
                "effect_reasons", "reach_reasons"):
        old_entry.pop(key)
    old = _v01_passport([old_entry])
    assert diff_passports(old, new)["has_changes"] is False


def test_diff_flags_effect_and_reach_escalation_separately():
    old = build_passport([tool("search", "Search", {"readOnlyHint": True, "openWorldHint": False})], SERVER)
    new = build_passport(
        [tool("search", "Search", {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True})],
        SERVER,
    )
    change = diff_passports(old, new)["changed"][0]
    assert change["effect_escalated"] is True
    assert change["reach_escalated"] is True
    assert change["escalated"] is True


def test_diff_reach_only_escalation():
    old = build_passport([tool("search", "Search local", {"readOnlyHint": True, "openWorldHint": False})], SERVER)
    new = build_passport([tool("search", "Search local", {"readOnlyHint": True, "openWorldHint": True})], SERVER)
    change = diff_passports(old, new)["changed"][0]
    assert change["effect_escalated"] is False
    assert change["reach_escalated"] is True


# Findings context (100-server scan false positives) ---------------------------

def test_code_param_needs_execution_context():
    measure = tool(
        "get_measure", "Obtiene una medida de seguridad por su código exacto.",
        schema={"type": "object", "properties": {"code": {"type": "string"}}},
    )
    kinds = [f["kind"] for f in tool_findings(measure, "read", effect="read")]
    assert "broad_free_form_params" not in kinds

    runner = tool(
        "browser_run_code_unsafe", "Run JavaScript code in the page.",
        schema={"type": "object", "properties": {"code": {"type": "string"}}},
    )
    kinds = [f["kind"] for f in tool_findings(runner, "write", effect="write")]
    assert "broad_free_form_params" in kinds


def test_expression_param_context():
    calc = tool(
        "calculate", "Evaluate an arithmetic expression.",
        schema={"type": "object", "properties": {"expression": {"type": "string"}}},
    )
    assert "broad_free_form_params" in [f["kind"] for f in tool_findings(calc, "read", effect="read")]


def test_additional_properties_documented_schema_not_flagged():
    documented = tool(
        "graph_context", "Context bundle for a symbol.",
        schema={
            "type": "object",
            "additionalProperties": True,
            "properties": {
                "budget": {"type": "integer", "description": "token budget"},
                "root": {"type": "string"},
            },
        },
    )
    kinds = [f["kind"] for f in tool_findings(documented, "read", effect="read")]
    assert "broad_free_form_params" not in kinds

    bare = tool(
        "mystery", "Does stuff",
        schema={"type": "object", "additionalProperties": True},
    )
    kinds = [f["kind"] for f in tool_findings(bare, "unknown", effect="unknown")]
    assert "broad_free_form_params" in kinds


def test_strong_free_form_param_still_flags():
    sql = tool(
        "query_sql", "Run a SQL query.",
        schema={"type": "object", "properties": {"sql": {"type": "string"}}},
    )
    assert "broad_free_form_params" in [f["kind"] for f in tool_findings(sql, "read", effect="read")]


# Badge and summary --------------------------------------------------------------

def test_badge_shows_counts_coverage_hash_no_score():
    passport = build_passport(
        [tool("search", "Search", {"readOnlyHint": True})], SERVER)
    label, value = badge_text(passport)
    assert label == "MCP passport"
    assert "1 tools: 1R 0W 0D, ext 0, ann 100%" in value
    assert passport["capability_hash"][:8] in value
    svg = badge_svg(passport)
    assert svg.startswith("<svg")
    assert "score" not in svg.lower()
    assert "#4c1" not in svg and "green" not in svg.lower()


def test_badge_cli(tmp_path):
    passport = build_passport([tool("search", "Search", {"readOnlyHint": True})], SERVER)
    src = tmp_path / "p.json"
    out = tmp_path / "badge.svg"
    src.write_text(json.dumps(passport))
    assert main(["badge", str(src), "-o", str(out)]) == 0
    assert out.read_text().startswith("<svg")


def test_summary_markdown():
    passport = build_passport([tool("search", "Search", {"readOnlyHint": True})], SERVER)
    text = summary_markdown(passport)
    assert "Effect read/write/destructive/unknown" in text
    assert "not a safety score" in text


# Stdio timings ------------------------------------------------------------------

def test_stdio_timings_recorded():
    server_info, tools, meta = scan_stdio_timed(
        [sys.executable, str(FIXTURES / "fake_mcp_server.py")], timeout=15)
    assert server_info["name"] == "fake-server"
    assert meta["runner"] is None
    assert meta["timings_ms"]["total"] is not None
    assert meta["timings_ms"]["tools_list"] is not None


def test_detect_runner():
    assert detect_runner(["uvx", "ragsearch"]) == "uvx"
    assert detect_runner(["/usr/local/bin/npx", "-y", "pkg"]) == "npx"
    assert detect_runner(["python3", "server.py"]) is None
    assert detect_runner([]) is None


# HTTP transport -------------------------------------------------------------------

class _FakeHttpMcp(BaseHTTPRequestHandler):
    seen_headers = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length) or b"{}")
        type(self).seen_headers.append(dict(self.headers))
        method = payload.get("method")
        if method == "notifications/initialized":
            self.send_response(202)
            self.end_headers()
            return
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "fake-http", "version": "9.9"},
                "capabilities": {},
            }
            body = json.dumps(
                {"jsonrpc": "2.0", "id": payload["id"], "result": result}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Mcp-Session-Id", "session-123")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if method == "tools/list":
            assert self.headers.get("Mcp-Session-Id") == "session-123"
            result = {"tools": [
                {"name": "search_web", "description": "Search the web",
                 "inputSchema": {"type": "object"},
                 "annotations": {"readOnlyHint": True, "openWorldHint": True}},
            ]}
            sse = (
                "event: message\n"
                f"data: {json.dumps({'jsonrpc': '2.0', 'id': payload['id'], 'result': result})}\n\n"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(sse)))
            self.end_headers()
            self.wfile.write(sse)
            return
        self.send_response(400)
        self.end_headers()


@pytest.fixture()
def http_server():
    _FakeHttpMcp.seen_headers = []
    server = HTTPServer(("127.0.0.1", 0), _FakeHttpMcp)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/mcp"
    server.shutdown()


def test_http_scan_json_and_sse_with_session(http_server):
    server_info, tools, meta = scan_http(http_server, timeout=10)
    assert server_info == {"name": "fake-http", "version": "9.9"}
    assert [t["name"] for t in tools] == ["search_web"]
    assert meta["transport"] == "streamable-http"
    passport = build_passport(tools, SERVER, scan_meta=meta)
    assert passport["tools"][0]["effect"] == "read"
    assert passport["tools"][0]["reach"] == "external"
    assert passport["scan"]["timings_ms"]["total"] is not None


def test_http_auth_env_sent_but_not_recorded(http_server, monkeypatch, tmp_path):
    monkeypatch.setenv("FAKE_MCP_TOKEN", "secret-value-123")
    out = tmp_path / "passport.json"
    assert main([
        "scan", "--url", http_server, "--auth-env", "FAKE_MCP_TOKEN",
        "--output", str(out),
    ]) == 0
    text = out.read_text()
    assert "secret-value-123" not in text
    passport = json.loads(text)
    assert passport["server"]["auth_env"] == "FAKE_MCP_TOKEN"
    assert passport["server"]["transport"] == "streamable-http"
    auths = [h.get("Authorization") for h in _FakeHttpMcp.seen_headers]
    assert "Bearer secret-value-123" in auths


def test_http_401_clear_error(monkeypatch):
    class Deny(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "unauthorized"}')

    server = HTTPServer(("127.0.0.1", 0), Deny)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(ScanError, match="401.*--auth-env"):
            scan_http(f"http://127.0.0.1:{server.server_address[1]}/mcp", timeout=10)
    finally:
        server.shutdown()


def test_parse_sse_and_redact_url():
    body = 'event: message\ndata: {"id": 1, "result": {}}\n\ndata: not json\n\n'
    assert parse_sse(body) == [{"id": 1, "result": {}}]
    assert redact_url("https://user:pass@example.com/mcp?api_key=abc&x=1") == \
        "https://example.com/mcp?api_key=%3Credacted%3E&x=1"
