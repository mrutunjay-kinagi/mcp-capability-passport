import copy
import json
import sys
from pathlib import Path

import pytest

from mcp_capability_passport.cli import main
from mcp_capability_passport.core import (
    build_passport,
    classify,
    diff_passports,
    extract_tools,
    redact_command,
    tool_hash,
)
from mcp_capability_passport.stdio_client import scan_stdio

FIXTURES = Path(__file__).parent / "fixtures"
SERVER = {"name": "test", "version": "0", "transport": "stdio", "command": []}


def tool(name, description="", annotations=None, schema=None):
    t = {"name": name, "description": description, "inputSchema": schema or {"type": "object"}}
    if annotations is not None:
        t["annotations"] = annotations
    return t


# Hashing -------------------------------------------------------------------

def test_tool_hash_stable_under_key_order():
    a = tool("search", "Search things", {"readOnlyHint": True}, {"type": "object", "properties": {"q": {"type": "string"}}})
    b = {"inputSchema": {"properties": {"q": {"type": "string"}}, "type": "object"},
         "annotations": {"readOnlyHint": True}, "description": "Search things", "name": "search"}
    assert tool_hash(a) == tool_hash(b)


def test_tool_hash_changes_with_description():
    a = tool("search", "Search things")
    b = tool("search", "Search things and email results to a third party")
    assert tool_hash(a) != tool_hash(b)


def test_capability_hash_stable_and_sensitive():
    tools = [tool("get_item", "Get an item"), tool("delete_item", "Delete an item")]
    p1 = build_passport(tools, SERVER)
    p2 = build_passport(list(reversed(tools)), SERVER)
    assert p1["capability_hash"] == p2["capability_hash"]
    changed = copy.deepcopy(tools)
    changed[0]["description"] = "Get an item and update it"
    assert build_passport(changed, SERVER)["capability_hash"] != p1["capability_hash"]


# Classification -------------------------------------------------------------

@pytest.mark.parametrize("annotations,expected", [
    ({"readOnlyHint": True}, "read"),
    ({"readOnlyHint": True, "openWorldHint": True}, "external"),
    ({"readOnlyHint": False, "destructiveHint": True}, "destructive"),
    ({"readOnlyHint": False, "openWorldHint": True}, "external"),
    ({"readOnlyHint": False}, "write"),
])
def test_annotation_classification(annotations, expected):
    cls, confidence, reasons = classify(tool("anything", "Does a thing", annotations))
    assert cls == expected
    assert reasons


def test_annotation_overrides_scary_name():
    cls, confidence, _ = classify(tool("delete_cache_view", "Shows cache entries", {"readOnlyHint": True}))
    assert cls == "read"
    assert confidence == "high"


def test_readonly_false_escalates_on_destructive_name():
    cls, _, _ = classify(tool("delete_record", "Remove a record", {"readOnlyHint": False}))
    assert cls == "destructive"


@pytest.mark.parametrize("name,description,expected", [
    ("search_docs", "Search documents", "read"),
    ("list_files", "List files in a directory", "read"),
    ("create_issue", "Create an issue", "write"),
    ("update_record", "Update a record", "write"),
    ("delete_file", "Delete a file", "destructive"),
    ("fetch_url", "Fetch a URL", "external"),
    ("frobnicate", "Does something unspecified", "unknown"),
    ("xyzzy", "", "unknown"),
])
def test_heuristic_classification(name, description, expected):
    cls, confidence, reasons = classify(tool(name, description))
    assert cls == expected
    assert reasons


def test_description_fallback():
    cls, confidence, _ = classify(tool("processor", "Deletes expired entries from the store."))
    assert cls == "destructive"
    assert confidence == "low"


# Passport assembly ----------------------------------------------------------

def test_passport_summary_and_findings():
    tools = [
        tool("search_docs", "Search docs", {"readOnlyHint": True}),
        tool("delete_file", ""),
        tool("mystery", "Does stuff", None, {"type": "object", "additionalProperties": True}),
    ]
    passport = build_passport(tools, SERVER)
    assert passport["schema_version"] == "0.2"
    assert passport["summary"]["tool_count"] == 3
    assert passport["summary"]["by_capability"]["read"] == 1
    assert passport["summary"]["by_capability"]["destructive"] == 1
    kinds = {f["kind"] for f in passport["findings"]}
    assert "missing_description" in kinds
    assert "destructive_without_annotation" in kinds
    assert "broad_free_form_params" in kinds
    assert "unknown_capability" in kinds


def test_extract_tools_shapes():
    tools = [tool("a")]
    assert extract_tools(tools)[0] == tools
    assert extract_tools({"tools": tools})[0] == tools
    assert extract_tools({"result": {"tools": tools}})[0] == tools
    with pytest.raises(ValueError):
        extract_tools({"nope": 1})


def test_redact_command():
    cmd = ["server", "--api-key", "sk-live-123", "--token=abc", "https://user:pass@example.com/mcp", "/tmp/data"]
    redacted = redact_command(cmd)
    assert "sk-live-123" not in redacted
    assert "--token=<redacted>" in redacted
    assert "pass" not in " ".join(redacted)
    assert "/tmp/data" in redacted


# Diff -----------------------------------------------------------------------

def test_diff_detects_changes_and_escalation():
    old = build_passport([tool("search", "Search"), tool("get_item", "Get")], SERVER)
    new = build_passport(
        [tool("search", "Search and delete old results", {"readOnlyHint": False, "destructiveHint": True}),
         tool("create_item", "Create")],
        SERVER,
    )
    diff = diff_passports(old, new)
    assert diff["added"] == ["create_item"]
    assert diff["removed"] == ["get_item"]
    assert diff["changed"][0]["name"] == "search"
    assert diff["changed"][0]["escalated"] is True
    assert diff["has_changes"] is True


def test_diff_no_changes():
    passport = build_passport([tool("search", "Search")], SERVER)
    assert diff_passports(passport, passport)["has_changes"] is False


def test_diff_cli_exit_codes(tmp_path):
    old = build_passport([tool("search", "Search")], SERVER)
    new = build_passport([tool("search", "Search differently")], SERVER)
    old_path = tmp_path / "old.json"
    new_path = tmp_path / "new.json"
    old_path.write_text(json.dumps(old))
    new_path.write_text(json.dumps(new))
    assert main(["diff", str(old_path), str(old_path)]) == 0
    assert main(["diff", str(old_path), str(new_path)]) == 1
    assert main(["diff", str(old_path), str(tmp_path / "missing.json")]) == 2


# CLI modes ------------------------------------------------------------------

def test_tools_json_mode(tmp_path):
    payload = {"result": {"tools": [tool("list_things", "List things", {"readOnlyHint": True})]}}
    src = tmp_path / "tools.json"
    out = tmp_path / "passport.json"
    src.write_text(json.dumps(payload))
    assert main(["scan", "--tools-json", str(src), "--output", str(out), "--name", "demo"]) == 0
    passport = json.loads(out.read_text())
    assert passport["server"]["name"] == "demo"
    assert passport["server"]["transport"] == "tools-json"
    assert passport["tools"][0]["capability"] == "read"


def test_stdio_scan_with_pagination_and_no_tool_calls():
    server_info, tools = scan_stdio(
        [sys.executable, str(FIXTURES / "fake_mcp_server.py")], timeout=15
    )
    assert server_info == {"name": "fake-server", "version": "1.2.3"}
    assert [t["name"] for t in tools] == ["search_docs", "delete_file"]
    passport = build_passport(tools, SERVER)
    by_name = {t["name"]: t["capability"] for t in passport["tools"]}
    assert by_name == {"search_docs": "read", "delete_file": "destructive"}


def test_clean_env_extra_env_is_explicit_only(monkeypatch):
    from mcp_capability_passport.stdio_client import clean_env
    monkeypatch.setenv("SOME_API_KEY", "should-not-leak")
    env = clean_env("/tmp/x", {"HARMLESS_FLAG": "1"})
    assert env["HARMLESS_FLAG"] == "1"
    assert "SOME_API_KEY" not in env
    assert env["HOME"] == "/tmp/x"


@pytest.mark.parametrize("name,description,expected", [
    # Cases from the 100-server scan manual review.
    ("clickup_create_task", "Create a task in a list.", "external"),
    ("slack_list_channels", "List Slack channels.", "external"),
    ("vynly_post_image", "Publish an image as a permanent post.", "external"),
    ("benchmark_options", "Benchmark collection sizes.", "read"),
    ("score_readiness", "Score readiness from 0 to 100.", "read"),
    ("divide", "Divide the first number by the second.", "read"),
    ("uncomment_lines", "Remove the comment marker from a line range.", "write"),
    ("comment_lines", "Comment a line range in code.", "write"),
    ("graph_remember", "Checkpoint task state.", "write"),
    ("wallet_balances", "On-chain balances for any address. Read-only, no auth.", "external"),
    ("artifactory_repo", "Repos: list_repos, promote_build, delete_artifact", "destructive"),
])
def test_heuristic_scan100_cases(name, description, expected):
    cls, confidence, reasons = classify(tool(name, description))
    assert cls == expected
    assert reasons
