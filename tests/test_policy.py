import json
from datetime import datetime, timedelta, timezone

from mcp_capability_passport.approval import (
    approval_status,
    approve_passport,
    suggest_annotations,
)
from mcp_capability_passport.cli import main
from mcp_capability_passport.core import build_passport
from mcp_capability_passport.policy import check_passport, load_policy

SERVER = {"name": "test", "version": "0", "transport": "stdio", "command": []}


def tool(name, description="", annotations=None):
    t = {"name": name, "description": description, "inputSchema": {"type": "object"}}
    if annotations is not None:
        t["annotations"] = annotations
    return t


def passport():
    return build_passport([
        tool("search_docs", "Search docs", {"readOnlyHint": True, "openWorldHint": False}),
        tool("list_issues", "List issues", {"readOnlyHint": True, "openWorldHint": True}),
        tool("create_issue", "Create an issue", {"readOnlyHint": False, "openWorldHint": True}),
        tool("delete_file", "Delete a file"),
    ], SERVER)


def test_read_only_local_policy():
    result = check_passport(passport(), load_policy("read-only-local"))
    assert result["ok"] is False
    violated = {v["tool"] for v in result["violations"]}
    assert violated == {"list_issues", "create_issue", "delete_file"}


def test_no_destructive_policy():
    result = check_passport(passport(), load_policy("no-destructive"))
    assert [v["tool"] for v in result["violations"]] == ["delete_file"]


def test_no_external_write_allows_external_read():
    result = check_passport(passport(), load_policy("no-external-write"))
    assert [v["tool"] for v in result["violations"]] == ["create_issue"]


def test_annotated_only_policy():
    result = check_passport(passport(), load_policy("annotated-only"))
    assert [v["tool"] for v in result["violations"]] == ["delete_file"]


def test_custom_policy_file(tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({
        "name": "team-policy",
        "deny_tools": ["search_docs"],
        "allow_tools": ["delete_file"],
        "deny_effects": ["destructive"],
    }))
    result = check_passport(passport(), load_policy(str(policy_path)))
    assert [v["tool"] for v in result["violations"]] == ["search_docs"]


def test_check_cli_exit_codes(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps(passport()))
    assert main(["check", str(path), "--policy", "read-only-local"]) == 1
    clean = build_passport(
        [tool("search", "Search", {"readOnlyHint": True, "openWorldHint": False})], SERVER)
    path.write_text(json.dumps(clean))
    assert main(["check", str(path), "--policy", "read-only-local"]) == 0
    assert main(["check", str(path), "--policy", "nope-not-a-policy"]) == 2


def test_approval_record_and_expiry():
    now = datetime(2026, 12, 30, tzinfo=timezone.utc)
    approved = approve_passport(
        passport(), approver="platform-team", scope="internal agents",
        expires_days=90, now=now,
    )
    status = approval_status(approved, now=now + timedelta(days=10))
    assert status["approver"] == "platform-team"
    assert status["expired"] is False
    assert status["hash_matches"] is True
    later = approval_status(approved, now=now + timedelta(days=91))
    assert later["expired"] is True
    assert approval_status(passport()) is None


def test_approve_cli_and_diff_expired(tmp_path):
    src = tmp_path / "p.json"
    approved_path = tmp_path / "approved-passport.json"
    src.write_text(json.dumps(passport()))
    assert main([
        "approve", str(src), "--approver", "platform-team",
        "--scope", "internal", "--expires-days", "-1",
        "-o", str(approved_path),
    ]) == 0
    approved = json.loads(approved_path.read_text())
    assert approved["approval"]["approver"] == "platform-team"
    # Same passport, but approval already expired: diff must fail.
    assert main(["diff", str(approved_path), str(src)]) == 1


def test_suggest_annotations():
    suggestions = suggest_annotations(passport())
    assert suggestions["search_docs"]["annotations"] == {
        "readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
    assert suggestions["list_issues"]["annotations"]["openWorldHint"] is True
    assert suggestions["create_issue"]["annotations"] == {
        "readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}
    assert suggestions["delete_file"]["annotations"]["destructiveHint"] is True
    assert suggestions["delete_file"]["already_annotated"] is False
    assert suggestions["search_docs"]["already_annotated"] is True


def test_suggest_annotations_unknown_effect_no_guess():
    p = build_passport([tool("frobnicate", "Does something unspecified")], SERVER)
    suggestion = suggest_annotations(p)["frobnicate"]
    assert "readOnlyHint" not in suggestion["annotations"]
    assert suggestion["effect"] == "unknown"
