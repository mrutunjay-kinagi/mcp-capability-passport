"""Tiny stdio MCP server for tests. Serves two pages of tools."""

import json
import sys

PAGES = {
    None: {
        "tools": [
            {
                "name": "search_docs",
                "description": "Search documents and return cited chunks.",
                "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
                "annotations": {"readOnlyHint": True, "openWorldHint": False},
            }
        ],
        "nextCursor": "page2",
    },
    "page2": {
        "tools": [
            {
                "name": "delete_file",
                "description": "Delete a file permanently.",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            }
        ]
    },
}

for line in sys.stdin:
    msg = json.loads(line)
    method = msg.get("method")
    if method == "initialize":
        result = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-server", "version": "1.2.3"},
        }
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
    elif method == "tools/list":
        cursor = (msg.get("params") or {}).get("cursor")
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": PAGES[cursor]}), flush=True)
    elif method == "tools/call":
        # The scanner must never call a tool. Fail loudly if it does.
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -1, "message": "tool called"}}), flush=True)
        sys.exit(3)
