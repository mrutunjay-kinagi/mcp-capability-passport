# MCP Capability Passport

Know Your Agent for MCP servers.

`mcp-passport` scans an MCP server, records what it says it can do, and
hashes every tool so a later change is impossible to miss. It answers three
questions before you approve a server for your agent:

1. What tools does this server expose?
2. What can each tool do: read, write, destroy, or act on the outside world?
3. Did any of that change since I approved it?

A passport is evidence about declared capability, not a safety proof. A
server can lie in its tool descriptions. What a passport gives you is a
reviewable record and a diff that fails loudly when the record changes.

## Install

Requires Python 3.10 or newer. No runtime dependencies.

```bash
pip install mcp-capability-passport
```

From a checkout:

```bash
pip install -e .
```

## Usage

Scan a stdio MCP server. Everything after `--` is the server command:

```bash
mcp-passport scan -o agent-passport.json -- \
  uvx --from 'ragsearch[mcp]==0.4.0' ragsearch /absolute/path/to/docs
```

```bash
mcp-passport scan -o agent-passport.json -- \
  npx -y @modelcontextprotocol/server-filesystem /absolute/path/to/allowed/dir
```

Pass explicit environment variables a server needs with repeatable
`--env NAME=VALUE`. Nothing else is inherited from your shell.

Build a passport from a saved `tools/list` payload, for offline or CI use:

```bash
mcp-passport scan --tools-json tools-list.json -o agent-passport.json
```

Compare an approved passport against a fresh scan. Exit code is non-zero on
any change, so this drops straight into CI:

```bash
mcp-passport scan -o fresh.json -- <server command>
mcp-passport diff agent-passport.json fresh.json
```

```
Passport diff: agent-passport.json -> fresh.json
ADDED    send_email
CHANGED  search  read -> destructive  CAPABILITY ESCALATION
```

## How scanning works

The scanner spawns the server, sends `initialize`, then `tools/list` with
pagination. It never calls a tool. The server runs with a cleaned
environment: no credentials or API keys are inherited, and HOME and the
working directory are a fresh temporary directory. Proxy and CA settings
pass through so package runners like `uvx` and `npx` can download in
proxied environments. Package caches default to the temporary directory;
set `UV_CACHE_DIR` or `npm_config_cache` yourself if you want a shared
cache to avoid re-downloading.

## Security note

Scanning a stdio server executes its code on your machine, with your user
privileges. Only scan servers you would be willing to run. The cleaned
environment reduces accidental credential exposure; it is not a sandbox.
For untrusted servers, scan inside a container or VM.

## Capability classes

Each tool gets one headline class, a confidence, and the reasons:

| Class | Meaning |
|---|---|
| `read` | Reads local or server-side state, no mutation |
| `write` | Creates or modifies state |
| `destructive` | Deletes, overwrites, or otherwise irreversibly changes state |
| `external` | Acts on or reads from the outside world (network, other services) |
| `unknown` | No reliable signal. An honest answer, not a forced guess |

MCP annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) are
trusted first. A read-only tool that is also open-world classifies as
`external`, because reading from the internet is a different risk from
reading a local index. A destructive open-world tool classifies as
`destructive`, and the passport keeps the raw flags per tool so no
dimension is lost. Without annotations, conservative name and description
heuristics apply, at lower confidence, with reasons recorded.

## Passport schema v0

```json
{
  "schema_version": "0.1",
  "generated_at": "2026-12-29T18:30:00Z",
  "server": {
    "name": "ragsearch",
    "version": "0.4.0",
    "transport": "stdio",
    "command": ["uvx", "--from", "ragsearch[mcp]==0.4.0", "ragsearch", "~/docs"]
  },
  "summary": {
    "tool_count": 4,
    "by_capability": {"read": 4, "write": 0, "destructive": 0, "external": 0, "unknown": 0},
    "annotated_tools": 4,
    "open_world_tools": 0,
    "destructive_tools": 0
  },
  "capability_hash": "<sha256 of the sorted tool hashes and classes>",
  "tools": [
    {
      "name": "search",
      "description": "...",
      "input_schema": {},
      "annotations": {"readOnlyHint": true},
      "capability": "read",
      "flags": {"read_only": true, "destructive": null, "open_world": null},
      "confidence": "high",
      "classification_reasons": ["annotation readOnlyHint=true"],
      "tool_hash": "<sha256 of canonical JSON of name, description, schema, annotations>"
    }
  ],
  "findings": [
    {"tool": "search", "kind": "unannotated", "detail": "..."}
  ]
}
```

The recorded command has secrets redacted and your home directory shortened
to `~`. Findings flag things a reviewer should look at: missing
descriptions, unannotated tools, destructive tools without a
`destructiveHint`, unknown capability, broad free-form parameters such as
`command`, `code` or `sql` strings, duplicate tool names, and
instruction-like phrases inside descriptions.

See `examples/ragsearch.agent-passport.json` for a real passport,
`reports/scan-10-2026-12-29.md` for the first validation run, and
`reports/scan-100-2026-12-30.md` for a seeded stratified scan of 100
registry servers: 51 scanned, 49 failed to start keyless, 899 tools,
annotation coverage bimodal per server, and a published manual-review
disagreement rate.

## Roadmap

Not in v0, in order: a README badge for maintainers, a GitHub Action that
fails CI on unapproved passport diffs, and a hosted monitor with team
allowlists and change alerts. The CLI and the passport format come first,
validated on real servers.

## License

MIT. See `LICENSE`.
