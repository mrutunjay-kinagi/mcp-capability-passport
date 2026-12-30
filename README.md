# MCP Capability Passport

Know Your Agent for MCP servers.

![MCP passport badge example](examples/ragsearch-badge.svg)

Your agent is about to use an MCP server someone else wrote. What can its
tools actually do? Read local files, write to a SaaS workspace, delete
records, send email? And if the maintainer ships an update next month
that quietly adds a destructive tool or rewrites a tool description to
steer your model, would you notice?

`mcp-passport` scans an MCP server, records what it says it can do,
classifies every tool on two axes (effect: read, write, destructive;
reach: local, external), and hashes the result. Approve the passport
once, then let CI fail when capabilities drift.

A passport is evidence about declared capability, not a safety proof. A
server can lie in its descriptions and annotations. What you get is a
reviewable record, with reasons and confidence per tool, and a diff that
fails loudly when the record changes.

## Quickstart

Requires Python 3.10 or newer. No runtime dependencies.

```bash
pip install mcp-capability-passport
# or from source:
pip install git+https://github.com/mrutunjay-kinagi/mcp-capability-passport
```

Scan a stdio server (everything after `--` is the server command):

```bash
mcp-passport scan -o agent-passport.json -- \
  uvx --from 'ragsearch[mcp]==0.4.0' ragsearch /absolute/path/to/docs

mcp-passport scan -o agent-passport.json -- \
  npx -y @modelcontextprotocol/server-filesystem /absolute/path/to/allowed/dir
```

Scan a remote streamable HTTP server:

```bash
mcp-passport scan --url https://example.com/mcp -o agent-passport.json
# With auth, the token stays in your environment and is never recorded:
MCP_TOKEN=... mcp-passport scan --url https://example.com/mcp --auth-env MCP_TOKEN
```

Approve it, enforce a policy, and diff future scans against the approval:

```bash
mcp-passport approve agent-passport.json --approver platform-team \
  --scope "internal agents" -o approved-passport.json

mcp-passport check agent-passport.json --policy read-only-local
mcp-passport check agent-passport.json --policy no-external-write

# Later, or in CI:
mcp-passport scan -o fresh.json -- <server command>
mcp-passport diff approved-passport.json fresh.json   # exit 1 on drift
```

```
Passport diff: approved-passport.json -> fresh.json
ADDED    delete_all
CHANGED  search  read/local -> read/external  REACH ESCALATION
Approved by platform-team at 2026-12-30T00:00:00Z, expires 2027-03-30T00:00:00Z, scope: internal agents
```

Maintainers: generate a badge and annotation suggestions.

```bash
mcp-passport badge agent-passport.json -o passport-badge.svg
mcp-passport suggest-annotations agent-passport.json --only-unannotated
```

The badge shows capability counts, annotation coverage and a short hash.
It never shows a safety score or grade, on purpose.

`mcp-passport summary agent-passport.json` prints the same counts as a
Markdown table, which is what the GitHub Action writes to the job
summary. `mcp-passport scan --tools-json payload.json` builds a passport
from a saved `tools/list` payload, for offline and CI use.

## GitHub Action

Fail CI when an MCP server's capabilities drift from the approved
passport. Full example in `examples/passport-workflow.yml`.

```yaml
- uses: actions/checkout@v4
- uses: mrutunjay-kinagi/mcp-capability-passport@v0.2.0
  with:
    command: npx -y @modelcontextprotocol/server-filesystem ${{ github.workspace }}
    approved-passport: approved-passport.json
    policy: no-destructive
```

Inputs: `command`, `url`, `tools-json`, `approved-passport`, `output`,
`policy`, `timeout`, `fail-on-drift`, `auth-env`, `python-version`. The
action writes a summary table to the job summary and uploads the fresh
passport as an artifact. A weekly scheduled run catches upstream
rug-pulls even when your code does not change.

## How classification works

Every tool gets two axes, each with confidence and reasons:

| Axis | Values | Question |
|---|---|---|
| Effect | read, write, destructive, unknown | Does it mutate state? |
| Reach | local, external, unknown | Does it leave the local environment? |

`list_github_issues` is read + external. `delete_file` is destructive +
local. One headline class cannot say both, which is why schema v0.2
split them (see `docs/schema.md`). MCP annotations
(`readOnlyHint`, `destructiveHint`, `openWorldHint`) are trusted first;
without them, conservative name and description heuristics apply at
lower confidence. Unknown stays unknown. Tools on a remote HTTP server
are always external reach, because arguments and results travel to a
third-party machine.

Findings flag what a reviewer should look at: missing descriptions,
unannotated tools, destructive tools without a `destructiveHint`,
unknown effect, broad free-form parameters (with description context, so
a measure `code` does not flag like executable `code`), duplicate tool
names, and instruction-like phrases inside descriptions.

Policy profiles for `check`: `read-only-local`, `no-destructive`,
`no-external-write`, `annotated-only`, or a custom policy JSON file with
deny effects, reaches, combinations and tool lists.

## Evidence from real servers

We scanned real registry servers before building the launch surface, and
published the denominators:

- Seeded stratified sample of 100 keyless-runnable stdio servers from
  the official MCP Registry: 51 scanned, 49 failed to start (28 crashed,
  21 timed out including download), 899 tools.
- Annotation is bimodal: 21 of 51 scanned servers annotate every tool,
  30 annotate none, none annotate partially. Excluding one 295-tool
  server, 31% of tools carry annotations.
- Manual review of 300 hard-case tools: classification disagreement
  62% before heuristic fixes, 18% after, every disagreement recorded.
- HTTP smoke test: 10 of 18 remote servers scanned; 7 returned 401
  despite registry metadata declaring no required headers.

Full reports: `reports/scan-100-2026-12-30.md`,
`reports/schema-v02-reclassification.md`, `reports/http-validation.md`.
Claims we deliberately do not make are listed in the scan report. A
passport does not prove a server is safe, passports are not signed yet
(see `docs/signing.md`), and classification of unannotated tools is
heuristic with a measured error rate.

## How scanning works

The scanner sends `initialize`, then `tools/list` with pagination. It
never calls a tool. Stdio servers run with a cleaned environment: no
credentials inherited, temporary HOME and working directory, explicit
`--env NAME=VALUE` only for config you choose to pass. Phase timings are
recorded in the passport; for package runners like `uvx` and `npx`,
startup time includes download time and is labelled as such.

## Security note

Scanning a stdio server executes its code on your machine, with your
user privileges. Only scan servers you would be willing to run. The
cleaned environment reduces accidental credential exposure; it is not a
sandbox. For untrusted servers, scan inside a container or VM. HTTP
scanning executes nothing locally, but sends your auth token to the
server if you supply one, so scope tokens accordingly.

## Passport format

Schema v0.2, documented in `docs/schema.md`, including migration from
v0.1. A real example: `examples/ragsearch.agent-passport.json`
(4 tools, read + local, fully annotated, 0 findings).

## Roadmap

Hosted monitor with team allowlists, registry change alerts and audit
evidence export, after adoption signals from the CLI and Action.
Signing design is documented in `docs/signing.md`. Validation plan and
kill criteria: `docs/validation.md`.

## License

MIT. See `LICENSE`.
