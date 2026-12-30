# MCP Capability Passport

**You approved that MCP server last month. It is not the same server anymore.**

![MCP passport badge example](examples/ragsearch-badge.svg)

Here is how it happens. Your team reviews an MCP server, likes what it
does, and wires it into your agent. Three weeks later the maintainer
ships an update. A new `delete_all` tool appears. Or the `search` tool
you trusted quietly starts sending queries to a third-party API. Or a
tool description gets rewritten in a way that steers your model, because
to an agent, a tool description reads like an instruction.

Nothing in your stack notices. Your approval was a moment in time. The
server is a moving target.

This tool turns that one-time approval into a record that CI can check.
`mcp-passport` scans an MCP server, writes down what every tool claims
it can do, classifies each one (read, write or destructive; local or
external), and hashes the result. You approve the passport once. From
then on, drift fails loudly:

```
Passport diff: approved-passport.json -> fresh.json
ADDED    delete_all
CHANGED  search  read/local -> read/external  REACH ESCALATION
Approved by platform-team at 2026-12-30T00:00:00Z, expires 2027-03-30T00:00:00Z, scope: internal agents
```

That is the whole idea. Know Your Agent, for the servers your agent
trusts.

## Quickstart

Python 3.10 or newer, zero runtime dependencies.

```bash
pip install mcp-capability-passport
```

Or install from source:

```bash
pip install git+https://github.com/mrutunjay-kinagi/mcp-capability-passport
```

Scan a server. Everything after `--` is the server command:

```bash
mcp-passport scan -o agent-passport.json -- \
  uvx --from 'ragsearch[mcp]==0.4.0' ragsearch /absolute/path/to/docs

mcp-passport scan -o agent-passport.json -- \
  npx -y @modelcontextprotocol/server-filesystem /absolute/path/to/allowed/dir
```

Remote servers work too. The token stays in your environment and is
never recorded in the passport:

```bash
MCP_TOKEN=... mcp-passport scan --url https://example.com/mcp \
  --auth-env MCP_TOKEN -o agent-passport.json
```

Then approve it, set a policy, and let CI watch for drift:

```bash
mcp-passport approve agent-passport.json --approver platform-team \
  --scope "internal agents" -o approved-passport.json

mcp-passport check agent-passport.json --policy read-only-local
mcp-passport check agent-passport.json --policy no-external-write

# Later, or in CI:
mcp-passport scan -o fresh.json -- <server command>
mcp-passport diff approved-passport.json fresh.json   # exit 1 on drift
```

## What you get

- **Scan.** Lists a server's tools over stdio or streamable HTTP. It
  never calls a tool. Every tool is classified on two axes, effect
  (read, write, destructive, unknown) and reach (local, external,
  unknown), each with confidence and reasons. `list_github_issues` is
  read + external; `delete_file` is destructive + local. One label
  cannot say both, so the passport does not pretend it can.
- **Approve.** Records who approved which capability hash, for what
  scope, until when (90 days by default). Expired approvals fail the
  diff instead of silently living forever.
- **Policy.** `check` enforces a profile before a server gets near
  your agent: `read-only-local`, `no-destructive`, `no-external-write`,
  `annotated-only`, or your own policy JSON.
- **Diff in CI.** The GitHub Action rescans and fails the job when
  capabilities drift from the approved passport. Run it on a weekly
  schedule and it catches upstream rug-pulls even when your code has
  not changed. Full example: `examples/passport-workflow.yml`.

  ```yaml
  - uses: actions/checkout@v4
  - uses: mrutunjay-kinagi/mcp-capability-passport@v0.2.0
    with:
      command: npx -y @modelcontextprotocol/server-filesystem ${{ github.workspace }}
      approved-passport: approved-passport.json
      policy: no-destructive
  ```

- **Badge and fix-its for maintainers.** `mcp-passport badge` renders
  capability counts, annotation coverage and a short hash as an SVG.
  Never a safety score, on purpose. `suggest-annotations` generates
  patch-ready annotation hints for tools that have none.

Findings flag what a reviewer should look at first: unannotated or
destructive tools, broad parameters, instruction-like phrases in
descriptions.

## We scanned 100 real servers first

We pulled a seeded sample of 100 keyless-runnable stdio servers from
the official MCP Registry and tried to scan every one. The ecosystem
is rougher than the demos suggest:

- Only 51 of 100 servers started. 28 crashed on launch, 21 timed out
  including download. The 51 that ran exposed 899 tools.
- Annotation is all or nothing. 21 of 51 servers annotate every tool,
  30 annotate none, and none annotate partially. Excluding one
  295-tool server, only 31% of tools carry annotations, so for most
  servers you are trusting names and descriptions.
- We hand-reviewed 300 hard-case tools. Our classifier disagreed with
  the human call 62% of the time before heuristic fixes and 18% after,
  with every disagreement recorded in the report.
- Remote servers are not cleaner: 10 of 18 scanned, and 7 returned 401
  even though registry metadata declared no required headers.

Full reports with denominators and the claims we deliberately do not
make: `reports/scan-100-2026-12-30.md`,
`reports/schema-v02-reclassification.md`, `reports/http-validation.md`.

## Honest limits

A passport is evidence about declared capability, not a safety proof.
A server can lie in its descriptions and annotations; what you get is
a reviewable record and a diff that fails when the record changes.
Classification of unannotated tools is heuristic, with the measured
error rate above. Passports are not signed yet; the design is in
`docs/signing.md`, and until it ships we do not use the word.

One more, plainly: scanning a stdio server executes its code on your
machine, with your user privileges. Only scan servers you would be
willing to run. The scanner uses a cleaned environment with no
inherited credentials and a temporary HOME, but that is hygiene, not a
sandbox. For untrusted servers, scan inside a container or VM. HTTP
scanning runs nothing locally, but it does send your auth token to the
server, so scope tokens accordingly.

## Docs

- Passport format, schema v0.2: `docs/schema.md`. A real example is
  `examples/ragsearch.agent-passport.json` (4 tools, read + local,
  fully annotated, 0 findings).
- Signing design: `docs/signing.md`
- Validation plan and kill criteria: `docs/validation.md`
- Roadmap: hosted monitor with team allowlists and registry change
  alerts, after adoption signals from the CLI and Action.
- Contributing: `CONTRIBUTING.md`. Security reports: `SECURITY.md`.

MIT. See `LICENSE`.
