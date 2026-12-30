# Launch drafts

DRAFTS ONLY. Nothing here has been posted. Every number below comes
from the safe-claims list in `reports/scan-100-2026-12-30.md` and
`reports/http-validation.md`. Do not add claims beyond these without
checking the reports.

## Show HN

Title: Show HN: MCP Capability Passport - know what an MCP server can do before your agent uses it

Body:

I kept approving MCP servers for agents based on READMEs. So I built a
scanner that records what a server says it can do, and measured how bad
the current state is.

mcp-passport scans an MCP server (stdio or streamable HTTP, tools/list
only, never calls a tool), classifies every tool by effect (read, write,
destructive) and reach (local, external) with reasons and confidence,
and hashes the result into a capability passport. Approve the passport
once; a GitHub Action diffs fresh scans against the approval and fails
CI when tools are added, descriptions change, or capabilities escalate.
Policy profiles (read-only-local, no-destructive, no-external-write)
turn the passport into an approval gate. Maintainers get a badge with
capability counts and annotation coverage, never a safety score, plus
suggested annotations for silent tools.

Evidence before launch: a seeded stratified sample of 100
keyless-runnable registry servers. 51 started, 49 did not (28 crashed,
21 timed out including download). Annotation is bimodal: 21 of 51
scanned servers annotate every tool, 30 annotate none. Excluding one
295-tool server, 31% of tools carry annotations. I manually reviewed
300 hard-case tools; classification disagreed with me 62% of the time
before heuristic fixes and 18% after. Every disagreement is published
in the repo.

Honest limits: a passport records declared capability, servers can lie,
passports are hashed not signed, and unannotated classification is
heuristic with a measured error rate.

Repo: https://github.com/mrutunjay-kinagi/mcp-capability-passport

## X thread

1. Know Your Agent. Before your agent uses an MCP server, what can its
tools actually do? Read, write, delete, phone home? I built a passport
for that.

2. mcp-passport scans a server (tools/list only, never calls a tool),
classifies every tool by effect and reach with reasons, and hashes it.
Approve once. CI fails when capabilities drift. That is rug-pull
detection for MCP.

3. I measured the ecosystem first: 100 registry servers sampled with a
seed, stratified by age. 51 started. 49 did not. Annotation is bimodal:
21 servers annotate every tool, 30 annotate none.

4. Excluding one 295-tool server, only 31% of tools carry MCP
annotations. For most servers, approving one today means trusting a
README.

5. Manual review of 300 hard tools: my classifier disagreed with me 62%
of the time before fixes, 18% after. Published, with denominators.
Scanners that hide error rates are selling certainty.

6. Policy gates included: read-only-local, no-destructive,
no-external-write. Badge shows counts and coverage, never a safety
score. Open source, MIT, zero dependencies.

7. Repo and scan reports: https://github.com/mrutunjay-kinagi/mcp-capability-passport

## LinkedIn

Know Your Agent is becoming the KYC question for AI agents: which agent
is acting, what was it allowed to do, and did that change?

I built MCP Capability Passport to answer the tool-level version. It
scans an MCP server, classifies every tool by effect (read, write,
destructive) and reach (local, external) with reasons and confidence,
hashes the result, and fails CI when capabilities drift from an
approved passport. Policy profiles let a platform team enforce
read-only-local or no-external-write approvals instead of reviewing
READMEs.

Before launching, I scanned a seeded stratified sample of 100 registry
servers: 51 started, 49 did not. Annotation is bimodal, 21 servers
annotate every tool and 30 annotate none. Manual review of 300
hard-case tools put classification disagreement at 18% after fixes,
published with denominators.

A passport is evidence, not a safety proof. That honesty is the point.

Repo: https://github.com/mrutunjay-kinagi/mcp-capability-passport

## Maintainer outreach template

Subject: Suggested MCP annotations for <server>, generated from a capability scan

Hi, I maintain mcp-capability-passport, an open source scanner that
records what MCP tools declare they can do. I scanned <server> and it
currently ships without tool annotations, so clients and approving
teams cannot tell read tools from destructive ones without reading
source.

Attached is a suggested annotation set for each tool, generated from
names and descriptions with confidence levels. It will not be perfect;
you know the intended behaviour. If it is useful, I am happy to open a
PR. There is also a badge that shows capability counts and annotation
coverage if you want approving teams to see the posture at a glance.

No pressure either way. The scan report and method are public in the
repo.
