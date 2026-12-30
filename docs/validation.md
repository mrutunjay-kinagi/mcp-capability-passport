# Validation: problem, buyer, and kill criteria

Written 2026-12-30, before public launch. This document separates what
our own scan proved from what is still hypothesis. Nothing here is
marketing copy; launch posts must use only the safe claims in
`reports/scan-100-2026-12-30.md`.

## Problem evidence, with denominators

From the seeded stratified scan of 100 keyless-runnable registry servers
(51 scanned, 899 tools) and the HTTP smoke test (18 attempted, 10
scanned, 167 tools):

- Annotation is bimodal: 21 of 51 scanned stdio servers annotate every
  tool, 30 annotate none, none annotate partially. Excluding one
  295-tool server, 31% of tools carry annotations. For most servers, a
  team approving an MCP server has no machine-readable statement of what
  its tools can do.
- 10 scanned servers expose destructive or external tools with no
  annotations at all.
- 49 of 100 sampled stdio servers did not start keyless within 60
  seconds (28 crashed, 21 timed out including download). Registry
  metadata is not a reliable statement of runnability. The same showed
  on HTTP: 7 of 18 remotes returned 401 despite metadata declaring no
  required headers.
- Classification without annotations is hard: manual review of 300
  hard-case tools disagreed with the scanner 62% of the time before
  heuristic fixes and 18% after. Any tool in this space that hides its
  disagreement rate is selling certainty it does not have.
- Tool descriptions steer models: 2 suspicious descriptions in the
  stdio sample, plus steering language found in the first validation
  scan. Descriptions are part of the attack surface, and hashing them
  makes changes detectable.

What this proves: capability evidence is missing, metadata is
unreliable, and drift detection has real material to work on. What it
does not prove: that anyone will pay, or that maintainers will adopt a
badge unprompted.

## Buyer hypothesis

Primary buyer: teams approving MCP servers for internal agents
(platform, security and AI engineering teams), not individual
maintainers. Maintainers are the distribution channel; teams are where
approval pain and budget sit. The product sequence follows that:
free CLI and Action for maintainers and teams, paid hosted monitor
(team allowlists, registry change alerts, audit evidence export) only
after adoption signals.

Secondary: MCP server vendors who need to answer enterprise security
questionnaires with evidence instead of prose.

## Willingness to pay: unproven

No customer conversations, no pricing validation, no paid pilot yet.
Pricing ideas ($19 developer monitoring, $99 team allowlist) are
hypotheses from comparable dev tools, not evidence. Enterprise agent
governance budgets exist at platform level, but that money currently
flows to identity and registry control planes, not to capability
evidence for the long tail. Treat revenue as unproven until a team
asks for monitoring or an audit with budget discussed.

## Competition and platform risk

- Platform incumbents own the enterprise registry and identity layer.
  We do not fight there; we serve the long tail of servers and the
  teams approving them.
- MCP scanners exist and mostly output risk scores with unpublished
  false-positive rates. Our differentiation is evidence with reasons,
  confidence, published disagreement rates, and diff-as-CI-gate rather
  than a score.
- Protocol risk: if MCP annotations become mandatory and universally
  adopted, heuristic classification matters less, but hashing, diff,
  policy and approval records still matter. If registries start
  publishing verified capability manifests, the wedge narrows to
  policy, approval workflow and monitoring.
- KYA identity startups and card-network agent programs operate at the
  payments and identity layer, adjacent rather than direct.

## 14-day post-launch commitment metrics

Attention is not commitment. In the first 14 days after public launch,
count only:

1. Maintainers adding the GitHub Action or badge: target 5.
2. Teams asking for allowlist or monitoring help: target 3.
3. Paid audit, pilot or design-partner conversations with budget
   discussed: target 1.
4. Qualified emails from agent builders (working on agent approval,
   MCP distribution or security review): target 20.

Stars, impressions and generic signups are recorded but do not count
toward the decision.

## Kill and pivot criteria

- If fewer than 2 maintainers adopt the Action or badge and no team
  asks for monitoring within 14 days of a genuine launch push (report,
  Show HN, maintainer outreach with suggest-annotations PRs), the
  maintainer-distribution hypothesis is wrong. Pivot the same core to
  team-side allowlist and audit evidence sold directly, or stop.
- If classification disagreement on a fresh manual sample stays above
  25% after fixes, do not sell monitoring on top of it. Fix or narrow
  claims first.
- If a platform ships capability diffing natively in a major MCP
  client or registry, reposition to policy and approval workflow
  within one release cycle, or wind down.
- If HTTP remote servers become the overwhelming approval surface and
  our transport coverage lags, prioritise transport parity over every
  other feature.

## Improvisations folded in before launch

- Policy profiles (`check --policy`) turn the passport from a report
  into an approval gate a team can enforce today.
- Approval records answer who approved what, until when, without
  pretending to be signatures.
- `suggest-annotations` gives silent-server maintainers a one-PR fix,
  which is the distribution loop: every suggestion PR is a maintainer
  touchpoint with evidence attached.
