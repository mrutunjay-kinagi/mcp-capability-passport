# Schema v0.2 reclassification of the 100-server scan

The 51 passports from `reports/scan-100-2026-12-30.md` were rebuilt from
their saved tool payloads under schema v0.2. Reclassified passports are
in `reports/scans-100/`. The v0.1 originals were removed before public
launch to avoid shipping duplicate dumps, so the before/after counts
below are the record of that one-off reclassification.
No server was rescanned and no tool was called.

## What changed in the schema

Each tool now carries two axes instead of one headline class:

- `effect`: read, write, destructive or unknown. Does it mutate state?
- `reach`: local, external or unknown. Does it leave the local
  environment?

Each axis has its own confidence and reasons. The v0.1 headline class is
kept as a derived `capability` field (destructive wins, then external,
then effect), so existing diffs and dashboards keep working. Diffing a
v0.1 approved passport against a v0.2 scan does not flag migration noise:
axis comparison only applies when both sides recorded axes, while tool
hashes and the legacy class always compare. Effect escalation and reach
escalation are flagged separately.

## Counts over 899 tools

| View | Counts |
|---|---|
| Legacy capability, v0.1 | read 410, write 92, destructive 40, external 354, unknown 3 |
| Legacy capability, v0.2 derived | read 400, write 89, destructive 40, external 367, unknown 3 |
| Effect, v0.2 | read 695, write 159, destructive 40, unknown 5 |
| Reach, v0.2 | local 501, external 398, unknown 0 |

13 tools changed legacy class, all read or write to external. In v0.1 a
leading read/write verb returned early and the external cue never ran.
Examples: `get_news`, `get_web_search_summaries` and
`list_packages` (webmcp-today) are now read + external; `claim_task` and
`create_task` on an escrow marketplace are write + external. These match
the manual reviewer's external-dimension disagreements from the scan
report, which is the point of the split: 354 v0.1 "external" tools were
hiding their effect, and the effect view now shows 695 reads against 159
writes.

Effect unknown is 5, not 3: two tools have unknown effect but external
reach, so their derived legacy class is external. The two-axis view
surfaces uncertainty the headline class concealed.

Reach unknown is 0 because the heuristic defaults to local at low
confidence when no external cue exists. That is a deliberate, recorded
guess, and reach confidence says so per tool. It should not be quoted as
"398 tools reach outside" without the confidence split.

## Findings before and after

Parameter findings now use description context, per the scan report:

| Finding kind | Before | After |
|---|---:|---:|
| unannotated | 416 | 416 |
| broad_free_form_params | 18 | 5 |
| destructive_without_annotation | 11 | 11 |
| unknown_capability | 3 | 5 |
| suspicious_description | 2 | 2 |
| Total | 450 | 439 |

The 13 removed broad-parameter findings are the documented false
positives: 10 cgraph tools whose `additionalProperties: true` sits
alongside documented typed properties, and 3 ensmcp tools whose `code`
parameter is a measure code with no execution context. The 5 remaining
are `query_sql` (free-form `sql`), two `expression` parameters with
evaluation context, and two cgraph tools with arbitrary additional
properties and no documented properties. Ambiguous parameter names
(`code`, `expression`) now flag only with execution context in the tool
name, tool description or parameter description; strong names (`sql`,
`command`, `shell`, `script`, `exec`, `eval`) still flag on name alone.

## ragsearch example

Regenerated under v0.2: 4 tools, effect read 4, reach local 4, annotated
4 of 4, 0 findings. Capability hash changed because the hash now covers
both axes: `514c3074...` (was `7673cd7e...` under v0.1).
