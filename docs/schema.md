# Passport schema

## v0.2 (current)

Each tool is classified on two independent axes, because one headline
class cannot carry both mutation and locality. The 100-server scan
showed this directly: most manual-review disagreements were tools that
read from outside (read + external) or wrote outside (write + external).

- `effect`: `read`, `write`, `destructive` or `unknown`. Does the tool
  mutate state?
- `reach`: `local`, `external` or `unknown`. Does it leave the local
  environment? Tools on a remote HTTP server are always `external`,
  because arguments and results travel to a third-party machine whatever
  the annotations claim about the tool's own domain.

Each axis carries `effect_confidence` / `reach_confidence`
(high, medium, low) and `effect_reasons` / `reach_reasons`. Annotations
win over heuristics per axis. Absent hints are treated as no claim, not
as the MCP specification defaults, because servers that set only
`readOnlyHint` plainly intend a local read.

The v0.1 headline class remains as a derived `capability` field:
destructive wins, then external, then effect. Summary counts exist for
all three views (`by_effect`, `by_reach`, `by_capability`) plus
`annotated_tools` and `annotation_coverage`.

`capability_hash` covers name, tool hash, effect, reach and derived
capability per tool. `tool_hash` covers name, description, input schema
and annotations, canonicalised. Scan phase timings live under `scan`
when the passport came from a live scan.

An `approval` block may be present on an approved passport: approver,
approved_at, expires_at, scope, and the capability hash approved. See
`mcp-passport approve`. It is a review record, not a signature.

## Migration from v0.1

- Old passports remain readable. `diff`, `check`, `badge` and `summary`
  derive axes from the v0.1 class when axes are absent:
  read/write/destructive map to that effect with local reach, external
  maps to unknown effect with external reach, unknown maps to unknown
  on both axes.
- Diffing a v0.1 approved passport against a v0.2 scan does not flag
  migration noise. Axis comparison applies only when both sides recorded
  axes; tool hashes and the derived class always compare.
- Reclassifying the 51 scan-100 passports under v0.2 changed the legacy
  class of 13 of 899 tools, all toward external, matching the manual
  review. See `reports/schema-v02-reclassification.md`.
- Capability hashes are not comparable across schema versions, because
  v0.2 hashes both axes. Re-approve after upgrading; the diff output
  will show the class-level truth either way.
