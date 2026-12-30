# Changelog

## 0.2.0 (unreleased, prepared 2026-12-30)

- Schema v0.2: tools classified on two axes, effect (read, write,
  destructive, unknown) and reach (local, external, unknown), each with
  confidence and reasons. The v0.1 headline class is kept as a derived
  `capability` field. See `docs/schema.md`.
- Diff flags effect escalation and reach escalation separately, reads
  approval records, and fails on expired approvals. Diffing a v0.1
  approved passport against a v0.2 scan does not flag migration noise.
- Streamable HTTP transport: `scan --url`, session headers, SSE
  responses, auth via `--auth-env` and `--header-env` environment
  references. Secrets are never recorded in passports.
- Scan phase timings recorded in passport metadata; package-runner
  download time is labelled inside the startup phase, and timeout
  errors name the phase that timed out.
- Policy profiles: `check --policy read-only-local|no-destructive|
  no-external-write|annotated-only` or a custom policy JSON file.
- Approval records: `approve` writes an approved passport with
  approver, approved_at, expires_at, scope and the approved hash.
- `suggest-annotations` emits patch-ready MCP annotation suggestions
  per tool with confidence and reasons.
- `badge` renders a static SVG with capability counts, annotation
  coverage and short hash. Never a safety score.
- `summary` renders a Markdown table for CI job summaries.
- GitHub Action (`action.yml`) with scan, policy check, diff gate,
  job summary and artifact upload.
- Parameter findings use description context: ambiguous names like
  `code` and `expression` flag only with execution context, and
  documented flexible schemas no longer flag. Broad-parameter findings
  on the scan-100 corpus fell from 18 to 5.
- Reclassified the 51 scan-100 passports under v0.2; originals kept in
  `reports/scans-100-v01/`.

## 0.1.0 (2026-12-29, private prototype)

- Stdio scanner: initialize plus tools/list only, never calls a tool,
  cleaned environment, pagination, timeouts.
- Passport schema v0.1 with single capability class, per-tool hashes,
  findings, and diff with escalation detection.
- Validated on ragsearch and 11 public servers, then a seeded
  stratified scan of 100 registry servers.
