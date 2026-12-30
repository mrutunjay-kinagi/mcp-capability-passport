# Contributing

Thanks for helping make MCP capability evidence better.

## Setup

```bash
git clone https://github.com/mrutunjay-kinagi/mcp-capability-passport
cd mcp-capability-passport
python3 -m venv .venv && .venv/bin/pip install pytest
PYTHONPATH=src .venv/bin/python -m pytest -q
```

The CLI is stdlib-only with zero runtime dependencies. Please keep it
that way; optional extras are the escape hatch, discussed in
`docs/signing.md`.

## What good contributions look like

- Classification fixes with a real tool as evidence: server name, tool
  name, description, annotations, expected effect and reach, and why.
  Add a test case next to the scan-100 cases in `tests/`.
- Transport robustness: servers that break initialize, pagination, SSE
  parsing or session handling. Include the failure mode, not just a fix.
- Findings precision: false positives with the passport snippet that
  triggered them.
- Docs that state denominators and limits plainly.

## Rules of the house

- Never call tools on scanned servers in tests or scripts. tools/list
  only. Test fixtures must fail loudly if a tool call is attempted.
- No safety scores, grades or green-means-safe coloring anywhere. Counts,
  coverage, hashes, reasons and confidence only.
- Claims need denominators. If a number comes from a sample, say which
  sample and what was excluded.
- No em dashes in documentation. Plain hyphens and commas carry the load.
- Secrets never enter passports, tests, fixtures or issues. Auth is
  referenced by environment variable name only.

## Reporting classification disagreements

Open a classification issue with the tool evidence above. Disagreements
are the most valuable input this project gets; the scan-100 manual
review changed the schema because of them.
