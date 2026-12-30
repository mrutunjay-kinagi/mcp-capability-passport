# HTTP transport validation, 2026-12-30

`mcp-passport scan --url` was validated against real remote servers from
the official MCP Registry. Selection: the first registry page of
latest-version entries, streamable-http remotes with no required headers
in registry metadata, one per domain, first 18 attempted. This is a
transport smoke test, not an ecosystem sample: alphabetical registry
order is not random, and no denominator claim should be made from it.

Result: 10 scanned, 8 failed, 167 tools. Every scan was initialize plus
`tools/list` only. No tool was called and no credentials were supplied.

| Server | Tools | Effect R/W/D/U | Annotated | Findings | Total ms |
|---|---:|---|---:|---:|---:|
| ac.colleague/meeting-polls | 15 | 7/3/5/0 | 15 | 0 | 12252 |
| ac.compare/air-conditioners | 43 | 43/0/0/0 | 43 | 0 | 10385 |
| ac.mizan/registry | 6 | 6/0/0/0 | 6 | 0 | 10190 |
| ac.newscience/biotech-acquisitions-2026 | 1 | 1/0/0/0 | 1 | 0 | 13356 |
| ac.tandem/docs-mcp | 13 | 9/1/0/3 | 13 | 3 | 20738 |
| academy.ase/periodic-system | 4 | 2/0/0/2 | 0 | 6 | 21971 |
| academy.jasonlau/classes | 6 | 5/1/0/0 | 6 | 0 | 15059 |
| ad.getle/leads | 35 | 20/14/1/0 | 35 | 0 | 10677 |
| ad.inside/inside-ads | 3 | 2/1/0/0 | 0 | 3 | 19097 |
| ad.pantheon/mcp | 41 | 26/15/0/0 | 41 | 0 | 16209 |

Failures: 7 servers returned HTTP 401 during initialize despite registry
metadata declaring no required headers (ac.anticheat/ocean-anticheat,
ac.inference.sh/mcp, ac.snag/snag, academy.careercopilot/career-co-pilot,
academy.mycontent/google-ads, academy.serviceengineer/se-ai,
ad.apogee/apogee). One closed the connection without a response
(academy.apexai/apex-ai-academy). The 401s are a registry metadata
quality signal, and the scanner error names the fix: supply a token via
`--auth-env ENV_VAR_NAME`.

Notes:

- Reach is external for every tool on a remote server, by design:
  arguments and results leave the local environment whatever the
  annotations claim. Effect still comes from annotations or heuristics.
- Remote servers in this smoke test annotate far better than the stdio
  sample: 160 of 167 tools annotated. Do not generalize; alphabetical
  first-page selection is biased and small.
- Scan times of 10 to 22 seconds include proxy and network latency from
  the scan environment plus a notification round trip. Phase timings are
  recorded per passport under `scan.timings_ms`.
- Passports and raw results: `reports/http-validation/`.
