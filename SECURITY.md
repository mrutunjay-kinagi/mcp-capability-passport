# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub private
vulnerability reporting on this repository, rather than a public issue.
Include the version, a reproduction, and the impact you see. We aim to
acknowledge within a few days.

## Scope notes

- Scanning a stdio MCP server executes its code locally. That is
  inherent to the tool and documented in the README; it is not itself a
  vulnerability. Escapes from the cleaned-environment guarantees are:
  credentials leaking into a scanned server's environment, secrets being
  recorded in a passport, or the scanner calling a tool.
- Auth tokens for HTTP scans are read from environment variables named
  by the operator and must never appear in passport output, logs or
  error messages. Any path that records them is a vulnerability.
- A passport records declared capability. A server lying in its
  descriptions or annotations is a known limit, documented in the
  README, not a vulnerability in this tool. Ways to make the scanner
  misrecord what a server declared are in scope.
