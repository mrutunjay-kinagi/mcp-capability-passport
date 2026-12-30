# Spike: capability passports for agent skill folders

Status: experimental note plus a throwaway script
(`scripts/skills_passport_spike.py`). Not part of the CLI, not a
commitment. Written 2026-12-30 after the main launch package.

## Idea

Agent skills are folders: a SKILL.md with instructions, optional
scripts, references and assets. They have the same approval problem as
MCP servers. A team installs a skill because the README sounds useful;
the skill may instruct the agent to run shell commands, call external
APIs, or edit files, and a later update can change those instructions
silently.

The passport pattern transfers directly:

- Hash every file in the skill folder, with SKILL.md frontmatter and
  body hashed separately so instruction changes are visible.
- Treat each bundled script as a pseudo-tool: classify effect and reach
  from its name, shebang, imports and obvious network or filesystem
  calls, with reasons and confidence.
- Scan SKILL.md text for instruction-like phrases, external URLs, and
  commands the agent is told to run.
- Diff two skill-folder passports in CI, same as MCP passports.
- Policy profiles apply unchanged: read-only-local skills for
  documentation helpers, no-external-write for anything unreviewed.

## What the spike does

`scripts/skills_passport_spike.py <skill-dir>` emits a JSON passport:
file hashes, pseudo-tool classifications for scripts, findings for
instruction phrases and URLs in SKILL.md, and an overall hash. It
reuses the core classifier. It executes nothing.

## Open questions before this becomes a feature

- Skill formats are not standardised across agent harnesses; frontmatter
  fields differ. A lowest-common-denominator parser may misread intent.
- Static script classification is weaker than MCP annotation evidence.
  A Python script can do anything; name and import heuristics will have
  a higher disagreement rate, which must be measured before claims.
- Distribution: skill authors are even more long-tail than MCP
  maintainers. The buyer is still the approving team.

Decision: revisit only if the MCP launch hits its commitment metrics.
The core (hash, classify, diff, policy, approve) is shared, so the
marginal cost stays low if the signal appears.
