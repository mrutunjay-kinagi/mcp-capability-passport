# Launch checklist

Everything below is prepared. Nothing has been published. Each item is
a click or decision only Mrutunjay can make, in order.

## Decisions before clicking

1. Confirm version 0.2.0 and the README claims. Evidence summary uses
   only the safe claims from `reports/scan-100-2026-12-30.md`.
2. Confirm the badge wording: counts, annotation coverage, hash. No
   score, no grade, no green.
3. Decide whether reports/ ships in the public repo as-is. It contains
   passports naming scanned servers and their findings, which is the
   evidence base. Recommendation: ship it; the disagreement data is the
   credibility.

## GitHub clicks

4. Rename default branch: repo Settings, Branches, rename `master` to
   `main`, then delete the duplicate branch. Until then both branches
   carry the same snapshot. Note: renaming changes the default branch
   for clones; do it before announcing any URL.
5. Set repository description:
   `Know Your Agent for MCP: scan servers, hash tool capabilities, and detect rug-pull changes.`
6. Set topics: `mcp`, `model-context-protocol`, `ai-agents`,
   `agent-security`, `know-your-agent`, `capability-passport`,
   `rug-pull`, `ci`, `python`.
7. Enable private vulnerability reporting: Settings, Security, Private
   vulnerability reporting. SECURITY.md already points there.
8. Enable Issues if not already on. Templates are in
   `.github/ISSUE_TEMPLATE/`.
9. Flip visibility to public: Settings, General, Danger Zone, Change
   visibility. This is the point of no return for the reports data.
10. Tag the release: `v0.2.0` on main, with CHANGELOG 0.2.0 notes as
    the release body. The Action example references `@v0.2.0`; also
    consider a moving `v0` tag for Action consumers.
11. Verify the Action on a real GitHub-hosted runner after going
    public: open a test PR in a scratch repo using
    `examples/passport-workflow.yml`, confirm scan, policy, diff,
    summary and artifact steps. Local simulation passed; hosted
    validation has not run.

## PyPI clicks

12. Create the PyPI project via Trusted Publishing: PyPI account,
    Publishing, add a pending publisher with project name
    `mcp-capability-passport`, owner `mrutunjay-kinagi`, repository
    `mcp-capability-passport`, workflow filename of the publish
    workflow, environment `pypi`. A publish workflow still needs to be
    added and approved before this works; alternatively upload the
    locally built dist with twine using an API token scoped to the
    project. Local build check passed for sdist and wheel; nothing was
    uploaded.
13. After first upload, verify `pip install mcp-capability-passport`
    in a clean environment and `mcp-passport --version` prints 0.2.0.

## Announcement clicks

14. Review drafts in `docs/launch-drafts.md`. Post Show HN first, then
    X and LinkedIn, in your own voice. Do not add claims beyond the
    safe list.
15. Maintainer outreach: pick 5 silent servers from the scan-100 data,
    generate suggestions with
    `mcp-passport suggest-annotations <passport> --only-unannotated`,
    and open friendly PRs or issues. This is the distribution loop and
    the first commitment metric.
16. Start the 14-day commitment clock from `docs/validation.md` on the
    day of the Show HN post: 5 Action/badge adoptions, 3 team
    monitoring asks, 1 paid conversation, 20 qualified emails.

## Explicitly not done

- No signing claim anywhere. `docs/signing.md` is a design note.
- No hosted monitor, allowlist service or pricing page.
- No outreach sent, nothing posted, repo still private at preparation
  time.
