# Automated hunt playbook

Dot checks for new, well-sourced defensive observations every two hours.
Open one draft per qualifying hunt. GitHub Actions handles validation and publication.
Each check can produce several hunts or none.

## 1. Set up

```bash
pip install -r requirements.txt
git fetch origin intel && git worktree add intel origin/intel   # intel store from collect.yml
python -m pipeline.triage --store intel/intel.json --top 15
```

If the intel branch is missing or empty, use web search for threats from the last 72 hours
(CISA KEV additions, CISA advisories, vendor incident write-ups) instead.

Check live reporting, the current feed, active drafts and recent closed PRs on every run.
Skip duplicate coverage and respect closed drafts and holds. Today's date alone never
disqualifies a new, independently useful observation.

## 2. Select observations

Use these priorities for each candidate:
- confirmed exploitation in the wild (CISA KEV, vendor incident reports) over theoretical bugs;
- observable host, identity, email or network behavior that Defender XDR or Sentinel tables
  record (process, file, registry, network, sign-in, email events);
- broad exposure (common enterprise products) and recency;
- not already covered by a hunt in `hunts/`.

## 3. Research

Read the lead, then the vendor advisory, CISA advisory and any technical write-up with
behavior or indicators. Rules:
- Every factual claim must come from a page you actually opened. List only those pages in
  `sources`, primary sources first. Never invent CVEs, actors, file names or indicators.
- **Source policy:** domains under `research_only` in `pipeline/source_policy.yml` (for example
  Ransomware.live) may be read as leads but must never be cited, linked, quoted or named in
  published material. Find a publishable source for each claim.
  CISA KEV, CISA advisories and abuse.ch (Feodo Tracker, CC0) are fine.
- Do not copy vendor detection logic verbatim; write your own and link theirs.

## 4. Prepare each draft

Use the current Eastern date. Reserve an unused `TH-YYYY-NNNN` across the feed and pending
or closed drafts. Create `hunt/cloud/YYYY-MM-DD-NNNN` from the latest `main`. Use a distinct
folder under `hunts/YYYY/YYYY-MM-DD-slug/`. The date and ID must match the branch.

- Add `hunt.yml` using the repository schema and `query.kql` for a bounded read-only log query.
  Include source citations, false positives, tuning and triage. Use `experimental` and `syntax`.
- Write `examples.json` alongside each query. Follow [the fixture guide](tests/kql/README.md)
  and use only invented events. Supply a matching case, realistic near miss, time or grouping boundary
  and stale case. Check the declared table fields against `tests/kql/schemas.json`. Report missing
  schema coverage separately. Keep it outside a cloud hunt draft.
- Include `query.sigma.yml` only when it represents the same logic.
- Leave generated files to the release workflow. Do not add social content or edit other hunts.

## 5. Verify publication

Open a draft against `main` and apply `daily-hunt`. Verify validation of the exact revision.
Correct a recoverable issue on its own branch. Respect `hold`, `do-not-merge` and requested
changes. Leave merges to the release job. Verify the public feed before reporting a hunt
as published. Recheck pending drafts on the next run.
