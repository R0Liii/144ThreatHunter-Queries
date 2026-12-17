# How this repo works

## Automated hunt publishing

1. Dot checks live sources every two hours. The supplementary `intel` branch is populated
   separately by `collect.yml`. Check current reporting even if that branch has not changed.
2. Each new qualifying observation gets its own branch and draft against `main`. Use
   `hunt/cloud/YYYY-MM-DD-NNNN` with the Eastern date and the four-digit hunt number.
   The `daily-hunt` label identifies the queue. Several entries per day are allowed.
3. GitHub validates the draft and its source links. The trusted release job accepts only
   eligible, same-repository owner drafts and regenerates the public files. It verifies the
   prepared revision, checks for holds, and merges each qualifying change separately.
4. `publish.yml` updates the public feed. No social post is part of this process.
   To stop a pending release, apply `hold` or `do-not-merge`. The existing housekeeping
   job closes stale drafts.

## Local commands

```bash
pip install -r tests/kql/requirements.txt
npm ci --prefix tests/kql --ignore-scripts
python tests/kql/replay.py --require-all
python -m pipeline.validate            # check every hunt
python -m pipeline.validate --check-links hunts/2026/<folder>
python -m pipeline.render              # rebuild READMEs, indexes, feed
python -m pipeline.collect --store intel/intel.json
python -m pipeline.triage --store intel/intel.json
python -m pipeline.new_hunt spec.json  # create a hunt from a JSON spec
```

## Writing a hunt by hand

Copy an existing folder under `hunts/<year>/`, rename it `YYYY-MM-DD-short-name`, edit
`hunt.yml` (see `schema/hunt.schema.json`), `query.kql`, [examples.json](tests/kql/README.md) and optionally `query.sigma.yml`,
then run validation, replay and rendering as described above.

## Source policy

Every hunt links its sources. Personal-use or non-redistributable sources (for example
Ransomware.live) are listed under `research_only` in `pipeline/source_policy.yml`: agents may
use them as leads, but the checker fails any hunt, README or LinkedIn draft that mentions them.
Open data such as CISA KEV and abuse.ch Feodo Tracker (CC0) is fine to cite.

## Website

`site/hunts-section.html` is a block for 144company.com/cyber that lists the latest hunts from
`feed/hunts.json`. It needs the repo to be public.
