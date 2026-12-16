# py3-bio
[![Build and Push Docker Image](https://github.com/broadinstitute/py3-bio/actions/workflows/docker-build.yml/badge.svg)](https://github.com/broadinstitute/py3-bio/actions/workflows/docker-build.yml)
[![Quay.io](https://img.shields.io/badge/quay.io-py3--bio-blue)](https://quay.io/repository/broadinstitute/py3-bio?tab=tags&tag=latest)
[![Docker Hub](https://img.shields.io/badge/docker.io-py3--bio-blue)](https://hub.docker.com/r/broadinstitute/py3-bio/tags)

This builds a docker container with just Python3 and commonly used bioinformatic Python packages, including biopython, pysam, dash/pandas/numpy/scipy, etc (see requirements.txt for full list).

## Responding to a failed vulnerability scan

A daily scheduled workflow (09:00 UTC) runs Trivy against the **published**
`quay.io/broadinstitute/py3-bio:latest`. It does not rebuild first. So a red scan almost
always means Debian or PyPI shipped a security update and the published image has drifted
behind it — not that anything in this repo is wrong.

**To fix it:** merge a PR that sets `ARG REBUILD_EPOCH` in the `Dockerfile` to the current
UTC time. Docker caches a `RUN` layer by its command string, not by what the command
downloads, so the cached apt and pip layers keep serving old packages. Changing the ARG
changes the cache key of the apt layer and every layer after it, so the PR's build runs
`apt-get upgrade` and `pip install` against the current archives. The PR's `build` and
`scan` checks show whether that cleared the finding before anything is republished, and
the commit records when the refetch happened.

Normally you do not write that PR yourself.

### Automated response (`cve-autofix.yml`)

When a scan of `latest` fails on `main`, `docker-build.yml` hands off to `cve-autofix.yml`:

1. **`epoch-pr` job, no LLM.** It asks, inside the published image, whether the fixed
   version of each finding is already in the apt index or on PyPI. If any is, it opens a PR
   (labeled `cve-fix`, on a `cve-fix-*` branch) that changes only the `REBUILD_EPOCH` value
   and lists the findings it expects to clear. Its title names what it fixes, e.g.
   `Auto-fix shadow (CVE-2026-150246)`. The PR is opened with auto-merge on, so it **merges
   itself, and republishes `latest`, once its `build` and `scan` checks pass**. Nothing is
   republished while either check is failing. If auto-merge could not be enabled, a comment
   on the PR says so and it waits for you.
2. **Findings a refetch would not clear** (waiting on Debian or PyPI, capped by another
   package's requirement, or a vendored copy) go to Claude (Sonnet 5.5 on Vertex AI), which
   files one `cve`-labeled issue per new CVE.
3. **Every open `cve` issue is re-checked on each red scan**, without an LLM. An issue whose
   fix is not published yet gets a `waiting-upstream` label and one comment; the label comes
   off when that changes. If any issue can be fixed by editing `requirements.txt` or
   `.trivyignore.yaml`, a second Claude run proposes one PR that fixes as many as it can. The
   PR body lists what it closes, what it fixes only in part ("Still open after this"), and
   what it left alone and why ("Not assessed"). If nothing can be fixed, it uploads a
   `cve-fix-decision-log` artifact instead. A maintainer comment on a `cve` issue steers the
   next run.

The Claude runs have read-only tokens. Separate jobs file the issues and open the PR, and
the PR job re-checks the proposal first: the patch may only change the text of
`requirements.txt` and `.trivyignore.yaml`, and the body may only close an issue (as a
`Closes #N` line) when every finding of that issue is one those edits can address. An issue
with anything left over stays open, because a closed issue is never triaged again. A newer
Claude PR that closes everything an older one covers gets the older one labeled
`superseded`. No job closes an issue or a PR; that is always yours.

A red scan of `latest` also opens a `scan-red` issue titled with the affected packages and
CVEs (`Scan red: shadow (CVE-2026-150246)`), listing the findings, with a link to the epoch
PR. The next clean scan of `latest` — normally the build that runs when that PR
is merged — closes the issue with a comment.

Only one epoch PR is kept in play:

- While one is open with passing or pending checks, no other is opened. Merging it rebuilds
  on `main` without any cached layer, so it picks up everything published up to the merge.
- If its checks **failed**, re-running them does not help: the branch rebuilds from its own
  layer cache and fetches nothing new. When a later scan finds something more that a
  refetch would clear, a new PR is opened and the old one is labeled `superseded`. Nothing
  is closed automatically.
- The `scan` check fails on *any* fixable HIGH/CRITICAL finding, so an epoch PR stays red
  while some other finding is still waiting on Debian or PyPI. The PR body lists those
  under "Not cleared by this PR".

Credentials: the PRs need secrets `AUTOFIX_APP_ID` and `AUTOFIX_APP_PRIVATE_KEY`, for a
GitHub App installed on this repo with Contents, Pull requests and Issues read/write.
App-authored pushes trigger the required `build`/`scan` checks; `GITHUB_TOKEN` pushes would
not. Claude triage needs repo variables `GCP_WIP_PROVIDER`, `GCP_SA_EMAIL` and
`GCP_PROJECT_ID`, for a service account with Vertex AI access through Workload Identity
Federation. Any part whose credentials are missing logs a warning and skips.

To test without waiting for a real failure, dispatch *CVE Auto-fix* directly:

- `force_epoch_pr` opens an epoch PR even when the scan is clean. To test from a feature
  branch, dispatch with that branch as the ref and set `pr_base` to the same branch. A
  forced PR is not set to auto-merge unless you also pass `auto_merge`.
- `test_cve_id` runs Claude triage on one CVE; add `dry_run` to file no issue. A test run
  never reaches the fix-PR jobs.
- `force_fix_pr` runs the fix-PR agent against the open `cve` issues even when none is
  classified as fixable.

### Do not "fix" a CVE by editing the Dockerfile apt line

`apt-get upgrade -y` already upgrades *every* installed package. Package names listed
after it do nothing. Earlier "Upgrade X to patch CVE-Y" commits appeared to work only
because editing the line changed the `RUN` string and invalidated the cached apt layer.
`REBUILD_EPOCH` does the same thing honestly and leaves no misleading diff.

### Triaging a finding that a refetch does not clear

`ignore-unfixed: true` is set, so anything reported already has a fix available upstream. If a
refetch does not clear it, the finding is either genuinely applicable or genuinely
inapplicable — decide which, then:

| Situation | Where it goes |
|---|---|
| Class-level architectural mitigation (true for every CVE of this shape, now and later) | `.trivy-ignore-policy.rego` — add a documented section |
| One-off false positive (e.g. an SBOM misattribution) | `.trivyignore.yaml` — with `expired_at` and a `statement` |

Both files are applied by the workflow's Trivy steps. To test a change locally without
waiting for CI (`trivy` reads the registry directly, no Docker daemon needed):

```bash
trivy image --ignore-policy .trivy-ignore-policy.rego --ignorefile .trivyignore.yaml \
            --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 \
            quay.io/broadinstitute/py3-bio:latest
```

### Image tags

`latest` tracks `main` and is republished only when `main` changes, so every published
`latest` corresponds to a commit. The `0.1.x` tags are immutable — pin those if you need
reproducibility.

### Docker Hub copy

Quay is the primary registry. The `deploy-to-dockerhub` job also copies the `0.1.x`
release tags and `latest` (no branch tags) to `docker.io/broadinstitute/py3-bio`. Terra
rewrites Docker Hub references to `mirror.gcr.io`, which VMs without an external IP can
reach, so tasks using the Docker Hub image can run with `noAddress: true`. For each release
tag, the job then pulls the image through `mirror.gcr.io` to warm Google's cache; that step
only warns on failure.

The Docker Hub tags are **OCI image indexes** wrapping the same Docker v2 amd64/arm64
manifests, not the Docker manifest lists on Quay. Through `mirror.gcr.io`, Cromwell can only
resolve an OCI index's digest, and without a digest it turns call caching off
([viral-ngs#1163](https://github.com/broadinstitute/viral-ngs/issues/1163)). So the digests
differ between Quay and Docker Hub, but the per-platform images are identical.

The job runs only when the repo variable `DOCKERHUB_IMAGE` is set (here,
`broadinstitute/py3-bio`), with the secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`.
Repos copied from this template skip it until they set the variable.
