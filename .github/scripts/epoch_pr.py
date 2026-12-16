#!/usr/bin/env python3
"""Decide whether a red scan of `latest` should become a REBUILD_EPOCH bump PR.

Runs in cve-autofix.yml's `epoch-pr` job, after probe-fix-availability.py and with no
LLM involved. It reads the probe's verdict per finding and the open auto-fix PRs, then:

  - sorts the gate's findings (fixable HIGH/CRITICAL) into those a refetch would clear
    (the fixed version is already in the apt index or on PyPI) and the rest;
  - decides whether to open an epoch PR, and which open ones the new PR supersedes;
  - if opening, rewrites the one `ARG REBUILD_EPOCH=` line in the Dockerfile and writes
    the PR title and body.

The workflow does the git and GitHub writes. Nothing here talks to the network.
"""

import argparse
import json
import os
import re
import sys

# Fix shapes from probe-fix-availability.py that a fresh `apt-get upgrade` and
# `pip install` pick up by themselves: the fixed version is published and nothing
# installed excludes it.
REFETCH_SHAPES = {"rebuild", "requirements-floor"}
# Same severities as the gating Trivy step in docker-build.yml.
GATE_SEVERITIES = {"HIGH", "CRITICAL"}

BRANCH_PREFIX = "cve-fix-"
SUPERSEDED_LABEL = "superseded"
# Written into every epoch PR body. Marks the PR as an epoch PR and records what its
# build was expected to fetch, so a later run can tell whether a new bump adds anything.
MARKER_RE = re.compile(r"<!-- rebuild-epoch-refetch:(.*?)-->", re.S)
ARG_RE = re.compile(r"^(ARG REBUILD_EPOCH=)\S+[ \t]*$", re.M)
EPOCH_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

FAILED_CONCLUSIONS = {"FAILURE", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED", "STARTUP_FAILURE"}
FAILED_STATES = {"FAILURE", "ERROR"}


def key(f):
    return f"{f.get('cve')}/{f.get('pkg')}"


def route(doc):
    """Split the probe's findings into (refetch, other, triage_ids).

    `other` is every gate finding a refetch would not clear: waiting on Debian or
    PyPI, constrained, vendored, or unverified. `triage_ids` are the CVEs with at least
    one such finding; those go to the Claude tier.
    """
    refetch, other = [], []
    for f in doc.get("findings") or []:
        if f.get("severity") not in GATE_SEVERITIES or not (f.get("fixed") or "").strip():
            continue
        (refetch if f.get("fix_shape") in REFETCH_SHAPES else other).append(f)
    return refetch, other, sorted({f["cve"] for f in other})


def recorded_keys(body):
    m = MARKER_RE.search(body or "")
    return None if m is None else set(m.group(1).split())


def epoch_prs(prs):
    """Open epoch PRs this pipeline opened, oldest first. A maintainer's own PR that
    happens to carry the cve-fix label is not on a cve-fix-* branch and is left alone."""
    out = []
    for pr in prs or []:
        labels = {(lb.get("name") if isinstance(lb, dict) else lb) for lb in pr.get("labels") or []}
        if not (pr.get("headRefName") or "").startswith(BRANCH_PREFIX):
            continue
        if SUPERSEDED_LABEL in labels or recorded_keys(pr.get("body")) is None:
            continue
        out.append(pr)
    return sorted(out, key=lambda p: p["number"])


def checks_failing(pr):
    """True only for a check that finished badly. Pending, missing or null is not failing."""
    for c in pr.get("statusCheckRollup") or []:
        if not isinstance(c, dict):
            continue
        if (c.get("conclusion") or "").upper() in FAILED_CONCLUSIONS:
            return True
        if (c.get("state") or "").upper() in FAILED_STATES:
            return True
    return False


def decide(keys, prs, force=False):
    """Return (action, supersedes, reason). action is "open" or "none".

    One open epoch PR is enough: merging it rebuilds on main without any cache, which
    fetches everything published up to the merge, not only what the PR listed. So an
    open PR whose checks are passing or pending is never replaced.

    A PR whose checks failed is different. Re-running its CI rebuilds from the branch's
    own layer cache and fetches nothing, so the only way forward is a new epoch value.
    That is worth doing only when today's refetch set has something the stuck PR's
    build could not have fetched; otherwise the replacement would fail the same way.
    """
    keys = set(keys)
    mine = epoch_prs(prs)
    if not keys and not force:
        return "none", [], "no finding that a refetch would clear"
    if not mine:
        return "open", [], "no open epoch PR"
    healthy = [p for p in mine if not checks_failing(p)]
    if healthy:
        n = healthy[-1]["number"]
        return "none", [], f"#{n} is open with passing or pending checks; merging it refetches everything published since"
    covered = set().union(*(recorded_keys(p.get("body")) for p in mine))
    numbers = [p["number"] for p in mine]
    if force or not keys <= covered:
        return "open", numbers, "open epoch PR has failing checks and today's refetch set has more than it covered"
    return "none", [], f"#{numbers[-1]} has failing checks and already covers today's refetch set; it needs a maintainer"


def bump(dockerfile_text, epoch):
    if not EPOCH_RE.match(epoch):
        raise ValueError(f"epoch is not a UTC datetime like 2026-01-31T09:00:00Z: {epoch!r}")
    found = ARG_RE.findall(dockerfile_text)
    if len(found) != 1:
        raise ValueError(f"expected exactly one 'ARG REBUILD_EPOCH=' line, found {len(found)}")
    return ARG_RE.sub(lambda m: m.group(1) + epoch, dockerfile_text)


def cell(v):
    return str(v if v not in (None, "") else "n/a").replace("|", "\\|").replace("\n", " ")


def evidence(f):
    if f.get("fix_shape") == "rebuild":
        return f"apt candidate `{cell(f.get('apt_candidate'))}`"
    if f.get("fix_shape") == "requirements-floor":
        return "fixed version is on PyPI and no installed requirement excludes it"
    return f"`{cell(f.get('fix_shape'))}`"


def table(findings):
    rows = ["| CVE | Severity | Package | Installed | Fixed | Probe |", "|---|---|---|---|---|---|"]
    for f in sorted(findings, key=key):
        rows.append(f"| {cell(f.get('cve'))} | {cell(f.get('severity'))} | `{cell(f.get('pkg'))}` "
                    f"| {cell(f.get('installed'))} | {cell(f.get('fixed'))} | {evidence(f)} |")
    return "\n".join(rows)


def _some(names, limit=3):
    return ", ".join(names[:limit]) + (f" +{len(names) - limit} more" if len(names) > limit else "")


def title(refetch):
    """Name what is fixed, not how: every epoch PR is the same one-line bump.

    Packages go by their source package (`shadow` for `passwd` and `login.defs`), so
    several binaries of one upstream read as one name.
    """
    ids = sorted({f["cve"] for f in refetch})
    if not ids:
        return "Auto-fix: refetch apt and pip packages"
    names = sorted({f.get("src") or f.get("pkg") or "?" for f in refetch})
    return f"Auto-fix {_some(names)} ({_some(ids)})"


def body(refetch, other, epoch, run_url, supersedes, probe_ok):
    out = [
        f"Sets `ARG REBUILD_EPOCH` in the `Dockerfile` to `{epoch}`. That changes the cache key of the apt "
        "layer, so this PR's build runs `apt-get upgrade` and `pip install` against the current archives "
        "instead of reusing cached layers. No other line changes.",
        "",
        "The `build` and `scan` checks on this PR are the proof that the refetch cleared the findings. "
        "Merging republishes `latest`.",
        "",
    ]
    if not probe_ok:
        out += ["> The fix availability probe failed in this run, so the findings below are not listed. "
                "The `scan` check still shows whether the refetch was enough.", ""]
    if refetch:
        out += ["## What the refetch should clear", "", table(refetch), ""]
    elif probe_ok:
        out += ["No finding was listed as needing a refetch; this run was forced by dispatch.", ""]
    if other:
        out += ["## Not cleared by this PR", "",
                "The `scan` check stays red while any of these remain. They go to the Claude triage tier.",
                "", table(other), ""]
    if supersedes:
        out += ["Supersedes " + ", ".join(f"#{n}" for n in supersedes) + ".", ""]
    out += ["---", "",
            f"*Opened by the `epoch-pr` job of `cve-autofix.yml` ([run]({run_url})). No LLM was involved.*", "",
            "<!-- rebuild-epoch-refetch: " + " ".join(sorted(key(f) for f in refetch)) + " -->"]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--probe", required=True, help="fix-availability.json; a missing file means the probe failed")
    ap.add_argument("--prs", required=True, help="gh pr list --json number,headRefName,body,labels,statusCheckRollup")
    ap.add_argument("--dockerfile", default="Dockerfile")
    ap.add_argument("--epoch", required=True)
    ap.add_argument("--run-url", default="")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--force", action="store_true", help="open a PR even when no finding needs a refetch")
    a = ap.parse_args()

    with open(a.prs) as fh:
        prs = json.load(fh)
    probe_ok = os.path.exists(a.probe)
    if probe_ok:
        with open(a.probe) as fh:
            refetch, other, triage_ids = route(json.load(fh))
        force = a.force
    else:
        # Without the probe nothing says what a refetch would clear. A bump is cheap
        # and its own CI is the proof, so open one unless an epoch PR is already open.
        refetch, other, triage_ids = [], [], []
        force = a.force or not epoch_prs(prs)

    action, supersedes, reason = decide({key(f) for f in refetch}, prs, force=force)
    os.makedirs(a.out_dir, exist_ok=True)
    if action == "open":
        with open(a.dockerfile) as fh:
            text = bump(fh.read(), a.epoch)
        with open(a.dockerfile, "w") as fh:
            fh.write(text)
        with open(os.path.join(a.out_dir, "title.txt"), "w") as fh:
            fh.write(title(refetch) + "\n")
        with open(os.path.join(a.out_dir, "body.md"), "w") as fh:
            fh.write(body(refetch, other, a.epoch, a.run_url, supersedes, probe_ok))

    outputs = {
        "action": action,
        "supersedes": " ".join(str(n) for n in supersedes),
        "triage_ids": " ".join(triage_ids),
        "probe_ok": "true" if probe_ok else "false",
        "refetch_count": str(len(refetch)),
        "reason": reason,
    }
    for k, v in outputs.items():
        print(f"{k}={v}")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}={v}\n")


if __name__ == "__main__":
    try:
        main()
    except ValueError as e:
        print(f"::error::{e}", file=sys.stderr)
        sys.exit(1)
