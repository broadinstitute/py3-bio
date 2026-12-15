#!/usr/bin/env python3
"""Decisions for the Claude tier of cve-autofix.yml that must not be left to a prompt.

Subcommands, each run in a job that no agent ran in (or before the agent starts):

  new-ids      Which fixable HIGH/CRITICAL advisory IDs in the scan have no issue yet.
  backlog      Sort the open `cve` issues by what can be done about them today.
  check-patch  Refuse an agent's patch that touches anything but the allowed files, or
               changes anything but text.
  check-body   Refuse a PR body that would close an issue it must not close.
  supersedes   Which older Claude auto-fix PRs the new one fully covers.

Nothing here talks to the network.
"""

import argparse
import json
import os
import re
import sys

GATE_SEVERITIES = {"HIGH", "CRITICAL"}
# Fix shapes (from probe-fix-availability.py) that an edit to requirements.txt or
# .trivyignore.yaml can address. That is the whole of what the agent may change.
AGENT_SHAPES = {"requirements-floor", "constrained", "vendored-or-sbom"}
WAITING_SHAPES = {"wait-for-debian", "wait-for-pypi"}
REFETCH_SHAPES = {"rebuild"}

ALLOWED_PATHS = ("requirements.txt", ".trivyignore.yaml")
BRANCH_PREFIX = "cve-fix-"
BRANCH_SUFFIX = "-claude"
SUPERSEDED_LABEL = "superseded"

ID_RE = re.compile(r"(?<![A-Za-z0-9-])(CVE-\d{4}-\d+|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})(?![A-Za-z0-9-])", re.I)


def ids_in(text):
    """Whole advisory IDs only: CVE-2026-1234 is not found inside CVE-2026-12345."""
    return {m.upper() if m.upper().startswith("CVE") else "GHSA" + m[4:].lower()
            for m in ID_RE.findall(text or "")}


def gate_findings(trivy):
    for result in trivy.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            if v.get("Severity") in GATE_SEVERITIES and (v.get("FixedVersion") or "").strip():
                yield v


def new_ids(trivy, issues, only=None):
    """IDs in the scan that no issue title names, open or closed. `only`, when given,
    limits the answer to those IDs (the ones a refetch would not clear)."""
    known = set()
    for issue in issues:
        known |= ids_in(issue.get("title"))
    found = {v["VulnerabilityID"] for v in gate_findings(trivy)}
    if only is not None:
        found &= set(only)
    return sorted(found - known)


def labels_of(item):
    return {(lb.get("name") if isinstance(lb, dict) else lb) for lb in item.get("labels") or []}


def backlog(issues, probe):
    """Classify each open `cve` issue from the probe's findings for the IDs in its title.

    state     meaning
    fixable   at least one finding an edit to requirements.txt / .trivyignore.yaml can address
    refetch   nothing for the agent; the fix is published and a REBUILD_EPOCH PR picks it up
    waiting   every finding waits on Debian or PyPI; nothing can be done today
    cleared   the scan no longer reports it at the gate's severities
    unverified  the probe could not tell (or did not run)

    `closes` is true only when every finding of the issue is one the agent can address.
    Anything else leaves a remainder, and an issue with a remainder must stay open:
    new-ids dedups against closed issues too, so closing it early would remove the
    remainder from this pipeline for good while the scan stays red.
    """
    probe_ok = probe is not None
    by_id = {}
    for f in (probe or {}).get("findings") or []:
        if f.get("severity") in GATE_SEVERITIES and (f.get("fixed") or "").strip():
            by_id.setdefault(f["cve"], []).append(f)

    out = []
    for issue in sorted(issues, key=lambda i: i["number"]):
        if "test" in labels_of(issue):
            continue
        ids = sorted(ids_in(issue.get("title")))
        findings = [f for i in ids for f in by_id.get(i, [])]
        shapes = sorted({f.get("fix_shape") or "unknown" for f in findings})
        agent = [s for s in shapes if s in AGENT_SHAPES]
        if not probe_ok or not ids:
            state = "unverified"
        elif not findings:
            state = "cleared"
        elif agent:
            state = "fixable"
        elif any(s in REFETCH_SHAPES for s in shapes) and all(s in REFETCH_SHAPES | WAITING_SHAPES for s in shapes):
            state = "refetch"
        elif all(s in WAITING_SHAPES for s in shapes):
            state = "waiting"
        else:
            state = "unverified"
        out.append({
            "number": issue["number"],
            "ids": ids,
            "state": state,
            "closes": state == "fixable" and len(agent) == len(shapes),
            "shapes": shapes,
            "findings": [{"cve": f["cve"], "pkg": f.get("pkg"), "installed": f.get("installed"),
                          "fixed": f.get("fixed"), "fix_shape": f.get("fix_shape")} for f in findings],
            "has_waiting_label": "waiting-upstream" in labels_of(issue),
        })
    return {
        "probe_ok": probe_ok,
        "issues": out,
        # Issues worth an agent run: something it can address, or something nobody could classify.
        "fixable": [i["number"] for i in out if i["state"] in ("fixable", "unverified")],
        "waiting": [i["number"] for i in out if i["state"] == "waiting"],
    }


FORBIDDEN_PATCH_LINES = (
    "new file mode", "deleted file mode", "old mode", "new mode", "rename from", "rename to",
    "copy from", "copy to", "similarity index", "dissimilarity index", "GIT binary patch", "Binary files",
)
DIFF_HEADER_RE = re.compile(r"^diff --git a/(\S+) b/(\S+)$")


def check_patch(patch, allowed=ALLOWED_PATHS):
    """Errors for a `git diff` the agent produced. The patch is untrusted: it may only
    change the text of files that already exist and are on the allowlist."""
    errors, files, in_hunk = [], [], False
    for line in patch.splitlines():
        if line.startswith("diff "):
            in_hunk = False
            m = DIFF_HEADER_RE.match(line)
            if not m:
                errors.append(f"unreadable diff header: {line[:120]}")
                continue
            a, b = m.groups()
            files.append(b)
            if a != b:
                errors.append(f"renames a file: {a} -> {b}")
            if b not in allowed:
                errors.append(f"touches a file outside the allowed change surface: {b}")
        elif line.startswith("@@"):
            in_hunk = True
        elif not in_hunk and line.startswith(FORBIDDEN_PATCH_LINES):
            errors.append(f"changes more than file text: {line[:80]}")
    if not files:
        errors.append("the patch changes no file")
    return errors


CLOSING_WORD = r"(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)"
ISSUE_REF = r"(?:[\w.-]+/[\w.-]+)?#\d+|GH-\d+|https?://github\.com/\S+/(?:issues|pull)/\d+"
# GitHub closes an issue for any of these words followed by any of these reference
# forms, anywhere in a PR body. Only the line form `Closes #N` is one this pipeline reads.
CLOSING_RE = re.compile(rf"\b({CLOSING_WORD})\b:?[ \t]+({ISSUE_REF})", re.I)
CLOSES_LINE_RE = re.compile(r"^Closes #(\d+)[ \t]*$", re.M)
STILL_OPEN_HEADING_RE = re.compile(r"^##\s+Still open after this\s*$", re.M | re.I)


def closes_in(body):
    return {int(n) for n in CLOSES_LINE_RE.findall(body or "")}


def still_open_in(body):
    """Issue numbers listed under "## Still open after this": fixed in part, left open."""
    m = STILL_OPEN_HEADING_RE.search(body or "")
    if not m:
        return set()
    section = body[m.end():]
    nxt = re.search(r"^##\s", section, re.M)
    if nxt:
        section = section[:nxt.start()]
    return {int(n) for n in re.findall(r"(?<![\w/])#(\d+)\b", section)}


def check_body(body, bl):
    errors = []
    by_number = {i["number"]: i for i in bl.get("issues") or []}
    lines = body.splitlines()
    for m in CLOSING_RE.finditer(body):
        line = lines[body.count("\n", 0, m.start())]
        if not CLOSES_LINE_RE.match(line):
            errors.append(f"closing reference in a form other than a `Closes #N` line: {m.group(0)!r}")
    for n in sorted(closes_in(body)):
        issue = by_number.get(n)
        if issue is None:
            errors.append(f"Closes #{n}, which is not an open cve issue in the backlog")
        elif not issue.get("closes"):
            errors.append(f"Closes #{n}, but the backlog says it must stay open (state {issue.get('state')}, "
                          f"shapes {issue.get('shapes')})")
    for n in sorted(still_open_in(body)):
        if n not in by_number:
            errors.append(f'"Still open after this" lists #{n}, which is not an open cve issue in the backlog')
    if not closes_in(body) and not still_open_in(body):
        errors.append("the body neither closes an issue nor lists one as still open")
    return errors


def supersedes(new_body, prs, new_number, open_issue_numbers):
    """Older Claude auto-fix PRs the new one makes redundant: every issue the old PR
    covers that is still open is closed by the new one. Covering is not enough on the
    new side, because two PRs can fix different halves of one issue."""
    new_closes = closes_in(new_body)
    out = []
    for pr in prs or []:
        branch = pr.get("headRefName") or ""
        if not (branch.startswith(BRANCH_PREFIX) and branch.endswith(BRANCH_SUFFIX)):
            continue
        if SUPERSEDED_LABEL in labels_of(pr) or pr["number"] >= new_number:
            continue
        covered = (closes_in(pr.get("body")) | still_open_in(pr.get("body"))) & set(open_issue_numbers)
        if covered <= new_closes:
            out.append(pr["number"])
    return sorted(out)


def load(path):
    with open(path) as fh:
        return json.load(fh)


def emit(outputs):
    for k, v in outputs.items():
        print(f"{k}={v}")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}={v}\n")


def fail(errors):
    for e in errors:
        print(f"::error::{e}")
    return 1 if errors else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sp = ap.add_subparsers(dest="cmd", required=True)

    p = sp.add_parser("new-ids")
    p.add_argument("--trivy-json", required=True)
    p.add_argument("--issues-json", required=True, help="gh issue list --state all --json number,title")
    p.add_argument("--only", default=None, help="space-separated IDs to limit the answer to")

    p = sp.add_parser("backlog")
    p.add_argument("--issues-json", required=True, help="gh issue list --label cve --state open --json number,title,labels")
    p.add_argument("--probe", required=True, help="fix-availability.json; a missing file means the probe failed")
    p.add_argument("--out", required=True)

    p = sp.add_parser("check-patch")
    p.add_argument("--patch", required=True)

    p = sp.add_parser("check-body")
    p.add_argument("--body", required=True)
    p.add_argument("--backlog", required=True)

    p = sp.add_parser("supersedes")
    p.add_argument("--body", required=True)
    p.add_argument("--prs", required=True, help="gh pr list --label cve-fix --state open --json number,headRefName,body,labels")
    p.add_argument("--backlog", required=True)
    p.add_argument("--new-number", required=True, type=int)

    a = ap.parse_args(argv)
    if a.cmd == "new-ids":
        only = a.only.split() if a.only and a.only.strip() else None
        emit({"cve_ids": " ".join(new_ids(load(a.trivy_json), load(a.issues_json), only))})
        return 0
    if a.cmd == "backlog":
        doc = backlog(load(a.issues_json), load(a.probe) if os.path.exists(a.probe) else None)
        with open(a.out, "w") as fh:
            json.dump(doc, fh, indent=2)
        print(json.dumps(doc, indent=2))
        emit({"probe_ok": "true" if doc["probe_ok"] else "false",
              "fixable": " ".join(map(str, doc["fixable"])),
              "waiting": " ".join(map(str, doc["waiting"]))})
        return 0
    if a.cmd == "check-patch":
        with open(a.patch) as fh:
            return fail(check_patch(fh.read()))
    if a.cmd == "check-body":
        with open(a.body) as fh:
            return fail(check_body(fh.read(), load(a.backlog)))
    if a.cmd == "supersedes":
        with open(a.body) as fh:
            new_body = fh.read()
        open_numbers = [i["number"] for i in load(a.backlog).get("issues") or []]
        emit({"supersedes": " ".join(map(str, supersedes(new_body, load(a.prs), a.new_number, open_numbers)))})
        return 0


if __name__ == "__main__":
    sys.exit(main())
