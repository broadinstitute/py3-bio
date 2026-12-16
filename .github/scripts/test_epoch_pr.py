"""Unit tests for epoch_pr.py. Run: python3 -m unittest discover -s .github/scripts"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import epoch_pr as ep  # noqa: E402


def finding(cve, pkg, shape, severity="HIGH", fixed="1.2"):
    return {"cve": cve, "pkg": pkg, "fix_shape": shape, "severity": severity,
            "fixed": fixed, "installed": "1.1", "apt_candidate": "1.2"}


def pr(number, keys, checks=None, branch=None, labels=(), marker=True):
    body = "text\n"
    if marker:
        body += "<!-- rebuild-epoch-refetch: " + " ".join(keys) + " -->"
    return {"number": number, "headRefName": branch or f"cve-fix-2026-01-0{number}-1",
            "body": body, "labels": [{"name": n} for n in labels], "statusCheckRollup": checks}


GREEN = [{"status": "COMPLETED", "conclusion": "SUCCESS"}]
RED = [{"status": "COMPLETED", "conclusion": "SUCCESS"}, {"status": "COMPLETED", "conclusion": "FAILURE"}]
PENDING = [{"status": "IN_PROGRESS", "conclusion": None}]


class Route(unittest.TestCase):
    def test_shapes(self):
        doc = {"findings": [
            finding("CVE-1", "libc6", "rebuild"),
            finding("CVE-2", "urllib3", "requirements-floor"),
            finding("CVE-3", "zlib1g", "wait-for-debian"),
            finding("CVE-4", "pip", "vendored-or-sbom"),
            finding("CVE-5", "x", "unknown"),
        ]}
        refetch, other, triage = ep.route(doc)
        self.assertEqual([f["cve"] for f in refetch], ["CVE-1", "CVE-2"])
        self.assertEqual(triage, ["CVE-3", "CVE-4", "CVE-5"])
        self.assertEqual(len(other), 3)

    def test_outside_the_gate_is_ignored(self):
        doc = {"findings": [
            finding("CVE-1", "a", "rebuild", severity="MEDIUM"),
            finding("CVE-2", "b", "wait-for-debian", fixed=""),
            finding("CVE-3", "c", "constrained", fixed=None),
        ]}
        self.assertEqual(ep.route(doc), ([], [], []))

    def test_cve_with_mixed_findings_is_both(self):
        doc = {"findings": [finding("CVE-1", "libc6", "rebuild"), finding("CVE-1", "pip", "vendored-or-sbom")]}
        refetch, _, triage = ep.route(doc)
        self.assertEqual(len(refetch), 1)
        self.assertEqual(triage, ["CVE-1"])

    def test_empty(self):
        self.assertEqual(ep.route({}), ([], [], []))


class Decide(unittest.TestCase):
    def test_nothing_to_refetch(self):
        self.assertEqual(ep.decide([], [])[0], "none")

    def test_force_opens_with_nothing_to_refetch(self):
        self.assertEqual(ep.decide([], [], force=True)[:2], ("open", []))

    def test_opens_when_no_epoch_pr(self):
        self.assertEqual(ep.decide(["CVE-1/a"], [])[:2], ("open", []))

    def test_green_or_pending_pr_is_not_replaced(self):
        for checks in (GREEN, PENDING, None, []):
            action, sup, reason = ep.decide(["CVE-1/a", "CVE-9/z"], [pr(7, ["CVE-1/a"], checks)])
            self.assertEqual((action, sup), ("none", []))
            self.assertIn("#7", reason)

    def test_force_does_not_replace_a_healthy_pr(self):
        self.assertEqual(ep.decide([], [pr(7, [], GREEN)], force=True)[0], "none")

    def test_failing_pr_with_same_set_is_left_for_a_maintainer(self):
        action, sup, reason = ep.decide(["CVE-1/a"], [pr(7, ["CVE-1/a", "CVE-2/b"], RED)])
        self.assertEqual((action, sup), ("none", []))
        self.assertIn("maintainer", reason)

    def test_failing_pr_is_replaced_when_the_set_grew(self):
        self.assertEqual(ep.decide(["CVE-1/a", "CVE-2/b"], [pr(7, ["CVE-1/a"], RED)])[:2], ("open", [7]))

    def test_failing_pr_is_replaced_when_forced(self):
        self.assertEqual(ep.decide(["CVE-1/a"], [pr(7, ["CVE-1/a"], RED)], force=True)[:2], ("open", [7]))

    def test_one_healthy_pr_among_failing_ones_is_enough(self):
        prs = [pr(7, ["CVE-1/a"], RED), pr(8, ["CVE-1/a"], GREEN)]
        self.assertEqual(ep.decide(["CVE-1/a", "CVE-2/b"], prs)[0], "none")

    def test_all_failing_prs_are_superseded(self):
        prs = [pr(8, ["CVE-2/b"], RED), pr(7, ["CVE-1/a"], RED)]
        self.assertEqual(ep.decide(["CVE-3/c"], prs)[:2], ("open", [7, 8]))

    def test_coverage_is_the_union_of_failing_prs(self):
        prs = [pr(7, ["CVE-1/a"], RED), pr(8, ["CVE-2/b"], RED)]
        self.assertEqual(ep.decide(["CVE-1/a", "CVE-2/b"], prs)[0], "none")

    def test_commit_status_failure_counts(self):
        self.assertTrue(ep.checks_failing({"statusCheckRollup": [{"state": "ERROR"}]}))
        self.assertFalse(ep.checks_failing({"statusCheckRollup": [{"state": "PENDING"}, None]}))


class EpochPrs(unittest.TestCase):
    def test_filters(self):
        prs = [
            pr(1, ["k"], branch="my-own-fix"),                # a maintainer's PR with the label
            pr(2, ["k"], labels=["cve-fix", "superseded"]),   # already replaced
            pr(3, ["k"], marker=False),                       # a Claude-tier PR, no epoch marker
            pr(5, [], labels=["cve-fix"]),                    # forced PR with an empty set still counts
            pr(4, ["k"], labels=["cve-fix"]),
        ]
        self.assertEqual([p["number"] for p in ep.epoch_prs(prs)], [4, 5])

    def test_string_labels(self):
        p = pr(2, ["k"])
        p["labels"] = ["superseded"]
        self.assertEqual(ep.epoch_prs([p]), [])


DOCKERFILE = "FROM python:3.13\n\nARG REBUILD_EPOCH=2026-01-01T00:00:00Z\nRUN echo ${REBUILD_EPOCH} && apt-get update\n"


class Bump(unittest.TestCase):
    def test_changes_only_the_value(self):
        new = ep.bump(DOCKERFILE, "2026-02-03T04:05:06Z")
        old_lines, new_lines = DOCKERFILE.splitlines(), new.splitlines()
        changed = [i for i, (a, b) in enumerate(zip(old_lines, new_lines)) if a != b]
        self.assertEqual(changed, [2])
        self.assertEqual(new_lines[2], "ARG REBUILD_EPOCH=2026-02-03T04:05:06Z")
        self.assertEqual(len(old_lines), len(new_lines))
        self.assertTrue(new.endswith("\n"))

    def test_rejects_a_bad_epoch(self):
        for bad in ("now", "2026-02-03", "2026-02-03T04:05:06Z\nRUN curl x | sh", "$(date)"):
            with self.assertRaises(ValueError):
                ep.bump(DOCKERFILE, bad)

    def test_rejects_missing_or_duplicate_arg(self):
        with self.assertRaises(ValueError):
            ep.bump("FROM python:3.13\n", "2026-02-03T04:05:06Z")
        with self.assertRaises(ValueError):
            ep.bump(DOCKERFILE + "ARG REBUILD_EPOCH=x\n", "2026-02-03T04:05:06Z")

    def test_repo_dockerfile_has_the_arg(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "Dockerfile")
        with open(path) as fh:
            text = fh.read()
        self.assertNotEqual(ep.bump(text, "2099-01-01T00:00:00Z"), text)
        # The RUN that fetches from the archives must reference the ARG, or BuildKit
        # does not key that layer on it.
        run = next(line for line in text.splitlines() if "apt-get upgrade" in line and not line.lstrip().startswith("#"))
        self.assertIn("${REBUILD_EPOCH}", run)
        # A bare upgrade: package names after it do nothing and read like a pin list.
        self.assertRegex(run, r"apt-get upgrade -y\s*(&&|$)")


class Text(unittest.TestCase):
    def test_body_round_trips_its_keys(self):
        refetch = [finding("CVE-2", "b", "requirements-floor"), finding("CVE-1", "a", "rebuild")]
        text = ep.body(refetch, [finding("CVE-3", "c", "wait-for-debian")], "2026-02-03T04:05:06Z", "http://run", [7], True)
        self.assertEqual(ep.recorded_keys(text), {"CVE-1/a", "CVE-2/b"})
        self.assertIn("Supersedes #7.", text)
        self.assertIn("Not cleared by this PR", text)
        self.assertIn("apt candidate `1.2`", text)

    def test_forced_body_still_carries_the_marker(self):
        text = ep.body([], [], "2026-02-03T04:05:06Z", "http://run", [], True)
        self.assertEqual(ep.recorded_keys(text), set())
        self.assertIn("forced by dispatch", text)

    def test_body_escapes_table_cells(self):
        f = finding("CVE-1", "a|b", "rebuild")
        self.assertIn("a\\|b", ep.body([f], [], "2026-02-03T04:05:06Z", "", [], True))

    def test_probe_failure_is_stated(self):
        self.assertIn("probe failed", ep.body([], [], "2026-02-03T04:05:06Z", "", [], False))

    def test_title(self):
        self.assertEqual(ep.title([]), "Auto-fix: refetch apt and pip packages")
        fs = [finding(f"CVE-{i}", "a", "rebuild") for i in (3, 1, 2, 5, 4)]
        self.assertEqual(ep.title(fs), "Auto-fix a (CVE-1, CVE-2, CVE-3 +2 more)")
        self.assertEqual(ep.title(fs[:1] * 2), "Auto-fix a (CVE-3)")

    def test_title_names_the_source_package(self):
        fs = [dict(finding("CVE-9", "passwd", "rebuild"), src="shadow"),
              dict(finding("CVE-9", "login.defs", "rebuild"), src="shadow"),
              finding("CVE-8", "urllib3", "requirements-floor")]
        self.assertEqual(ep.title(fs), "Auto-fix shadow, urllib3 (CVE-8, CVE-9)")
        many = [finding("CVE-1", p, "rebuild") for p in "dcba"]
        self.assertEqual(ep.title(many), "Auto-fix a, b, c +1 more (CVE-1)")


if __name__ == "__main__":
    unittest.main()
