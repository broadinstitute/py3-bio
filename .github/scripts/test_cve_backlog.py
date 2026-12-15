"""Unit tests for cve_backlog.py. Run: python3 -m unittest discover -s .github/scripts"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cve_backlog as cb  # noqa: E402


def vuln(vid, severity="HIGH", fixed="1.2"):
    return {"VulnerabilityID": vid, "Severity": severity, "FixedVersion": fixed}


def trivy(*vulns):
    return {"Results": [{"Vulnerabilities": list(vulns)}]}


def issue(number, title, labels=()):
    return {"number": number, "title": title, "labels": [{"name": n} for n in labels]}


def finding(cve, shape, pkg="p", severity="HIGH", fixed="1.2"):
    return {"cve": cve, "pkg": pkg, "fix_shape": shape, "severity": severity, "fixed": fixed, "installed": "1.1"}


class Ids(unittest.TestCase):
    def test_whole_ids_only(self):
        self.assertEqual(cb.ids_in("[CVE-2026-1234] x: y"), {"CVE-2026-1234"})
        self.assertEqual(cb.ids_in("CVE-2026-12345"), {"CVE-2026-12345"})
        self.assertEqual(cb.ids_in("xCVE-2026-1234 CVE-2026-1234-b"), set())

    def test_ghsa_and_case(self):
        self.assertEqual(cb.ids_in("cve-2026-1 and GHSA-8988-9CW3-XX77"), {"CVE-2026-1", "GHSA-8988-9cw3-xx77"})
        self.assertEqual(cb.ids_in(None), set())


class NewIds(unittest.TestCase):
    def test_dedups_against_open_and_closed_titles(self):
        t = trivy(vuln("CVE-2026-1"), vuln("CVE-2026-2"), vuln("CVE-2026-3"))
        self.assertEqual(cb.new_ids(t, [issue(1, "[CVE-2026-2] a")]), ["CVE-2026-1", "CVE-2026-3"])

    def test_a_longer_id_does_not_hide_a_shorter_one(self):
        t = trivy(vuln("CVE-2026-123"))
        self.assertEqual(cb.new_ids(t, [issue(1, "[CVE-2026-1234] a")]), ["CVE-2026-123"])

    def test_only_fixable_high_critical(self):
        t = trivy(vuln("CVE-2026-1", "MEDIUM"), vuln("CVE-2026-2", fixed=""), vuln("CVE-2026-3", "CRITICAL"))
        self.assertEqual(cb.new_ids(t, []), ["CVE-2026-3"])

    def test_only_limits(self):
        t = trivy(vuln("CVE-2026-1"), vuln("CVE-2026-2"))
        self.assertEqual(cb.new_ids(t, [], only=["CVE-2026-2", "CVE-2026-9"]), ["CVE-2026-2"])
        self.assertEqual(cb.new_ids(t, [], only=[]), [])

    def test_empty_scan(self):
        self.assertEqual(cb.new_ids({}, []), [])


class Backlog(unittest.TestCase):
    def one(self, shapes, title="[CVE-2026-1] x", labels=()):
        probe = {"findings": [finding("CVE-2026-1", s, pkg=f"p{i}") for i, s in enumerate(shapes)]}
        return cb.backlog([issue(5, title, labels)], probe)["issues"][0]

    def test_states(self):
        cases = {
            ("requirements-floor",): ("fixable", True),
            ("constrained", "vendored-or-sbom"): ("fixable", True),
            ("requirements-floor", "wait-for-debian"): ("fixable", False),
            ("requirements-floor", "rebuild"): ("fixable", False),
            ("rebuild",): ("refetch", False),
            ("rebuild", "wait-for-debian"): ("refetch", False),
            ("wait-for-debian", "wait-for-pypi"): ("waiting", False),
            ("unknown",): ("unverified", False),
            ("other", "wait-for-pypi"): ("unverified", False),
            (): ("cleared", False),
        }
        for shapes, (state, closes) in cases.items():
            got = self.one(shapes)
            self.assertEqual((got["state"], got["closes"]), (state, closes), shapes)

    def test_medium_or_unfixed_findings_do_not_count(self):
        probe = {"findings": [finding("CVE-2026-1", "requirements-floor"),
                              finding("CVE-2026-1", "wait-for-debian", severity="MEDIUM"),
                              finding("CVE-2026-1", "wait-for-debian", fixed="")]}
        got = cb.backlog([issue(5, "[CVE-2026-1] x")], probe)["issues"][0]
        self.assertEqual((got["state"], got["closes"]), ("fixable", True))

    def test_lists_and_test_label(self):
        probe = {"findings": [finding("CVE-2026-1", "requirements-floor"), finding("CVE-2026-2", "wait-for-pypi"),
                              finding("CVE-2026-3", "unknown"), finding("CVE-2026-4", "rebuild"),
                              finding("CVE-2026-9", "requirements-floor")]}
        issues = [issue(2, "[CVE-2026-2] b", ["waiting-upstream"]), issue(1, "[CVE-2026-1] a"),
                  issue(3, "[CVE-2026-3] c"), issue(4, "[CVE-2026-4] d"),
                  issue(9, "[CVE-2026-9] test", ["test"]), issue(6, "no id here")]
        doc = cb.backlog(issues, probe)
        self.assertEqual([i["number"] for i in doc["issues"]], [1, 2, 3, 4, 6])
        self.assertEqual(doc["fixable"], [1, 3, 6])
        self.assertEqual(doc["waiting"], [2])
        self.assertTrue(doc["issues"][1]["has_waiting_label"])

    def test_probe_failure_classifies_nothing(self):
        doc = cb.backlog([issue(1, "[CVE-2026-1] a")], None)
        self.assertFalse(doc["probe_ok"])
        self.assertEqual((doc["issues"][0]["state"], doc["waiting"], doc["fixable"]), ("unverified", [], [1]))


PATCH = """diff --git a/requirements.txt b/requirements.txt
index f34b8c7..0000000 100644
--- a/requirements.txt
+++ b/requirements.txt
@@ -20,3 +20,4 @@ requests>=2.32.5
 tqdm>=4.67.3
+urllib3>=2.8.0
 zstandard>=0.25.0
"""


class CheckPatch(unittest.TestCase):
    def test_ok(self):
        self.assertEqual(cb.check_patch(PATCH), [])
        self.assertEqual(cb.check_patch(PATCH + PATCH.replace("requirements.txt", ".trivyignore.yaml")), [])

    def test_empty(self):
        self.assertTrue(cb.check_patch(""))

    def test_other_file(self):
        for path in ("Dockerfile", ".github/workflows/docker-build.yml", "sub/requirements.txt", ".trivy-ignore-policy.rego"):
            self.assertTrue(cb.check_patch(PATCH.replace("requirements.txt", path)), path)

    def test_rename_mode_binary_new_delete(self):
        head = "diff --git a/requirements.txt b/requirements.txt\n"
        for extra in ("old mode 100644\nnew mode 100755\n", "new file mode 120000\n", "deleted file mode 100644\n",
                      "similarity index 90%\nrename from requirements.txt\nrename to requirements.txt\n",
                      "GIT binary patch\n", "Binary files a/requirements.txt and b/requirements.txt differ\n"):
            self.assertTrue(cb.check_patch(head + extra), extra)
        self.assertTrue(cb.check_patch("diff --git a/requirements.txt b/.trivyignore.yaml\n"))

    def test_content_lines_that_look_like_headers_are_fine(self):
        body = PATCH.replace("+urllib3>=2.8.0", "+new file mode is just text\n+Binary files too")
        self.assertEqual(cb.check_patch(body), [])

    def test_unreadable_header(self):
        self.assertTrue(cb.check_patch('diff --git "a/req uirements.txt" "b/req uirements.txt"\n'))


BL = {"issues": [
    {"number": 10, "state": "fixable", "closes": True, "shapes": ["requirements-floor"]},
    {"number": 11, "state": "fixable", "closes": False, "shapes": ["requirements-floor", "wait-for-debian"]},
    {"number": 12, "state": "waiting", "closes": False, "shapes": ["wait-for-debian"]},
]}


class CheckBody(unittest.TestCase):
    def test_ok(self):
        body = "## Closes\n\nCloses #10\n\n## Still open after this\n\n- #11: the Debian half waits\n\n## Not assessed\n\n- #12\n"
        self.assertEqual(cb.check_body(body, BL), [])

    def test_closing_an_issue_with_a_remainder(self):
        errs = cb.check_body("Closes #11\n", BL)
        self.assertEqual(len(errs), 1)
        self.assertIn("must stay open", errs[0])

    def test_closing_something_not_in_the_backlog(self):
        self.assertTrue(cb.check_body("Closes #10\nCloses #999\n", BL))

    def test_other_closing_forms(self):
        for text in ("This fixes #10 nicely", "Resolves: #10", "closes broadinstitute/py3-bio#10", "Fixed GH-10",
                     "Closes https://github.com/broadinstitute/py3-bio/issues/10", "- Closes #10", "Closes #10 and more",
                     "closes #10"):
            self.assertTrue(cb.check_body("Closes #10\n" + text + "\n", BL), text)

    def test_plain_mentions_are_fine(self):
        body = "Closes #10\n\nSee #12 and the prefixes list; this does not close anything else. Fixes nothing in #12? No.\n"
        self.assertEqual(cb.check_body(body, BL), [])

    def test_still_open_must_exist(self):
        self.assertTrue(cb.check_body("Closes #10\n\n## Still open after this\n\n- #77\n", BL))

    def test_must_cover_something(self):
        self.assertTrue(cb.check_body("## Summary\n\nNothing.\n", BL))
        self.assertEqual(cb.check_body("## Still open after this\n\n- #11\n", BL), [])

    def test_still_open_section_ends_at_next_heading(self):
        body = "## Still open after this\n\n- #11\n\n## Not assessed\n\n- #12\n- owner/repo#5\n"
        self.assertEqual(cb.still_open_in(body), {11})


def pr(number, body, branch=None, labels=()):
    return {"number": number, "body": body, "labels": [{"name": n} for n in labels],
            "headRefName": branch or f"cve-fix-2026-01-01-{number}-claude"}


class Supersedes(unittest.TestCase):
    OPEN = [10, 11, 12]

    def test_covered_pr_is_superseded(self):
        prs = [pr(5, "Closes #10\n")]
        self.assertEqual(cb.supersedes("Closes #10\nCloses #11\n", prs, 9, self.OPEN), [5])

    def test_not_covered(self):
        self.assertEqual(cb.supersedes("Closes #10\n", [pr(5, "Closes #10\nCloses #11\n")], 9, self.OPEN), [])

    def test_partial_fix_in_old_pr_needs_a_closure(self):
        old = pr(5, "## Still open after this\n\n- #11\n")
        self.assertEqual(cb.supersedes("## Still open after this\n\n- #11\n", [old], 9, self.OPEN), [])
        self.assertEqual(cb.supersedes("Closes #11\n", [old], 9, self.OPEN), [5])

    def test_issues_already_closed_by_hand_are_discounted(self):
        self.assertEqual(cb.supersedes("Closes #10\n", [pr(5, "Closes #10\nCloses #44\n")], 9, self.OPEN), [5])

    def test_left_alone(self):
        prs = [pr(5, "Closes #10\n", branch="cve-fix-2026-01-01-5"),       # an epoch PR
               pr(6, "Closes #10\n", branch="my-fix"),                     # a maintainer's PR
               pr(7, "Closes #10\n", labels=["superseded"]),
               pr(9, "Closes #10\n"), pr(12, "Closes #10\n")]              # itself, and a newer one
        self.assertEqual(cb.supersedes("Closes #10\n", prs, 9, self.OPEN), [])


if __name__ == "__main__":
    unittest.main()
