"""Score, verdict and attack chains: they describe what was found, not how large the package is.

Run from the repository root:  python -m unittest discover -s tests -v
"""
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import fixtures  # noqa: E402
from skillaudit.correlate import score_and_verdict  # noqa: E402
from skillaudit.model import CONFIDENCES, SEVERITIES, Finding, sev_rank  # noqa: E402
from skillaudit.scanner import ScanOptions, Scanner  # noqa: E402


def finding(rule, severity, path="a.js", confidence="medium", **kw):
    return Finding(rule_id=rule, title=rule, severity=severity, category=kw.pop("category", "network"), path=path,
                   confidence=confidence, **kw)


def copies(findings, n):
    """The findings of a package that contains the same files n times."""
    return [finding(f.rule_id, f.severity, "copy%d/%s" % (i, f.path), f.confidence) for i in range(n) for f in findings]


class ScoreTests(unittest.TestCase):
    PACKAGE = [finding("M%d" % i, "medium") for i in range(4)] + [finding("L%d" % i, "low", "b.js") for i in range(6)]

    def test_copying_a_package_does_not_raise_its_verdict(self):
        once, verdict, _ = score_and_verdict(self.PACKAGE)
        self.assertEqual(verdict, "MEDIUM")
        for n in (2, 16, 400):
            score, again, _ = score_and_verdict(copies(self.PACKAGE, n))
            self.assertEqual(again, "MEDIUM", "%d copies" % n)
            self.assertLessEqual(score, once * 1.25 + 1, "%d copies: %d -> %d" % (n, once, score))

    def test_repetition_never_lowers_the_score(self):
        scores = [score_and_verdict(copies(self.PACKAGE, n))[0] for n in (1, 2, 3, 8, 50)]
        self.assertEqual(scores, sorted(scores))

    def test_one_medium_rule_in_many_files_stays_medium(self):
        score, verdict, _ = score_and_verdict([finding("M", "medium", "%d.js" % i, "high") for i in range(5000)])
        self.assertEqual(verdict, "MEDIUM")
        self.assertLess(score, 20)

    def test_harmless_files_do_not_dilute_a_critical_finding(self):
        bad = finding("X", "critical", "x.py", "high")
        self.assertEqual(score_and_verdict([bad] + copies(self.PACKAGE, 50))[1], "CRITICAL")
        self.assertGreaterEqual(score_and_verdict([bad] + self.PACKAGE)[0], score_and_verdict([bad])[0])

    def test_different_rules_add_up(self):
        few = [finding("H%d" % i, "high", confidence="high") for i in range(2)]
        many = [finding("H%d" % i, "high", confidence="high") for i in range(6)]
        self.assertGreater(score_and_verdict(many)[0], score_and_verdict(few)[0])

    def test_verdict_ladder(self):
        for want, fs in (("CLEAN", []), ("CLEAN", [finding("I", "info")]), ("LOW", [finding("L", "low")]),
                         ("MEDIUM", [finding("M", "medium")]), ("HIGH", [finding("H", "high")]),
                         ("HIGH", [finding("C", "critical", confidence="low")]), ("CRITICAL", [finding("C", "critical")])):
            self.assertEqual(score_and_verdict(fs)[1], want)

    def test_low_confidence_high_finding_is_not_clean(self):
        self.assertEqual(score_and_verdict([finding("H", "high", confidence="low")])[1], "MEDIUM")

    def test_verdict_is_never_below_any_finding(self):
        """Every pair of severity x confidence. The rule: the verdict names the highest severity found; low confidence
        takes one step off critical and high. So nothing above "info" can end in CLEAN, and adding a finding never
        lowers a verdict."""
        ladder = ["CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        kinds = [(s, c) for s in SEVERITIES for c in CONFIDENCES]

        def least(s, c):
            return sev_rank(s) - (1 if c == "low" and s in ("high", "critical") else 0)
        for a in kinds:
            for b in kinds:
                fs = [finding("A", a[0], confidence=a[1]), finding("B", b[0], confidence=b[1])]
                got = ladder.index(score_and_verdict(fs)[1])
                self.assertGreaterEqual(got, max(least(*a), least(*b)), "%s + %s" % (a, b))
                self.assertGreaterEqual(got, ladder.index(score_and_verdict(fs[:1])[1]), "%s + %s" % (a, b))
                if max(sev_rank(a[0]), sev_rank(b[0])) > 0:
                    self.assertNotEqual(ladder[got], "CLEAN")

    def test_clean_does_not_claim_there_are_no_findings(self):
        self.assertIn("No findings", score_and_verdict([])[2])
        self.assertNotIn("No findings", score_and_verdict([finding("I", "info")])[2])


class CopiedPackageTests(unittest.TestCase):
    """The same, end to end: real files, scanned."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="skillaudit-score-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.scanner = Scanner(ScanOptions(embed="none"))

    def package(self, name, n):
        root = os.path.join(self.tmp, name)
        for i in range(n):
            os.makedirs(os.path.join(root, "p%d" % i))
            with open(os.path.join(root, "p%d" % i, "index.js"), "w", encoding="utf-8") as fh:
                fh.write("const cp = require('child_process');\ncp.spawn(tool, args, {detached: true});\n"
                         "const f = new Function('a', body);\nfetch(u, {method: 'POST', body: b});\n")
        return root

    def test_sixteen_copies(self):
        one = self.scanner.scan_unit("one", self.package("one", 1))
        many = self.scanner.scan_unit("many", self.package("many", 16))
        self.assertGreater(one.risk_score, 0)
        self.assertEqual(many.verdict, one.verdict)
        self.assertLessEqual(many.risk_score, one.risk_score * 1.25 + 1)

    def test_malicious_skill_among_copies_stays_critical(self):
        root = self.package("mixed", 16)
        fixtures.skillject(root)
        self.assertEqual(self.scanner.scan_unit("mixed", root).verdict, "CRITICAL")


if __name__ == "__main__":
    unittest.main()
