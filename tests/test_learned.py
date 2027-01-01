"""The learned verdict: evidence may excuse a finding that honest skills show too, and nothing else may.

Run from the repository root:  python -m unittest discover -s tests -v
"""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from skillaudit.correlate import WHY_MILDER, score_and_verdict  # noqa: E402
from skillaudit.learned import LEVELS, PROVEN, VERDICTS, WEIGHTS, clue, clues, is_noise, mark_started, place, started_files  # noqa: E402
from skillaudit.model import Finding  # noqa: E402

PATHS = {"skill": "SKILL.md", "doc": "docs/a.md", "conf": "a.json", "code": "a.py"}


def finding(name, confidence="high", category="network"):
    rule, severity, where = name.split("|")
    return Finding(rule_id=rule, title=rule, severity=severity, category=category, path=PATHS[where], confidence=confidence)


# every rule that was weighed, at each place and severity where it is noise
NOISE = sorted(name for name in {"%s|%s|%s" % (n.split("|")[0], severity, where) for n in WEIGHTS if not n.startswith("cat ")
                                 for severity in ("critical", "high", "medium") for where in PATHS} if is_noise(name))


def judged(findings, **kw):
    score, verdict, detail = score_and_verdict(findings, skill=True, **kw)
    return VERDICTS.index(verdict), score, detail


class Weights(unittest.TestCase):
    def test_none_is_negative(self):
        self.assertEqual([name for name, w in WEIGHTS.items() if w < 0], [])
        self.assertLess(LEVELS["MEDIUM"], LEVELS["HIGH"])
        self.assertLess(LEVELS["HIGH"], LEVELS["CRITICAL"])

    def test_adding_a_finding_never_makes_it_milder(self):
        rng = random.Random(7)
        names = sorted(set(NOISE) | PROVEN | {n for n in WEIGHTS if not n.startswith("cat ")}) + ["NEW|high|skill", "NEW|low|doc"]
        for _ in range(3000):
            found, before = [], (0, 0)
            for name in rng.sample(names, 6):
                found.append(finding(name, rng.choice(("low", "medium", "high"))))
                now = judged(found)[:2]
                self.assertGreaterEqual(now, before, [clue(f) for f in found])
                before = now

    def test_an_untidy_package_is_no_evidence(self):
        """Malware collections rename folders and lose files. Learning from that would only work on them."""
        for rule in ("META-NAME-INVALID", "META-MISSING-REFERENCE", "FS-MAC-METADATA", "COVERAGE-PARTIAL"):
            f = Finding(rule_id=rule, title=rule, severity="medium", category="manifest", path="SKILL.md")
            self.assertEqual(clues([f]), set())
        self.assertEqual([n for n in WEIGHTS if n.startswith(("cat manifest", "cat filesystem"))], [])

    def test_known_malware_is_never_noise(self):
        self.assertEqual([n for n in NOISE if n.startswith("IOC-KNOWN-BAD-")], [])
        self.assertFalse(is_noise("IOC-KNOWN-BAD-IP|critical|doc"))


class Verdicts(unittest.TestCase):
    def test_what_ordinary_skills_do_not_show_counts_in_full(self):
        for name, want in (("NEW|critical|doc", "CRITICAL"), ("NEW|high|doc", "HIGH"), ("NEW|medium|doc", "MEDIUM"), ("NEW|low|doc", "LOW")):
            self.assertFalse(is_noise(name))
            self.assertEqual(VERDICTS[judged([finding(name)])[0]], want)

    def test_noise_is_excused_and_the_report_says_so(self):
        name = next(n for n in NOISE if "|high|doc" in n)
        level, _, detail = judged([finding(name)])
        self.assertLess(level, VERDICTS.index("HIGH"))
        self.assertTrue(detail.endswith(WHY_MILDER))

    def test_serious_noise_is_still_medium(self):
        for name in NOISE:
            if name.split("|")[1] in ("critical", "high"):
                self.assertGreaterEqual(judged([finding(name)])[0], VERDICTS.index("MEDIUM"), name)

    def test_shell_access_alone_is_low(self):
        self.assertEqual(VERDICTS[judged([finding("PERM-UNRESTRICTED-SHELL|medium|skill", category="permissions")])[0]], "LOW")

    def test_own_rules_and_other_packages_are_not_weighed(self):
        name = next(n for n in NOISE if "|high|doc" in n)
        self.assertEqual(VERDICTS[judged([finding(name)], own={name.split("|")[0]})[0]], "HIGH")
        self.assertEqual(score_and_verdict([finding(name)])[1], "HIGH")

    def test_a_document_that_is_run_is_code(self):
        self.assertEqual(started_files("Run `bash -e ref/Notes.txt` or `cat a.md | sudo sh`, then python3 x.py --out README.md"),
                         {"notes.txt", "cat", "a.md", "x.py"})
        self.assertEqual(started_files("Read notes.txt. The bash manual is long."), {"manual"})
        f = Finding(rule_id="R", title="R", category="network", severity="high", path="ref/notes.txt")
        mark_started([f], {"notes.txt"})
        self.assertEqual(clue(f), "R|high|code")

    def test_the_whole_skill_is_not_documentation(self):
        self.assertEqual([place(p) for p in ("(skill)", "", "a/skill.md", "a\\b.md", "x.yml", "run", "a.sh")],
                         ["skill", "skill", "skill", "doc", "conf", "code", "code"])


if __name__ == "__main__":
    unittest.main()
