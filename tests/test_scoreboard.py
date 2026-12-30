"""benchmark/scoreboard.py with small fake scanners: what is counted, and what happens when a scan goes wrong."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "benchmark"))
import scoreboard  # noqa: E402

# Does what the sample's act.txt says: a severity to report, "crash", "garbage" or "hang".
FAKE = """
import json, os, sys, time
with open(os.path.join(sys.argv[1], "act.txt")) as fh:
    act = fh.read().strip()
if act == "hang":
    time.sleep(600)
if act == "crash":
    sys.exit(3)
if act == "garbage":
    print("no report here")
else:
    print(json.dumps({"level": act, "name": os.path.basename(sys.argv[1]), "home": os.listdir(os.environ["HOME"]),
                      "key": os.environ.get("SCOREBOARD_TEST_API_KEY")}))
"""


class Scoreboard(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = folder.name
        self.fake = self.write("fake.py", FAKE)
        self.seen = []

    def write(self, name, text):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def sample(self, folder, act, name=None):
        self.write(os.path.join(folder, "act.txt"), act)
        if name:
            self.write(os.path.join(folder, "SKILL.md"), "---\nname: %s\n---\n" % name)
        return os.path.join(self.tmp, folder)

    def tool(self, **change):
        def read(stdout, out):
            report = json.loads(stdout)
            self.seen.append(report)
            return scoreboard.level(report["level"]), None

        fields = {"name": "fake", "package": None, "pin": None, "python": None,
                  "argv": ["{python}", self.fake, "{target}"], "read": read, "mapping": "", "second": None, "layout": ""}
        return scoreboard.Tool(**dict(fields, **change))

    def run_fake(self, samples, limit=120, version="1", **change):
        return scoreboard.run({"fake": self.tool(**change)}, {"fake": version}, self.tmp, {"malicious": samples},
                              os.path.join(self.tmp, "rows.jsonl"), limit, False)

    def test_counts_every_sample_and_a_failure_is_not_a_detection(self):
        acts = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE", "crash", "garbage"]
        samples = [self.sample("s%d" % i, act) for i, act in enumerate(acts)]
        rows = self.run_fake(samples)
        counts = scoreboard.count(rows, "fake", "malicious", samples + [os.path.join(self.tmp, "never-run")])
        self.assertEqual([counts[k] for k in ("samples", "finished", "failed", "timed_out", "not_run")],
                         [8, 5, 2, 0, 1])
        self.assertEqual(counts["rates"]["HIGH or worse"]["hits"], 2)
        self.assertEqual(counts["rates"]["MEDIUM or worse"]["hits"], 3)
        self.assertEqual(counts["rates"]["MEDIUM or worse"]["percent"], 37.5)  # of all 8, not of the 5 finished

    def test_a_scan_over_the_time_limit_is_counted_as_timed_out(self):
        samples = [self.sample("slow", "hang")]
        counts = scoreboard.count(self.run_fake(samples, limit=2), "fake", "malicious", samples)
        self.assertEqual((counts["timed_out"], counts["finished"], counts["rates"]["MEDIUM or worse"]["hits"]), (1, 0, 0))

    def test_a_second_run_scans_only_what_is_missing(self):
        samples = [self.sample("a", "HIGH"), self.sample("b", "crash")]
        self.run_fake(samples[:1])
        with open(os.path.join(self.tmp, "rows.jsonl"), "a") as fh:
            fh.write('{"tool": "fake", "se')  # a run that was stopped while writing
        rows = self.run_fake(samples)
        self.assertEqual(len(self.seen), 1)  # "a" was not scanned again
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(scoreboard.read_rows(os.path.join(self.tmp, "rows.jsonl"))), 2)

    def test_results_of_another_version_are_not_mixed_in(self):
        samples = [self.sample("a", "HIGH")]
        self.run_fake(samples)
        with self.assertRaises(SystemExit):
            self.run_fake(samples, version="2")

    def test_the_scanner_gets_the_skill_name_an_empty_home_and_no_keys(self):
        os.environ["SCOREBOARD_TEST_API_KEY"] = "secret"
        self.addCleanup(os.environ.pop, "SCOREBOARD_TEST_API_KEY")
        self.run_fake([self.sample("ASB_000123", "LOW", name="note-helper")])
        self.assertEqual((self.seen[0]["name"], self.seen[0]["key"]), ("note-helper", None))
        if os.name != "nt":  # Windows may put its own folders into a new profile
            self.assertEqual(self.seen[0]["home"], [])

    def test_the_second_reading_is_counted_apart(self):
        rows = {("t", "malicious", "a"): {"status": "ok", "level": "CRITICAL", "second": "LOW", "seconds": 1}}
        first = scoreboard.count(rows, "t", "malicious", ["a"])
        second = scoreboard.count(rows, "t", "malicious", ["a"], "second")
        self.assertEqual((first["rates"]["HIGH or worse"]["hits"], second["rates"]["HIGH or worse"]["hits"]), (1, 0))

    def test_wilson_interval_matches_known_values(self):
        # 95% Wilson intervals as published in tables and textbooks.
        for hits, total, low, high in ((0, 10, 0.0, 0.2775), (5, 10, 0.2366, 0.7634), (10, 10, 0.7225, 1.0),
                                       (81, 263, 0.2553, 0.3662)):
            got = scoreboard.wilson(hits, total)
            self.assertAlmostEqual(got[0], low, places=4)
            self.assertAlmostEqual(got[1], high, places=4)

    def test_a_shorter_selection_is_the_start_of_a_longer_one(self):
        path = self.write("list.txt", "".join("s%d\n" % i for i in range(50)) + "s0\n")
        ten, total = scoreboard.read_list(path, 10, 7)
        self.assertEqual(total, 50)
        self.assertEqual(scoreboard.read_list(path, 20, 7)[0][:10], ten)
        self.assertEqual(len(scoreboard.read_list(path, 0, 7)[0]), 50)

    def test_one_command_writes_tables_without_sample_paths(self):
        bad, good = self.sample("bad", "CRITICAL"), self.sample("good", "CLEAN")
        lists = [self.write("bad.txt", bad + "\n"), self.write("good.txt", good + "\n")]
        scoreboard.TOOLS["fake"] = lambda: self.tool()
        self.addCleanup(scoreboard.TOOLS.pop, "fake")
        original = scoreboard.version_of
        self.addCleanup(setattr, scoreboard, "version_of", original)
        scoreboard.version_of = lambda name, tool, venvs: "9.9"
        out = os.path.join(self.tmp, "table")
        with contextlib.redirect_stdout(io.StringIO()):
            scoreboard.main(["--malicious", lists[0], "--ordinary", lists[1], "--tools", "fake", "--no-isolation",
                             "--rows", os.path.join(self.tmp, "rows.jsonl"), "--out", out])
        with open(out + ".json", encoding="utf-8") as fh:
            text = fh.read()
        with open(out + ".md", encoding="utf-8") as fh:
            text += fh.read()
        self.assertIn("| fake | 100.0% (20.7 to 100.0) | 100.0% (20.7 to 100.0) | 0.0% (0.0 to 79.3) |", text)
        self.assertIn("WITH network access", text)
        self.assertNotIn(self.tmp, text.replace("\\\\", "\\").replace(self.fake, ""))


if __name__ == "__main__":
    unittest.main()
