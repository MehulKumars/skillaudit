#!/usr/bin/env python3
"""How telling is a finding? Counts in how many ordinary and in how many malicious skills each rule fires.

    python benchmark/evidence.py scan ORDINARY OUT.jsonl            every folder with a SKILL.md is one sample
    python benchmark/evidence.py scan-list LIST.txt OUT.jsonl       one path per line
    python benchmark/evidence.py table ORDINARY.jsonl MALICIOUS.jsonl OUT.json

A rule that fires on as many ordinary skills as malicious ones says little, whatever its severity. The website shows
these numbers beside each finding. Use samples the rules were not tuned on. Nothing scanned is run.
"""
import json
import os
import sys
from collections import Counter
from multiprocessing import Pool

sys.path.insert(0, os.environ.get("SKILLAUDIT_SOURCE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from skillaudit import __version__  # noqa: E402
from skillaudit.scanner import Scanner, ScanOptions  # noqa: E402


def one(path):
    try:
        res = Scanner(ScanOptions(embed="none")).scan_unit(os.path.basename(path), path, [])
    except Exception as exc:  # shown in the table's "failed": a crash is a result
        return {"path": path, "error": "%s: %s" % (type(exc).__name__, exc)}
    return {"path": path, "version": __version__, "verdict": res.verdict, "rules": sorted({f.rule_id for f in res.findings})}


def skills(root):
    for top, dirs, files in os.walk(root):
        dirs.sort()
        if any(f.lower() == "skill.md" for f in files):
            yield top
            dirs[:] = []


def scan(paths, out):
    done = set()
    if os.path.exists(out):
        with open(out, encoding="utf-8") as fh:
            done = {json.loads(line)["path"] for line in fh}
    with Pool(int(os.environ.get("JOBS", "2"))) as pool, open(out, "a", encoding="utf-8") as fh:
        for row in pool.imap_unordered(one, [p for p in paths if p not in done]):
            fh.write(json.dumps(row) + "\n")
            fh.flush()


def side(path):
    with open(path, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh]
    good = [r for r in rows if "verdict" in r]
    return {"skills": len(good), "failed": len(rows) - len(good), "verdicts": Counter(r["verdict"] for r in good),
            "rules": Counter(rule for r in good for rule in r["rules"]), "version": sorted({r["version"] for r in good})}


def main(argv):
    if len(argv) == 3 and argv[0] == "scan":
        scan(list(skills(argv[1])), argv[2])
    elif len(argv) == 3 and argv[0] == "scan-list":
        with open(argv[1], encoding="utf-8") as fh:
            scan([line.rstrip("\n") for line in fh if line.strip()], argv[2])
    elif len(argv) == 4 and argv[0] == "table":
        ordinary, malicious = side(argv[1]), side(argv[2])
        rules = {r: [ordinary["rules"][r], malicious["rules"][r]] for r in sorted({*ordinary["rules"], *malicious["rules"]})}
        table = {"scanner": ", ".join(sorted({*ordinary["version"], *malicious["version"]}))}
        for name, data in (("ordinary", ordinary), ("malicious", malicious)):
            table[name] = {"skills": data["skills"], "failed": data["failed"],
                           "verdicts": {v: data["verdicts"][v] for v in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN")}}
        with open(argv[3], "w", encoding="utf-8", newline="\n") as fh:
            json.dump({**table, "rules": rules}, fh, indent=0)
            fh.write("\n")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
