#!/usr/bin/env python3
"""Rate public, legitimate skills and packages, to see how often a verdict is a false alarm.

    python benchmark/public.py CORPUS OUT.jsonl            scan; run it again to continue where it stopped
    python benchmark/public.py --compare OLD.jsonl NEW.jsonl

CORPUS holds three folders. Fill them yourself; nothing in them is installed or run:

    skills/<collection>/...   clones of public skill collections; every folder with a SKILL.md is one sample
    npm/<package>/            unpacked `npm pack <package>`
    py/<package>/             unpacked wheel, from `pip download --no-deps --only-binary :all: <package>`

To measure an older version, run this script with PYTHONPATH set to its source folder. A sample that takes longer than
SAMPLE_LIMIT seconds (default 900) is recorded as an error, not left out. Results: results/public-1.1.0.md
"""
import json
import os
import signal
import sys
import time
from collections import Counter

if not os.environ.get("PYTHONPATH"):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from skillaudit import __version__  # noqa: E402
from skillaudit.scanner import Scanner, ScanOptions  # noqa: E402

VERDICTS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN")
GROUPS = ("skills", "py", "npm")


class TooSlow(Exception):
    pass


def samples(corpus):
    root = os.path.join(corpus, "skills")
    for top, dirs, files in os.walk(root):
        dirs.sort()
        if any(f.lower() == "skill.md" for f in files):
            yield "skills", os.path.relpath(top, root).replace(os.sep, "/"), top
            dirs[:] = []
    for group in GROUPS[1:]:
        root = os.path.join(corpus, group)
        for name in sorted(os.listdir(root)) if os.path.isdir(root) else ():
            yield group, name, os.path.join(root, name)


def scan(scanner, group, name, path, limit):
    def stop(*_):
        raise TooSlow()
    t0 = time.time()
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, stop)
        signal.alarm(limit)
    try:
        res = scanner.scan_unit(os.path.basename(path), path, [])
    except TooSlow:
        return {"group": group, "name": name, "error": "slower than %d s" % limit}
    except Exception as exc:  # recorded and shown: a crash is a result
        return {"group": group, "name": name, "error": "%s: %s" % (type(exc).__name__, exc)}
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)
    serious = sorted({(f.severity, f.rule_id) for f in res.findings if f.severity in ("critical", "high")})
    return {"group": group, "name": name, "version": __version__, "verdict": res.verdict, "score": res.risk_score,
            "secs": round(time.time() - t0, 2), "rules": serious}


def load(path):
    with open(path, encoding="utf-8") as fh:
        return {(r["group"], r["name"]): r for r in map(json.loads, fh)}


def compare(old, new):
    both = [k for k in new if "verdict" in new[k] and "verdict" in old.get(k, {})]
    for group in GROUPS:
        keys = [k for k in both if k[0] == group]
        for label, side in (("old", old), ("new", new)):
            count = Counter(side[k]["verdict"] for k in keys)
            print("%-7s %s %5d  " % (group, label, len(keys)) + "  ".join("%s %d" % (v, count[v]) for v in VERDICTS))
    for label, side in (("old", old), ("new", new)):
        for k, r in side.items():
            if "error" in r:
                print("not rated (%s): %s: %s" % (label, "/".join(k), r["error"]))


def main(argv):
    if len(argv) == 3 and argv[0] == "--compare":
        return compare(load(argv[1]), load(argv[2]))
    if len(argv) != 2 or argv[0].startswith("-"):
        sys.exit(__doc__)
    corpus, out = argv
    done = load(out) if os.path.exists(out) else {}
    scanner = Scanner(ScanOptions(embed="none"))
    with open(out, "a", encoding="utf-8") as fh:
        for group, name, path in samples(corpus):
            if (group, name) not in done:
                fh.write(json.dumps(scan(scanner, group, name, path, int(os.environ.get("SAMPLE_LIMIT", "900")))) + "\n")
                fh.flush()


if __name__ == "__main__":
    main(sys.argv[1:])
