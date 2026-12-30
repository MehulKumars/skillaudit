#!/usr/bin/env python3
"""Runs the tests on every core of this computer, one class of tests at a time.

    python scripts/test.py                  everything
    python scripts/test.py docs package     only tests/test_docs.py and tests/test_package.py
    python scripts/test.py -k cycles        only tests with this word in their name

unittest alone does the same on one core: python -m unittest discover -s tests
"""

import argparse
import importlib
import io
import multiprocessing
import os
import pathlib
import sys
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
SLOWEST = 5


def prepare():
    os.chdir(ROOT)
    for folder in (ROOT, TESTS):
        if str(folder) not in sys.path:
            sys.path.insert(0, str(folder))


def classes(modules, word):
    """[(module, class, how many tests)], those with the most tests first, so that no core gets a long one at the end."""
    loader = unittest.TestLoader()
    out = []
    for name in modules:
        module = importlib.import_module(name)
        for cls in vars(module).values():
            if isinstance(cls, type) and issubclass(cls, unittest.TestCase) and cls.__module__ == name:
                tests = [t for t in loader.getTestCaseNames(cls) if word in t]
                if tests:
                    out.append((name, cls.__name__, tests))
    return sorted(out, key=lambda c: -len(c[2]))


def run(job):
    module, name, tests = job
    prepare()
    cls = getattr(importlib.import_module(module), name)
    text, start = io.StringIO(), time.monotonic()
    result = unittest.TextTestRunner(stream=text, verbosity=0).run(unittest.TestSuite(map(cls, tests)))
    os.chdir(ROOT)
    return {"name": "%s.%s" % (module, name), "ran": result.testsRun, "skipped": len(result.skipped), "ok": result.wasSuccessful(),
            "text": text.getvalue(), "seconds": time.monotonic() - start}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("files", nargs="*", help="names of test files, without test_ and .py")
    p.add_argument("-k", metavar="WORD", default="", help="only tests with this in their name")
    p.add_argument("-j", metavar="N", type=int, default=os.cpu_count() or 1, help="how many at a time (default: one per core)")
    args = p.parse_args()
    prepare()
    modules = ["test_" + f for f in args.files] or sorted(f.stem for f in TESTS.glob("test_*.py"))
    jobs = classes(modules, args.k)
    if not jobs:
        sys.exit("no such test")
    start, ran, skipped, failed, times = time.monotonic(), 0, 0, [], []
    # A worker that dies takes its class with it. multiprocessing.Pool would wait for it for ever, this raises an error.
    from concurrent.futures import ProcessPoolExecutor, as_completed
    with ProcessPoolExecutor(args.j, mp_context=multiprocessing.get_context("spawn")) as pool:
        running = {pool.submit(run, job): "%s.%s" % job[:2] for job in jobs}
        for done in as_completed(running):
            try:
                r = done.result()
            except Exception as exc:
                failed.append(running[done])
                print("\n%s: Python itself stopped (%s). Run it alone to see where: python scripts/test.py -j 1 %s" % (
                    running[done], type(exc).__name__, running[done].split(".")[0][5:]), flush=True)
                continue
            ran, skipped = ran + r["ran"], skipped + r["skipped"]
            times.append((r["seconds"], r["name"]))
            if not r["ok"]:
                failed.append(r["name"])
                print("\n%s\n%s" % (r["name"], r["text"]), flush=True)
    print("%d tests, %d skipped, %.0f seconds on %d cores. Slowest: %s" % (
        ran, skipped, time.monotonic() - start, args.j,
        ", ".join("%s %.0f s" % (n, s) for s, n in sorted(times, reverse=True)[:SLOWEST])))
    if failed:
        print("FAILED: " + ", ".join(sorted(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
