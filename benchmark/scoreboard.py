#!/usr/bin/env python3
"""The same samples, the same rules of counting, several scanners.

    python3 -I benchmark/scoreboard.py --install --venvs DIR \\
        --malicious MALICIOUS.txt --ordinary ORDINARY.txt --out benchmark/results/scoreboard

MALICIOUS.txt and ORDINARY.txt name one sample folder per line. --install puts each other scanner from PyPI into its own
virtualenv under --venvs; leave it out when that is done. Every sample is copied to a new folder under the name that it
gives itself in SKILL.md, and each scanner reads that copy with no network and an empty home folder. One line per scan is
added to --rows, so a stopped run carries on where it was. That file names samples: it stays out of the repository. The
results (.md and .json) hold totals only. Nothing scanned is run.
"""
import argparse
import json
import math
import os
import platform
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import namedtuple
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)  # python -I leaves the script's folder out
from evidence import own_name  # noqa: E402  (also puts REPO on the path)

LEVELS = ("CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
BARS = (("HIGH or worse", "HIGH"), ("MEDIUM or worse", "MEDIUM"))

# argv: {python} this Python, {repo} this checkout, {venv} the scanner's virtualenv, {target} the copied sample,
# {stage} the folder around it, {out} an empty folder for the report. read(stdout, out) gives (level, second level).
Tool = namedtuple("Tool", "name package pin python argv read mapping second layout")


def level(word):
    """A scanner's word for a severity on the common scale. Everything below LOW is CLEAN."""
    word = str(word).upper()
    if word in ("SAFE", "INFO", "NONE"):
        return "CLEAN"
    if word not in LEVELS:
        raise ValueError("unknown severity")
    return word


def worst(words):
    return max([level(w) for w in words] or ["CLEAN"], key=LEVELS.index)


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def skillaudit():
    start = "import sys; sys.path.insert(0, sys.argv.pop(1)); from skillaudit.cli import main; sys.exit(main())"

    def read(stdout, out):
        return level(load(os.path.join(out, "report.json"))["verdict"]), None

    return Tool("skillaudit", None, None, None,
                ["{python}", "-I", "-c", start, "{repo}", "{target}", "--no-split", "--embed", "none", "-f", "json",
                 "-o", "{out}", "-q"], read,
                "The verdict of the report. Default settings; the folder is one unit.", None, "")


def cisco():
    def read(stdout, out):
        report = load(os.path.join(out, "report.json"))
        core = [f["severity"] for f in report["findings"] if not str(f.get("rule_id")).startswith(("ATR_", "PG_"))]
        return level(report["max_severity"]), worst(core)

    return Tool("cisco-ai-skill-scanner", "cisco-ai-skill-scanner", "2.3.4", "skill-scanner",
                ["{venv}/bin/skill-scanner", "scan", "{target}", "--use-behavioral", "--use-trigger", "--rule-packs",
                 "atr", "promptguard", "--lenient", "--format", "json", "--output-json", "{out}/report.json"], read,
                "`max_severity` of the report (SAFE and INFO are below LOW). Static, bytecode, pipeline, behavioral and "
                "trigger analysers, both optional rule packs, the default (balanced) policy, lenient loading so that a "
                "bad header does not stop a scan. Its own documentation recommends an AI judge, which is off here.",
                ("with both optional rule packs", "without the optional rule packs"), "")


def skillspector():
    def read(stdout, out):
        risk = load(os.path.join(out, "report.json"))["risk_assessment"]
        return level(risk["severity"]), worst([risk["max_issue_severity"]] if risk.get("max_issue_severity") else [])

    return Tool("skillspector", "skillspector", "2.14.0", "skillspector",
                ["{venv}/bin/skillspector", "scan", "{target}", "--no-llm", "--format", "json", "--output",
                 "{out}/report.json"], read,
                "`risk_assessment.severity`, which the tool derives from its risk score (21 MEDIUM, 51 HIGH, 81 "
                "CRITICAL). Without a network its OSV.dev lookup falls back to the list built into it.",
                ("by its risk score", "by its worst single finding"), "")


def skillfortify():
    def read(stdout, out):
        results = json.loads(stdout)
        if not isinstance(results, list) or not results:
            raise ValueError("no skill found")
        return worst([r["max_severity"] for r in results if r["max_severity"]]), None

    return Tool("skillfortify", "skillfortify", "0.6.1", "skillfortify",
                ["{venv}/bin/skillfortify", "scan", "{stage}", "--format", "json"], read,
                "The highest `max_severity` of what it found; no finding is CLEAN. It looks for skills where an agent "
                "keeps them, so the copy lies in `.claude/skills/` for this tool.", None, os.path.join(".claude", "skills"))


TOOLS = {"skillaudit": skillaudit, "cisco": cisco, "skillspector": skillspector, "skillfortify": skillfortify}


def venv_of(venvs, name):
    return os.path.join(os.path.abspath(venvs), name)


def install(name, tool, venvs):
    venv = venv_of(venvs, name)
    if not os.path.exists(os.path.join(venv, "bin", tool.python)):
        subprocess.run([sys.executable, "-m", "venv", venv], check=True)
        subprocess.run([os.path.join(venv, "bin", "python"), "-m", "pip", "install", "-q",
                        "%s==%s" % (tool.package, tool.pin)], check=True)


def version_of(name, tool, venvs):
    """The exact version that will run, asked of the installation and not taken from the pin."""
    if name == "skillaudit":
        from skillaudit import __version__
        commit = subprocess.run(["git", "-C", REPO, "log", "-1", "--format=%h", "--", "skillaudit"],
                                capture_output=True, text=True).stdout.strip()
        return "%s, commit %s" % (__version__, commit) if commit else __version__
    ask = "import importlib.metadata as m, sys; print(m.version(sys.argv[1]))"
    python = os.path.join(venv_of(venvs, name), "bin", "python")
    found = subprocess.run([python, "-I", "-c", ask, tool.package], capture_output=True, text=True, check=True)
    return found.stdout.strip()


def fill_in(arg, values):
    for key, value in values.items():
        arg = arg.replace("{%s}" % key, value)
    return arg


@contextmanager
def scratch():
    """A temporary folder. A sample can hold files that cannot be deleted, and that must not stop the run."""
    tmp = tempfile.mkdtemp(prefix="scoreboard-")
    try:
        yield tmp
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def scan_one(tool, venv, sample, limit, isolate):
    """One scanner on one sample: {"status": "ok" | "failed" | "timeout", "level", "second", "seconds"}."""
    with scratch() as tmp:
        stage, out, home = (os.path.join(tmp, part) for part in ("stage", "out", "home"))
        for folder in (stage, out, home):
            os.mkdir(folder)
        try:
            name = own_name(sample) or os.path.basename(os.path.normpath(sample))
            target = os.path.join(stage, tool.layout, name)
            if os.path.isdir(sample):
                shutil.copytree(sample, target, symlinks=True)
            else:
                if tool.layout:
                    os.makedirs(target)
                shutil.copy(sample, target)
        except (OSError, shutil.Error) as exc:
            return {"status": "failed", "why": "copy: " + type(exc).__name__, "seconds": 0.0}
        fill = {"python": sys.executable, "repo": REPO, "venv": venv, "target": target, "stage": stage, "out": out}
        argv = [fill_in(a, fill) for a in tool.argv]
        if isolate:
            argv = ["unshare", "-rn"] + argv
        # No API key, proxy or setting of the person who runs this reaches a scanner.
        env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": home, "USERPROFILE": home, "LANG": "C.UTF-8"}
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        start = time.monotonic()
        with open(os.path.join(tmp, "stdout"), "w+b") as stdout:
            proc = subprocess.Popen(argv, cwd=out, env=env, stdin=subprocess.DEVNULL, stdout=stdout,
                                    stderr=subprocess.DEVNULL, start_new_session=True)
            try:
                code = proc.wait(timeout=limit)
            except subprocess.TimeoutExpired:
                return {"status": "timeout", "seconds": round(time.monotonic() - start, 2)}
            finally:
                if proc.poll() is None or hasattr(os, "killpg"):  # and whatever it left running
                    try:
                        os.killpg(proc.pid, signal.SIGKILL) if hasattr(os, "killpg") else proc.kill()
                    except (ProcessLookupError, PermissionError):
                        pass
                    proc.wait()
            seconds = round(time.monotonic() - start, 2)
            stdout.seek(0)
            try:
                found, second = tool.read(stdout.read().decode("utf-8", "replace"), out)
            except Exception as exc:  # no report, or not one that can be read: the scan failed
                # Only the kind of error: its text could quote the sample.
                return {"status": "failed", "why": "exit %d, %s" % (code, type(exc).__name__), "seconds": seconds}
        return {"status": "ok", "level": found, "second": second, "seconds": seconds}


def read_list(path, first, seed):
    """The samples of a list, without repeats; with `first`, that many of the list shuffled with `seed`."""
    with open(path, encoding="utf-8") as fh:
        samples = list(dict.fromkeys(line.rstrip("\r\n") for line in fh if line.strip()))
    total = len(samples)
    if first and first < total:
        random.Random(seed).shuffle(samples)
        samples = samples[:first]
    return samples, total


def read_rows(path):
    rows = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                    rows[row["tool"], row["set"], row["sample"]] = row
                except (ValueError, KeyError):  # the line that was being written when a run was stopped
                    pass
    return rows


def run(tools, versions, venvs, sets, rows_path, limit, isolate, progress=None):
    """Scans what has no row yet. Sample by sample and set by set, so that a stopped run is the same for every tool."""
    rows = read_rows(rows_path)
    for (name, _, _), row in rows.items():
        if name in tools and (row["version"], row["argv"]) != (versions[name], tools[name].argv):
            sys.exit("%s holds results of another version or other settings of %s. Use another --rows." % (rows_path, name))
    os.makedirs(os.path.dirname(os.path.abspath(rows_path)), exist_ok=True)
    with open(rows_path, "a+", encoding="utf-8") as fh:
        if fh.tell():
            fh.seek(fh.tell() - 1)
            if fh.read(1) != "\n":
                fh.write("\n")
        done = 0
        for index in range(max((len(samples) for samples in sets.values()), default=0)):
            for kind, samples in sets.items():
                for name, tool in tools.items():
                    if index >= len(samples) or (name, kind, samples[index]) in rows:
                        continue
                    row = {"tool": name, "set": kind, "sample": samples[index], "version": versions[name],
                           "argv": tool.argv, "isolated": isolate}
                    row.update(scan_one(tool, venv_of(venvs, name), samples[index], limit, isolate))
                    rows[name, kind, samples[index]] = row
                    fh.write(json.dumps(row) + "\n")
                    fh.flush()
                    done += 1
                    if progress and done % 20 == 0:
                        progress(done)
    return rows


def wilson(hits, total, z=1.959964):
    """The 95% Wilson interval of hits out of total, as two shares."""
    if not total:
        return (0.0, 0.0)
    share, z2 = hits / total, z * z
    middle = share + z2 / (2 * total)
    half = z * math.sqrt(share * (1 - share) / total + z2 / (4 * total * total))
    return (max(0.0, (middle - half) / (1 + z2 / total)), min(1.0, (middle + half) / (1 + z2 / total)))


def median(values):
    values = sorted(values)
    if not values:
        return None
    middle = len(values) // 2
    return values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2


def count(rows, name, kind, samples, field="level"):
    """Totals of one tool on one set. A failed, timed out or missing scan is in the total and never detected."""
    mine = [rows.get((name, kind, s)) for s in samples]
    ok = [r for r in mine if r and r["status"] == "ok"]
    result = {"samples": len(samples), "finished": len(ok),
              "failed": sum(1 for r in mine if r and r["status"] == "failed"),
              "timed_out": sum(1 for r in mine if r and r["status"] == "timeout"),
              "not_run": sum(1 for r in mine if not r),
              "median_seconds": median([r["seconds"] for r in ok]), "rates": {}}
    for label, bar in BARS:
        hits = sum(1 for r in ok if r.get(field) and LEVELS.index(r[field]) >= LEVELS.index(bar))
        low, high = wilson(hits, len(samples))
        result["rates"][label] = {"hits": hits, "percent": round(100 * hits / len(samples), 1) if samples else 0.0,
                                  "low": round(100 * low, 1), "high": round(100 * high, 1)}
    return result


def summarise(tools, versions, rows, sets):
    result = []
    for name, tool in tools.items():
        entry = {"name": tool.name, "version": versions[name], "command": " ".join(tool.argv), "mapping": tool.mapping,
                 "sets": {kind: count(rows, name, kind, samples) for kind, samples in sets.items()}}
        if tool.second:
            entry["first_reading"], other = tool.second
            entry["second_reading"] = {"what": other, "sets": {
                kind: count(rows, name, kind, samples, "second") for kind, samples in sets.items()}}
        result.append(entry)
    return result


def table(header, lines):
    return ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)] + ["| " + " | ".join(x) + " |" for x in lines]


def rate(counts, label):
    r = counts["rates"][label]
    return "%.1f%% (%.1f to %.1f)" % (r["percent"], r["low"], r["high"])


def markdown(data, notes):
    tools, sizes = data["tools"], data["sets"]
    kinds = [k for k in ("malicious", "ordinary") if k in sizes]
    heads = {"malicious": "malicious: detected", "ordinary": "ordinary: false alarms"}
    header = ["Scanner"] + ["%s, %s" % (heads[k], label) for k in kinds for label, _ in BARS]
    out = ["# Scoreboard", "", "Date: %s. %s" % (data["date"], data["run"]), ""]
    for kind in kinds:
        used, total = sizes[kind]["used"], sizes[kind]["listed"]
        which = "all %d" % total if used == total else "%d of %d, the first of the list shuffled with seed %d" % (
            used, total, data["seed"])
        out.append("- %s samples: %s." % (kind.capitalize(), which))
    out += ["", "## Result", "", "Each rate has its 95% Wilson interval. A scan that failed or timed out counts as not "
            "detected, so it also counts as no false alarm: read the next table with this one.", ""]
    readings = []
    for t in tools:     # the ways to read one tool's scans stand together, none of them hidden
        if "second_reading" in t:
            readings.append((t["name"] + ", " + t["second_reading"]["what"], t["second_reading"]["sets"]))
        readings.append((t["name"] + (", " + t["first_reading"] if "second_reading" in t else ""), t["sets"]))
    out += table(header, [[name] + [rate(sets[k], label) for k in kinds for label, _ in BARS] for name, sets in readings])
    out += ["", "## Scans", ""]
    out += table(["Scanner", "Set", "Samples", "Finished", "Failed", "Timed out", "Not run", "Median seconds"], [
        [t["name"], k] + [str(t["sets"][k][f]) for f in ("samples", "finished", "failed", "timed_out", "not_run")] +
        ["-" if t["sets"][k]["median_seconds"] is None else "%.2f" % t["sets"][k]["median_seconds"]]
        for t in tools for k in kinds])
    out += ["", "Seconds are for one whole process, start included, on finished scans.", "", "## Scanners and settings", ""]
    for t in tools:
        out += ["### %s %s" % (t["name"], t["version"]), "", "```", t["command"], "```", "", t["mapping"], ""]
    if notes:
        out += [notes.strip(), ""]
    return "\n".join(out)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--malicious", help="list of malicious sample folders")
    p.add_argument("--ordinary", help="list of ordinary sample folders")
    p.add_argument("--out", required=True, help="writes OUT.md and OUT.json")
    p.add_argument("--rows", default=os.path.join(HERE, "local", "scoreboard.jsonl"))
    p.add_argument("--venvs", default=os.path.join(HERE, "local", "venvs"))
    p.add_argument("--install", action="store_true")
    p.add_argument("--tools", default=",".join(TOOLS))
    p.add_argument("--first", type=int, default=0, help="only this many of each list, shuffled with --seed")
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--timeout", type=float, default=120, help="seconds for one scan")
    p.add_argument("--notes", help="Markdown to put at the end of OUT.md")
    p.add_argument("--report", action="store_true", help="scan nothing, write the tables from --rows")
    p.add_argument("--no-isolation", action="store_true", help="let the scanners reach the network")
    args = p.parse_args(argv)
    if not (args.malicious or args.ordinary):
        p.error("give --malicious, --ordinary or both")
    tools = {name: TOOLS[name]() for name in args.tools.split(",")}
    for name, tool in tools.items():
        if args.install and tool.package:
            install(name, tool, args.venvs)
    versions = {name: version_of(name, tool, args.venvs) for name, tool in tools.items()}
    sets, sizes = {}, {}
    for kind in ("malicious", "ordinary"):
        if getattr(args, kind):
            sets[kind], total = read_list(getattr(args, kind), args.first, args.seed)
            sizes[kind] = {"used": len(sets[kind]), "listed": total}
    if args.report:
        rows = read_rows(args.rows)
    else:
        isolate = not args.no_isolation
        if isolate and (not shutil.which("unshare") or subprocess.run(["unshare", "-rn", "true"]).returncode):
            sys.exit("`unshare -rn` does not work here, so the scanners cannot be cut off the network. "
                     "Use Linux, or --no-isolation and say so with the results.")
        rows = run(tools, versions, args.venvs, sets, args.rows, args.timeout, isolate,
                   lambda done: print("%d scans" % done, flush=True))
    used = [rows.get((n, k, s)) for n in tools for k, samples in sets.items() for s in samples]
    offline = "with no network (`unshare -rn`)" if all(r.get("isolated") for r in used if r) else "WITH network access"
    data = {"date": time.strftime("%Y-%m-%d"), "seed": args.seed, "timeout_seconds": args.timeout, "sets": sizes,
            "run": "Each scanner ran %s and an empty home folder, one scan at a time, with %g seconds for a scan, on "
                   "%s, Python %s, %d cores." % (offline, args.timeout, platform.system(), platform.python_version(),
                                                 os.cpu_count() or 1),
            "tools": summarise(tools, versions, rows, sets)}
    notes = ""
    if args.notes:
        with open(args.notes, encoding="utf-8") as fh:
            notes = fh.read()
    with open(args.out + ".json", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=1)
        fh.write("\n")
    with open(args.out + ".md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(markdown(data, notes))


if __name__ == "__main__":
    main()
