"""The GitHub Action: read the inputs, run the scanner, write the step summary and the outputs.

action.yml starts this file as `python -I action/run.py`. The repository being scanned is untrusted (it may come from
a stranger's pull request), so three things hold everywhere below:

1. No code from the scanned repository can run. Isolated mode (-I) ignores PYTHONPATH and keeps the working folder off
   the import path, and the scanner package is loaded by its full path from the action's own checkout.
2. Names taken from the scanned repository are data. They are escaped for the place they are written to: the log
   (workflow commands), the step summary (Markdown and HTML) and the outputs file (line breaks).
3. A scan that did not happen is an error (exit code 2), never a pass.

Inputs arrive as SKILLAUDIT_* environment variables, one per input, so no value is ever parsed by a shell.
"""
import importlib.util
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import quote, unquote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_URL = "https://github.com/MehulKumars/skillaudit"
SEVERITIES = ["info", "low", "medium", "high", "critical"]
VERDICTS = ["CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SKIP_DIRS = ("node_modules", ".git", "__pycache__", ".venv", "venv")  # the folders the scanner does not split on
MAX_ROWS = 50               # rows per table; GitHub drops a step summary over 1 MiB
MAX_SARIF_RESULTS = 5000    # GitHub shows 5,000 results per run and rejects the whole file above 25,000

# Scanner options that have an input of their own, or that make the scanner exit 0 without scanning.
OWNED_OPTIONS = {"paths": "path", "output": "output", "format": "formats", "fail_on": "fail-on",
                 "allowlist": "allowlist", "baseline": "baseline", "check_lock": "lock", "sarif": "formats",
                 "discover": "path", "stdout": None, "dry_run": None, "list_rules": None, "list_rules_md": None}


class ActionError(Exception):
    """The scan could not be done. `quoted` holds names and values, which are escaped where they are written."""

    def __init__(self, text, quoted=""):
        super().__init__(text, quoted)


# ------------------------------------------------------------------ the scanner

def load_scanner():
    """Import skillaudit from the action's checkout by its full path; sys.path is left alone."""
    folder = os.path.join(ROOT, "skillaudit")
    spec = importlib.util.spec_from_file_location("skillaudit", os.path.join(folder, "__init__.py"),
                                                  submodule_search_locations=[folder])
    module = importlib.util.module_from_spec(spec)
    sys.modules["skillaudit"] = module
    spec.loader.exec_module(module)


def scan(argv):
    """Child process: the normal command line, plus a record of the units it found.

    The record lets the parent check that every unit has a report, and turn skill-relative paths into repository
    paths. `skip` holds the checkout's own .git folder (see checkout_metadata).
    """
    record, skip = argv[0], json.loads(argv[1])
    load_scanner()
    from skillaudit import cli
    find_units, units = cli.discover_units, []

    def discover_units(*args, **kwargs):
        found = [(u[0], u[1], list(u[2]) + skip) + tuple(u[3:]) for u in find_units(*args, **kwargs)]
        units.extend([u[0], u[1]] for u in found)
        with open(record, "w", encoding="utf-8") as fh:
            json.dump(units, fh)
        return found

    cli.discover_units = discover_units
    return cli.main(argv[2:])


# ------------------------------------------------------------------ writing untrusted text

def visible(text, limit=0):
    from skillaudit.sanitize import visible as mark
    text = str(text).encode("utf-8", "backslashreplace").decode("utf-8")
    return mark(text.replace("\n", "[U+000A]").replace("\r", "[U+000D]"), limit)


def code(text, limit=160):
    """An inline code span that also survives a table cell: no backtick, pipe or backslash is left inside."""
    text = str(text).replace("\\", "/") if os.name == "nt" else str(text)
    text = re.sub(r"[`|\\]", lambda m: "[U+%04X]" % ord(m.group()), visible(text, limit))
    return "`%s`" % (text if text.strip() else "(empty)")


def prose(message):
    """(text of our own, untrusted names) as Markdown."""
    text, quoted = message
    return text + (" " + code(quoted, 600) if quoted else "")


def log(text):
    """One log line. The runner reads commands from '::' at the start of a line and from '##[' anywhere in it."""
    print("| " + visible(text, 2000).replace("##[", "[U+0023][U+0023]["), flush=True)


def annotate(message):
    text = visible(" ".join(str(part) for part in message if part), 1000).replace("%", "%25")
    print("::error title=skillaudit::" + text, flush=True)


def write_outputs(path, values):
    """name<<delimiter form with a random delimiter, so a line break in a value cannot start another output."""
    with open(path, "a", encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
        for name, value in values.items():
            mark = "skillaudit_" + secrets.token_hex(16)
            fh.write("%s<<%s\n%s\n%s\n" % (name, mark, value, mark))


# ------------------------------------------------------------------ paths

def inside(path, folder):
    path, folder = os.path.normcase(path), os.path.normcase(folder)
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def resolve(value, workspace, what):
    """Absolute path of an input, relative to the workspace, with links resolved.

    A path inside the workspace must stay inside it: the scanned repository can contain a link that points anywhere.
    A path the workflow author wrote as outside the workspace is taken as meant.
    """
    path = os.path.abspath(os.path.join(workspace, value))
    real = os.path.realpath(path)
    if inside(path, workspace) and not inside(real, os.path.realpath(workspace)):
        raise ActionError("The %s input leads out of the repository through a link:" % what, value)
    return real


def existing(value, workspace, what):
    path = resolve(value, workspace, what)
    if not os.path.exists(path):
        raise ActionError("The %s input was not found in the workspace:" % what, value)
    return path


def skill_folders(workspace):
    found = []
    for folder, dirs, files in os.walk(workspace):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        if any(f.lower() == "skill.md" for f in files):
            found.append(folder)
            dirs[:] = []
    return found


def names(folders, workspace):
    shown = [os.path.relpath(f, workspace).replace(os.sep, "/") for f in folders[:5]]
    return ", ".join(shown) + (" and %d more" % (len(folders) - 5) if len(folders) > 5 else "")


def default_target(workspace, notes):
    """.claude/skills, or the repository itself when it is a skill. Anything else needs an explicit path."""
    skills = os.path.join(workspace, ".claude", "skills")
    others = [f for f in skill_folders(workspace) if not inside(f, skills)]
    if os.path.lexists(skills):
        if others:
            notes.append(("Only .claude/skills was scanned. Set the path input to scan the other skills too:",
                          names(others, workspace)))
        return ".claude/skills"
    if others == [workspace]:
        return "."
    text = "Nothing to scan: there is no .claude/skills folder and no SKILL.md in the repository root. "
    if others:
        raise ActionError(text + "Set the path input. Skills were found in:", names(others, workspace))
    raise ActionError(text + ("Set the path input." if os.listdir(workspace) else
                              "The workspace is empty: run actions/checkout first."))


def checkout_metadata(target, workspace, notes):
    """The .git folder to leave out of the scan, as a list.

    actions/checkout up to v5 stores the job's token in .git/config, and a report quotes and decodes what it finds:
    scanning that file would put a working token into a report that is then uploaded. The .git folder of the workspace
    is written by the checkout, never by the repository (git refuses to check out a path named .git), so it is left
    out and the summary says so. A stored token in any other .git folder stops the scan.
    """
    own = os.path.join(os.path.realpath(workspace), ".git")
    skip = [own] if inside(own, target) and os.path.lexists(own) and not os.path.islink(own) else []
    for folder, dirs, _ in os.walk(target):
        if ".git" not in dirs:
            continue
        dirs.remove(".git")
        git = os.path.join(folder, ".git")
        config = os.path.join(git, "config")
        if git in skip or not os.path.isfile(config):
            continue
        with open(config, "rb") as fh:
            if b"extraheader" in fh.read(1 << 20).lower():
                raise ActionError("This file holds the token that actions/checkout stored, and a report would copy it. "
                                  "Set persist-credentials: false on that checkout:", config)
    if skip:
        notes.append(("Not scanned, because the checkout wrote it and the repository cannot:", ".git"))
    return skip


# ------------------------------------------------------------------ the run

def build_command(get, workspace, reports, notes):
    """(target, scanner arguments). Every value is one list item, and values that could start with a dash are joined
    to their option with '=' or follow '--'."""
    from skillaudit.cli import build_parser
    parser = build_parser()

    def refuse(message):
        raise ActionError("Invalid input:", message)

    parser.error = refuse
    try:
        extra = shlex.split(get("args"))
    except ValueError as exc:
        raise ActionError("Invalid input: args:", exc)
    try:
        given, default = parser.parse_args(extra), parser.parse_args([])
    except SystemExit:
        raise ActionError("Invalid input: args may not contain --help or --version.")
    for option, name in OWNED_OPTIONS.items():
        if getattr(given, option, None) != getattr(default, option, None):
            raise ActionError("Invalid input: args may not set --%s%s." % (
                option.replace("_", "-"), "; use the %s input" % name if name else ""))

    target = existing(get("path") or default_target(workspace, notes), workspace, "path")
    formats = [f.strip().lower() for f in (get("formats") or "md,json,html,sarif").split(",") if f.strip()]
    if not formats or set(formats) - {"md", "json", "html", "sarif"}:
        raise ActionError("Invalid input: formats takes md, json, html and sarif, not:", get("formats"))
    command = extra + ["--color=never", "--fail-on=" + (get("fail-on") or "high"), "--output=" + reports,
                       "--format=" + ",".join(sorted(set(formats) | {"json"}))]  # json is read back below
    for name, option in (("allowlist", "--allowlist="), ("baseline", "--baseline="), ("lock", "--check-lock=")):
        if get(name):
            command.append(option + existing(get(name), workspace, name))
    command += ["--", target]
    parser.parse_args(command)
    return target, formats, command


def run_scanner(command, record, skip, workspace):
    """Run the scanner in its own isolated process and copy its output to the log with commands switched off."""
    token = secrets.token_hex(20)
    print("::stop-commands::" + token, flush=True)
    try:
        child = subprocess.Popen([sys.executable, "-I", "-B", "-X", "utf8", os.path.abspath(__file__), "--scan", record,
                                  json.dumps(skip)] + command, cwd=workspace, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for line in child.stdout:
            log(line.decode("utf-8", "replace").rstrip("\r\n"))
        return child.wait()
    finally:
        print("::%s::" % token, flush=True)


def read_reports(reports, record):
    """[(unit root, report folder, report)]. Raises when a unit has no readable report."""
    try:
        with open(record, encoding="utf-8") as fh:
            units = json.load(fh)
    except (OSError, ValueError):
        raise ActionError("The scanner stopped before it scanned anything. See the log.")
    folders = [reports] + sorted(e.path for e in os.scandir(reports) if e.is_dir()) if os.path.isdir(reports) else []
    out, missing = [], len(units)
    for folder in folders:
        try:
            with open(os.path.join(folder, "report.json"), encoding="utf-8") as fh:
                report = json.load(fh)
        except (OSError, ValueError):
            continue
        missing -= 1
        root = next((r for n, r in units if n == report["unit_name"]), units[0][1])
        out.append((root, folder, report))
    return out, missing


def merge_sarif(scanned, workspace):
    """One SARIF run with paths relative to the repository.

    The scanner writes one file per skill with paths relative to the skill. Code scanning needs repository paths to
    place an alert, and rejects an upload with several runs of the same tool.
    """
    base = os.path.realpath(workspace)
    rules, results, run = {}, [], None
    for root, folder, _ in scanned:
        path = os.path.join(folder, "report.sarif")
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        os.remove(path)
        run = doc["runs"][0]
        home = root if os.path.isdir(root) else os.path.dirname(root)
        for rule in run["tool"]["driver"]["rules"]:
            rule["shortDescription"]["text"] = unlink(rule["shortDescription"]["text"])
            rules.setdefault(rule["id"], rule)
        for result in run["results"]:
            place = result["locations"][0]["physicalLocation"]
            name, member = unquote(place["artifactLocation"]["uri"], errors="surrogateescape"), ""
            if not os.path.lexists(os.path.join(home, name)):
                name, _, member = name.partition("!/")
            text = result["message"]["text"]
            if not os.path.lexists(os.path.join(home, name)):  # about the package, or a name shown with markers
                name = "SKILL.md" if os.path.isfile(os.path.join(home, "SKILL.md")) else ""
                place.pop("region", None)
            elif member:
                text += " (inside the archive, at %s)" % visible(member, 200)
                place.pop("region", None)
            full = os.path.normpath(os.path.join(home, name))
            shown = os.path.relpath(full, base) if inside(full, base) else os.path.basename(full)
            place["artifactLocation"]["uri"] = quote(shown.replace(os.sep, "/"), safe="/", errors="surrogateescape")
            result["message"]["text"] = unlink(text)
            results.append(result)
    results.sort(key=lambda r: -SEVERITIES.index(r["properties"]["severity"]))
    run["tool"]["driver"].update(rules=list(rules.values()), informationUri=REPO_URL)
    return {"$schema": doc["$schema"], "version": doc["version"],
            "runs": [{"tool": run["tool"], "results": results[:MAX_SARIF_RESULTS]}]}


def unlink(text):
    """SARIF message text may hold [text](target) links; text quoted from a skill must not become one."""
    return text.replace("](", "] (")


def failing(report, threshold):
    """How many findings are at or above the threshold, counted before --min-severity hides any."""
    if threshold == "none":
        return 0
    counts = report["stats"]["by_severity"]
    return sum(counts.get(s, 0) for s in SEVERITIES[SEVERITIES.index(threshold):])


def audit(get, workspace, temp, state):
    """Do the scan. Fills `state` as it goes, so the summary can show what is known if it fails half way."""
    work = tempfile.mkdtemp(prefix="skillaudit-", dir=temp)
    reports, record = os.path.join(work, "reports"), os.path.join(work, "units.json")
    output = resolve(get("output"), workspace, "output") if get("output") else ""
    if output and os.path.lexists(output) and (not os.path.isdir(output) or os.listdir(output)):
        raise ActionError("The output input must name a new or empty folder, so that files already in it cannot pass for "
                          "reports of this scan:", get("output"))
    threshold = state["threshold"] = get("fail-on") or "high"
    target, formats, command = build_command(get, workspace, reports, state["notes"])
    state["target"] = os.path.relpath(target, os.path.realpath(workspace)) if inside(
        target, os.path.realpath(workspace)) else target
    skip = checkout_metadata(target, workspace, state["notes"])

    exit_code = run_scanner(command, record, skip, workspace)

    scanned, missing = read_reports(reports, record)
    state["scanned"] = scanned
    if "sarif" in formats and scanned and not missing and exit_code in (0, 1):
        state["sarif"] = "skillaudit.sarif"
        with open(os.path.join(reports, state["sarif"]), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(merge_sarif(scanned, workspace), fh, indent=2)
    if "json" not in formats:
        for _, folder, _ in scanned:
            os.remove(os.path.join(folder, "report.json"))
    if output and os.path.isdir(reports):
        shutil.copytree(reports, output, dirs_exist_ok=True)
        reports = output
    state["reports"] = reports if os.path.isdir(reports) else ""

    failed = [r["unit_name"] for _, _, r in scanned if r["verdict"] == "ERROR"]
    if failed and exit_code != 1:
        raise ActionError("Some skills could not be scanned:", ", ".join(failed))
    if exit_code not in (0, 1):
        raise ActionError("The scanner stopped with an error (exit code %d). See the log." % exit_code)
    if missing or not scanned:
        raise ActionError("%d of %d skills could not be scanned. See the log." % (missing, missing + len(scanned)))
    if failed:  # exit code 1: what was found is certain, whatever the rest holds
        state["notes"].append(("Some skills could not be scanned:", ", ".join(failed)))
    if not sum(r["coverage"]["files"] for _, _, r in scanned):
        raise ActionError("Nothing to scan: there are no files in", state["target"])
    verdicts = {r["verdict"] for _, _, r in scanned} - {"ERROR"}
    if not verdicts or verdicts - set(VERDICTS):
        raise ActionError("The scanner gave no verdict this action knows:", ", ".join(sorted(verdicts)))
    if not any(r["is_skill"] for _, _, r in scanned):
        state["notes"].append(("No SKILL.md was found. The files were scanned, but not as a skill.", ""))
    state["verdict"] = max(verdicts, key=VERDICTS.index)
    return 1 if exit_code or any(failing(r, threshold) for _, _, r in scanned) else 0


# ------------------------------------------------------------------ the step summary

def table(head, rows):
    if not rows:
        return []
    out = ["", "| %s |" % " | ".join(head), "|%s" % ("---|" * len(head))]
    out += ["| %s |" % " | ".join(str(c) for c in row) for row in rows[:MAX_ROWS]]
    return out + (["", "%d more in the reports." % (len(rows) - MAX_ROWS)] if len(rows) > MAX_ROWS else [])


def summary(state, exit_code, workspace):
    lines = ["### skillaudit: %s, verdict %s" % (["passed", "failed", "error"][exit_code], state["verdict"]), ""]
    if state["error"]:
        lines += [prose(state["error"]), ""]
    if state["target"]:
        lines.append("Scanned %s. %s" % (code(state["target"]), "Findings do not fail the step."
                                         if state["threshold"] == "none" else
                                         "A finding or a verdict of %s or above fails the step." % code(state["threshold"])))
    lines += ["", *("- " + prose(n) for n in state["notes"])]
    units, found = [], []
    base = os.path.realpath(workspace)
    threshold = state["threshold"] if state["threshold"] in SEVERITIES else "high"
    added_up = []
    for root, _, r in state["scanned"]:
        n = r["stats"]["by_severity"]
        rank = VERDICTS.index(r["verdict"]) if r["verdict"] in VERDICTS else len(VERDICTS)
        units.append((-rank, -r["risk_score"], [
            r["verdict"] if r["verdict"] in VERDICTS else code(r["verdict"]), int(r["risk_score"]), n["critical"],
            n["high"], n["medium"], n["low"], len(r["suppressed"]), code(r["unit_name"])]))
        home = root if os.path.isdir(root) else os.path.dirname(root)
        prefix = os.path.relpath(home, base).replace(os.sep, "/") + "/" if inside(home, base) else ""
        shown = SEVERITIES.index(threshold)
        if r["verdict"].lower() in SEVERITIES[shown:] and not failing(r, threshold):   # many lesser findings added up to it
            shown = max([SEVERITIES.index(f["severity"]) for f in r["findings"]] or [shown])
            added_up.append(r["unit_name"])
        for f in r["findings"]:
            if SEVERITIES.index(f["severity"]) >= shown:
                where = (prefix if prefix != "./" else "") + (f["path"] or "(skill)")
                found.append((-SEVERITIES.index(f["severity"]), [
                    f["severity"], code(f["rule_id"]), code(where + (":%d" % f["line"] if f["line"] else "")),
                    code(f["title"])]))
    lines += table(["Verdict", "Risk", "Critical", "High", "Medium", "Low", "Allowlisted", "Skill"],
                   [row for _, _, row in sorted(units, key=lambda u: u[:2])])
    lines += table(["Severity", "Rule", "Where", "Finding"], [row for _, row in sorted(found, key=lambda f: f[0])])
    if added_up:
        lines += ["", "Lesser findings add up to the verdict of %s." % ", ".join(code(n) for n in added_up[:MAX_ROWS])]
    if exit_code == 1 and not added_up and not any(failing(r, state["threshold"]) for _, _, r in state["scanned"]):
        lines += ["", "No finding reached the threshold; the scanner failed for the reason in the log."]
    lines += ["", "A pass means that no known malicious pattern was found, not that a skill is safe."]
    return "\n".join(lines) + "\n"


def main(env):
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    workspace = os.path.abspath(env.get("GITHUB_WORKSPACE") or os.getcwd())
    state = {"verdict": "ERROR", "error": None, "target": "", "threshold": "high", "notes": [], "scanned": [],
             "reports": "", "sarif": ""}

    def get(name):
        return env.get("SKILLAUDIT_" + name.upper().replace("-", "_"), "")

    load_scanner()
    try:
        exit_code = audit(get, workspace, env.get("RUNNER_TEMP") or None, state)
    except ActionError as exc:
        exit_code, state["error"] = 2, exc.args
    except Exception as exc:  # anything unexpected is an error, never a pass
        exit_code, state["error"] = 2, ("Unexpected error:", "%s: %s" % (type(exc).__name__, exc))
    if exit_code == 2:
        state["verdict"] = "ERROR"

    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8", newline="\n") as fh:
            fh.write(summary(state, exit_code, workspace))
    if env.get("GITHUB_OUTPUT"):
        write_outputs(env["GITHUB_OUTPUT"], {
            "exit-code": exit_code, "verdict": state["verdict"], "report-dir": state["reports"],
            "sarif-file": os.path.join(state["reports"], state["sarif"]) if state["sarif"] and exit_code != 2 else ""})
    for note in state["notes"]:
        log(" ".join(note))
    if state["reports"]:
        log("Reports: " + state["reports"])
    if exit_code:
        annotate(state["error"] or ("Verdict %s. The findings are in the job summary." % state["verdict"],))
    else:
        log("Passed, verdict %s." % state["verdict"])
    return exit_code


if __name__ == "__main__":
    if not sys.flags.isolated:
        sys.exit("run this file with python -I, so that nothing in the scanned repository can be imported")
    sys.exit(scan(sys.argv[2:]) if sys.argv[1:2] == ["--scan"] else main(os.environ))
