"""Command-line interface."""
from __future__ import annotations

import argparse
import ast
import json
import os
import pkgutil
import re
import sys
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from . import TOOL_NAME, __version__, iocs, lock, report_data, report_html, report_md, skillmd
from .model import SEVERITIES, ScanResult, hidden_note, sev_rank
from .rules import CATEGORY_INFO, all_rules, load_custom_rules
from .redaction import clean
from .sanitize import redact_home, visible
from .scanner import OUTSIDE, ScanOptions, Scanner, describe_error, discover_units
from .structure import WIN_RESERVED
from .walker import find_skill_dirs

RENDERERS = {"md": report_md.render, "json": report_data.to_json, "html": report_html.render, "sarif": report_data.to_sarif}

DISCOVER_ROOTS = [
    "~/.claude/skills", "~/.claude/plugins", "./.claude/skills", "~/.codex/skills", "~/.agents/skills",
    "~/.openclaw/skills", "~/.openclaw/workspace/skills", "~/.clawdbot/skills", "~/.moltbot/skills",
    "~/.cursor/skills", "~/.gemini/skills", "~/.config/opencode/skill", "~/.config/opencode/skills",
    "~/.copilot/skills", "~/.windsurf/skills", "~/.config/goose/skills",
]

COLORS = {"critical": "\033[97;41m", "high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "info": "\033[90m",
          "CRITICAL": "\033[97;41m", "HIGH": "\033[30;101m", "MEDIUM": "\033[30;103m", "LOW": "\033[30;104m",
          "CLEAN": "\033[30;102m", "ERROR": "\033[97;41m", "bold": "\033[1m", "dim": "\033[2m", "reset": "\033[0m"}


def _enable_ansi() -> bool:
    if not sys.stdout.isatty():
        return False
    if sys.platform == "win32":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            h = k32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if k32.GetConsoleMode(h, ctypes.byref(mode)):
                k32.SetConsoleMode(h, mode.value | 0x0004)
        except Exception:
            return False
    return True


def _c(enabled: bool, key: str, text: str) -> str:
    return "%s%s%s" % (COLORS.get(key, ""), text, COLORS["reset"]) if enabled else text


def show(text: str, limit: int = 0) -> str:
    """Text that can quote a scanned file, made safe for the console: no control characters and no secrets."""
    return visible(clean(text), limit)


def _below_cwd(path: str) -> str:
    """`path` relative to the current folder with forward slashes; "" when it is not below it.

    The same folder can have two names: on macOS /tmp is a link to /private/tmp, and the current folder is known by the
    second. So a path that seems to be elsewhere is tried again with the links above it resolved."""
    folder, name = os.path.split(os.path.abspath(path))
    for candidate in (path, os.path.join(os.path.realpath(folder), name)):
        try:
            rel = os.path.relpath(candidate).replace(os.sep, "/")
        except (ValueError, OSError):
            continue
        if rel != ".." and not rel.startswith("../"):
            return rel
    return ""


def _shown_path(p: str) -> str:
    """Relative to the current folder when possible, otherwise with the home folder shown as ~."""
    return _below_cwd(p).replace("/", os.sep) or redact_home(p)


def _safe(name: str) -> str:
    """A folder name that every system accepts."""
    s = (re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "unit")[:80].rstrip(".")
    return "_" + s if WIN_RESERVED.match(s) else s


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Offline, LLM-free static security auditor for AI-agent skills (SKILL.md folders, archives, "
                    "plugin/marketplace repos, rules files, MCP server folders). Writes Markdown/JSON/HTML/SARIF "
                    "reports for human or LLM review. Never executes scanned content.",
        epilog="Exit codes: 0 = scanned completely and nothing is at/above --fail-on; 1 = the verdict of a skill, or a finding in anything else, is at/above it; "
               "2 = error, or an incomplete scan: a limit, a missing permission or a fault kept the scanner from content "
               "that it can read otherwise (all COVERAGE-* findings and archive limits). 1 wins when both apply. Formats "
               "that no setting can open (7z, encrypted archives, compiled code) are findings with a severity. "
               "'skillaudit guard' checks a skill before Claude Code uses it: see 'skillaudit guard --help'.")
    p.add_argument("paths", nargs="*", help="skill folder, SKILL.md, archive (.zip/.skill/.tar.gz), or a folder of skills")
    p.add_argument("-o", "--output", help="output directory (default: ./skillaudit-reports/<name>-<timestamp>)")
    p.add_argument("-f", "--format", default="md,json,html,sarif",
                   help="comma-separated report formats: md,json,html,sarif (default: all)")
    p.add_argument("--stdout", choices=["md", "json", "sarif", "none"], default="none",
                   help="also print one report to stdout, and everything else to stderr (single unit only)")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "info", "none"],
                   help="exit 1 if the verdict of a skill, or a finding in anything else, is at or above this severity (default: high); none = "
                        "findings never fail the run (an incomplete scan still exits 2)")
    p.add_argument("--min-severity", default="info", choices=["critical", "high", "medium", "low", "info"],
                   help="omit findings below this severity from reports (scoring still uses all)")
    p.add_argument("--max-text-size", type=_size, default=50, metavar="MB",
                   help="text analysed per scan unit in MB (default 50, which can take minutes; leaving something out is "
                        "a HIGH finding and makes the scan incomplete)")
    p.add_argument("--max-file-size", type=_size, default=64, metavar="MB",
                   help="max bytes read per file in MB (default 64; a larger file makes the scan incomplete)")
    p.add_argument("--rules", action="append", default=[], metavar="FILE", help="extra rules JSON (repeatable)")
    p.add_argument("--indicators", metavar="FILE",
                   help="also use this list of known malicious servers, files and packages: a newer copy of "
                        "skillaudit/indicators.json from the repository")
    p.add_argument("--allowlist", metavar="FILE", help="auditor-controlled suppressions JSON")
    p.add_argument("--baseline", metavar="REPORT_JSON", help="previous report.json to diff against (rug-pull detection)")
    p.add_argument("--write-lock", metavar="FILE",
                   help="record the SHA-256 of every file of the units that pass --fail-on (commit this file)")
    p.add_argument("--check-lock", metavar="FILE",
                   help="exit 1 when anything differs from the lockfile: a file added, removed or changed, a unit missing "
                        "or not locked. Only compares hashes; add -o to scan and write reports as well")
    p.add_argument("--sarif", metavar="FILE",
                   help="also write the findings of all units to one SARIF file with paths relative to the current folder, "
                        "for code scanning (the report.sarif of a unit has paths relative to that unit)")
    p.add_argument("--embed", choices=["none", "flagged", "all"], default="flagged",
                   help="embed sanitised source in the reports: SKILL.md + flagged files (default), all, or none")
    p.add_argument("--no-split", action="store_true", help="treat a folder of many skills as one unit")
    p.add_argument("--show-full-paths", action="store_true",
                   help="keep your real home-folder path in reports (default: shown as ~ so shared reports "
                        "do not reveal your username)")
    p.add_argument("--discover", action="store_true", help="find and scan installed skills in well-known locations")
    p.add_argument("--dry-run", action="store_true", help="with --discover: only list what would be scanned")
    p.add_argument("--list-rules", action="store_true", help="print the rule catalog and exit")
    p.add_argument("--list-rules-md", action="store_true", help="print the rule catalog as Markdown and exit")
    p.add_argument("-q", "--quiet", action="store_true", help="minimal console output")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("--color", choices=["auto", "always", "never"], default="auto", help="ANSI colours (default: auto)")
    p.add_argument("--version", action="version", version="%s %s" % (TOOL_NAME, __version__))
    return p


RULE_ID = re.compile(r"[A-Z][A-Z0-9]+(?:-[A-Z0-9]+)+")


def builtin_checks() -> Dict[str, Tuple[str, str]]:
    """{rule id: (severity, title)} for the checks that are code instead of regex rules.

    Read from this package's own source, where every check is written as an id followed by its title and severity,
    so the list cannot drift from the code."""
    package = __name__.rpartition(".")[0]
    found: Dict[str, Tuple[str, str]] = {}
    for mod in sorted(m.name for m in pkgutil.iter_modules(sys.modules[package].__path__)):
        if mod in ("rules", "cli"):
            continue
        try:
            tree = ast.parse(pkgutil.get_data(package, mod + ".py") or b"")
        except OSError:  # installed without sources
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                kw = {k.arg: k.value for k in node.keywords}
                seq = [kw["rule_id"], kw.get("title"), kw.get("severity")] if "rule_id" in kw else node.args
            elif isinstance(node, (ast.Tuple, ast.List)):
                seq = node.elts
            else:
                continue
            for i, item in enumerate(seq[:-1]):
                rid, title = (_literal(x) for x in (item, seq[i + 1]))
                if not RULE_ID.fullmatch(rid) or RULE_ID.fullmatch(title):
                    continue
                if title in SEVERITIES:  # the special-file-name table: id, severity, category, title
                    found.setdefault(rid, (title, _literal(seq[i + 3])))
                    continue
                if not title and not isinstance(node, ast.Call):
                    continue
                # first of the following arguments that names severities ("high" if x else "medium" names two)
                named = [sorted({n.value for n in ast.walk(s) if isinstance(n, ast.Constant) and n.value in SEVERITIES},
                                key=sev_rank, reverse=True) for s in seq[i + 2:i + 4] if s is not None]
                found.setdefault(rid, (" / ".join(next((n for n in named if n), [])) or "varies",
                                       title or "(depends on what was found)"))
    for tag, (sev, _, title) in iocs.TAG_SEVERITY.items():
        if sev != "info":
            found.setdefault("IOC-" + tag.upper(), (sev, title))
    for key, (sev, _) in skillmd.RISKY_VENDOR_KEYS.items():
        found.setdefault("META-RISKY-FIELD-%s" % key.upper().replace("_", "-"), (sev, "Frontmatter field '%s'" % key))
    return dict(sorted(found.items()))


def _literal(node) -> str:
    """The text of a string literal; for "text %s" % value, the text with '...' where the value goes."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        node = node.left
    return re.sub(r"%[sdr]", "...", node.value) if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def list_rules(md: bool) -> str:
    rules = sorted(all_rules(), key=lambda r: (r.category, -sev_rank(r.severity), r.id))
    if not md:
        lines = ["%-34s %-9s %-20s %s" % ("ID", "SEVERITY", "CATEGORY", "TITLE")]
        lines += ["%-34s %-9s %-20s %s" % (r.id, r.severity, r.category, r.title) for r in rules]
        lines.append("\n%d regex rules (plus built-in Unicode, hidden-content, structure, archive, binary, manifest, "
                     "IOC and correlation analyzers; --list-rules-md lists those too)." % len(rules))
        return "\n".join(lines)
    builtin = builtin_checks()
    out = ["# skillaudit rule catalog", "", "%d regex rules, by category. The %d checks built into the analyzers (Unicode "
           "smuggling, hidden content, filesystem structure, archives, binaries, SKILL.md manifest, IOCs, correlation) "
           "are listed [at the end](#built-in-checks)." % (len(rules), len(builtin)), ""]
    cur = None
    for r in rules:
        if r.category != cur:
            cur = r.category
            title, refs = CATEGORY_INFO.get(cur, (cur, []))
            out += ["", "## %s (`%s`)" % (title, cur), "", "References: %s" % (", ".join(refs) or "-"), "",
                    "| ID | Severity | Confidence | Title |", "|---|---|---|---|"]
        out.append("| `%s` | %s | %s | %s |" % (r.id, r.severity, r.confidence, r.title.replace("|", "\\|")))
    out += ["", "## Built-in checks", "", "Several severities mean that it depends on what was found.", "",
            "| ID | Severity | Title |", "|---|---|---|"]
    out += ["| `%s` | %s | %s |" % (rid, sev, title.replace("|", "\\|")) for rid, (sev, title) in builtin.items()]
    return "\n".join(out) + "\n"


def discover(notes: Optional[List[str]] = None) -> List[str]:
    """Folders of the skills installed in the well-known places. A skill that is linked into one of them is returned by
    its real path (agents load it through the link). What was not searched is described in `notes`."""
    notes = notes if notes is not None else []
    found: List[str] = []
    seen = set()

    def add(folder: str) -> None:
        real = os.path.realpath(folder)
        if real not in seen:
            seen.add(real)
            found.append(real if os.path.islink(folder) else folder)
    for root in DISCOVER_ROOTS:
        base = os.path.abspath(os.path.expanduser(root))
        if not os.path.isdir(base):
            continue
        skills, links, unsearched = find_skill_dirs(base, ("node_modules", ".git", "__pycache__"))
        for d in skills:
            add(d)
        for d in links:
            if os.path.realpath(d) in find_skill_dirs(os.path.realpath(d), (), max_depth=0)[0]:
                add(d)
            else:
                notes.append("not searched (a link without a SKILL.md of its own): %s -> %s" % (d, os.path.realpath(d)))
        notes += ["could not be searched: %s" % d for d in unsearched]
    return found


def write_file(path: str, text: str) -> str:
    """Write a report through a new file that replaces `path`: a link that waits there under the report's name is
    replaced, never written through. Characters that UTF-8 cannot store become \\udcxx, which is valid JSON."""
    tmp = "%s.%d.tmp" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o666)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("utf-8", "backslashreplace"))
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    return path


def write_reports(res: ScanResult, outdir: str, formats: List[str]) -> List[str]:
    os.makedirs(outdir, exist_ok=True)
    return [write_file(os.path.join(outdir, "report." + f), RENDERERS[f](res)) for f in RENDERERS if f in formats]


def hide_below(res: ScanResult, min_severity: str) -> None:
    """--min-severity: drop lower findings from the report, and record how many were dropped.

    Verdict, score and severity counts keep describing everything that was found."""
    kept = [f for f in res.findings if sev_rank(f.severity) >= sev_rank(min_severity)]
    res.stats["min_severity"] = min_severity
    res.stats["hidden_findings"] = len(res.findings) - len(kept)
    res.findings = kept


def print_summary(res: ScanResult, color: bool, quiet: bool, file=None) -> None:
    """Names and titles can quote the scanned files, so nothing is printed without show(): a terminal would obey
    the escape sequences in it."""
    def say(text: str) -> None:
        print(text, file=file)
    s = res.stats.get("by_severity", {})
    say("")
    say(_c(color, "bold", "%s  " % show(res.unit_name, 200)) + _c(color, res.verdict, " %s " % res.verdict) +
        "  risk %d/100  |  critical %d  high %d  medium %d  low %d  info %d  |  %d files, %.1fs" % (
            res.risk_score, s.get("critical", 0), s.get("high", 0), s.get("medium", 0), s.get("low", 0),
            s.get("info", 0), res.coverage.get("files", 0), res.duration_s))
    if quiet:
        return
    say("  " + res.verdict_detail)
    note = hidden_note(res)
    if note:
        say("  " + note)
    shown = [f for f in res.findings if sev_rank(f.severity) >= sev_rank("medium")][:15]
    for f in shown:
        loc = show(f.path or "(package)", 300) + (":%d" % f.line if f.line else "")
        say("  %s %s  %s" % (_c(color, f.severity, "%-8s" % f.severity.upper()), show(f.title, 200),
                             _c(color, "dim", "%s  [%s]" % (loc.encode("ascii", "backslashreplace").decode(),
                                                            show(f.rule_id, 80)))))
    more = len([f for f in res.findings if sev_rank(f.severity) >= sev_rank("medium")]) - len(shown)
    if more > 0:
        say(_c(color, "dim", "  ... %d more medium+ findings in the report" % more))


def _worse(*codes: int) -> int:
    return max(codes, key=(0, 2, 1).index)


def exit_code(worst: int, incomplete: bool, fail_on: str) -> int:
    """1 = a finding or verdict at or above --fail-on, 2 = something was not scanned, 0 = everything was scanned and passed.

    1 wins over 2: a finding that reaches the threshold is certain whatever the unscanned part holds. An incomplete
    scan is never 0, not even with --fail-on none, which only means that findings do not fail the run."""
    if fail_on != "none" and worst >= sev_rank(fail_on):
        return 1
    return 2 if incomplete else 0


def _size(text: str) -> float:
    """A number of megabytes. Zero, negative or 'nan' would scan nothing and still look like a scan."""
    try:
        value = float(text)
    except ValueError:
        value = 0.0
    if not 0.000001 <= value <= 1_000_000:
        raise argparse.ArgumentTypeError("%r is not a size in MB above 0" % text)
    return value


def _load_json(path: str):
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def _error(text: str) -> int:
    print("error: " + text, file=sys.stderr)
    return 2


def _lock_name(name: str, root: str, target: str, discovered: bool) -> str:
    """The name of a unit in a lockfile: the same on every machine, and without the path of the home folder."""
    if discovered:  # several agents can have a skill of the same name
        shown = redact_home(os.path.abspath(target)).replace(os.sep, "/")
        return shown if shown.startswith("~/") else _below_cwd(target) or name
    if root == os.getcwd():  # the folder of a checkout can have any name
        return "." + (OUTSIDE if name.endswith(OUTSIDE) else "")
    return name


def _check_lock(path: str, units: List[Tuple[str, str, List[str]]], quiet: bool, file) -> int:
    try:
        locked = lock.load(path)
    except (OSError, ValueError) as exc:
        return _error("cannot use the lockfile %s: %s" % (show(path), show(str(exc), 300)))
    present: Dict[str, Dict[str, str]] = {}
    unread = 0
    for name, root, exclude in units:
        files, problems = lock.snapshot(root, list(exclude) + _both_paths(path))
        present[name] = lock.without_secrets(files)
        unread += len(problems)
        for text in problems:
            print("error: %s: %s" % (show(name), show(text, 300)), file=sys.stderr)
    drift = lock.compare(locked, present)
    for name, what in drift:
        print("%s: %s" % (show(name), show(what)), file=file)
    if not quiet or drift:
        print("%s: %s" % (show(path), "%d difference(s) in %d unit(s)" % (len(drift), len({n for n, _ in drift})) if drift
                          else "all %d unit(s) are as they were locked" % len(locked) if not unread
                          else "not everything could be read"), file=file)
    tools = {u["tool"] for u in locked.values()} - {"%s %s" % (TOOL_NAME, __version__)}
    if tools and not quiet:
        print("note: locked with %s; scan again to apply the rules of this version (%s)"
              % (", ".join(sorted(show(t, 60) for t in tools)), __version__), file=sys.stderr)
    return exit_code(sev_rank("critical") if drift else -1, unread > 0, "critical")


def _both_paths(path: str) -> List[str]:
    return [os.path.abspath(path), os.path.realpath(path)]


def _prepare_output(outroot: str, targets: List[str]) -> Tuple[List[str], bool]:
    """Create the output folder. Returns (paths of it that this run may leave out of the scan, lies inside a target).

    A scanned folder can bring links of its own, so the reports must not go through one that lies inside it."""
    inside = False
    for t in targets:
        base = os.path.abspath(t)
        if outroot == base or outroot.startswith(base.rstrip(os.sep) + os.sep):
            inside = True
            part = outroot
            while part != base:
                if os.path.islink(part):
                    raise OSError("the output folder leads through a link inside the scanned folder: %s" % show(part))
                part = os.path.dirname(part)
    fresh = not os.path.lexists(outroot)
    os.makedirs(outroot, exist_ok=True)
    # Only what this run creates is left out. A folder that was there before may have come with the skill.
    return (_both_paths(outroot) if fresh else []), inside


def main(argv: Optional[List[str]] = None) -> int:
    try:
        return _main(argv)
    except BrokenPipeError:  # the reader of our output is gone, as in "skillaudit ... | head"
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # Python itself would exit 1, which means "findings"
        return _error("internal error: %s" % describe_error(exc))


def _main(argv: Optional[List[str]]) -> int:
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
        sys.stderr.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["guard"]:  # a folder of that name is scanned as ./guard
        from . import guard
        return guard.main(argv[1:])
    args = build_parser().parse_args(argv)
    if args.list_rules or args.list_rules_md:
        print(list_rules(args.list_rules_md))
        return 0
    if args.color == "always":
        _enable_ansi()
        color = True
    else:
        color = args.color == "auto" and not args.no_color and _enable_ansi()
    formats = [x.strip().lower() for x in args.format.split(",") if x.strip()]
    bad = set(formats) - set(RENDERERS)
    if bad:
        return _error("unknown format(s): %s" % ", ".join(sorted(bad)))
    log = sys.stdout if args.stdout == "none" else sys.stderr  # keep stdout for the report alone

    targets = list(args.paths)
    incomplete = False
    if args.discover:
        notes: List[str] = []
        found = discover(notes)
        if not args.quiet:
            print("Discovered %d installed skill folder(s):" % len(found), file=log)
            for d in found:
                print("  " + show(_shown_path(d)), file=log)
        for n in notes:
            print("note: " + show(redact_home(n)), file=sys.stderr)
        incomplete = any(n.startswith("could not") for n in notes)
        if args.dry_run:
            return 0
        targets += found
        if not targets:
            return _error("no installed skills found")
    if not targets:
        build_parser().print_help()
        return 2

    extra = []
    try:
        for rf in args.rules:
            extra += load_custom_rules(rf)
        if args.indicators:
            new, updated = iocs.add_indicators(_load_json(args.indicators))
            print("Indicators of %s: %d that this version did not know" % (updated, new), file=sys.stderr)
        allow = _load_json(args.allowlist) if args.allowlist else None
        baseline = _load_json(args.baseline) if args.baseline else None
        scanner = Scanner(ScanOptions(
            max_file_bytes=int(args.max_file_size * 1024 * 1024), max_text_chars=int(args.max_text_size * 1_000_000),
            embed=args.embed, extra_rules=extra, allowlist=allow, baseline=baseline, split=not args.no_split,
            redact_home=not args.show_full_paths))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, re.error) as exc:
        return _error("cannot use the rules, indicators, allowlist or baseline file: %s" % describe_error(exc))

    locking = args.write_lock or args.check_lock
    units: List[Tuple[str, str, List[str]]] = []
    lock_names: List[str] = []
    for i, t in enumerate(targets):
        try:
            # In a lockfile a skill keeps its name when a second one is added next to it.
            new = discover_units(t, split=not args.no_split, **({"min_skills": 1} if locking else {}))
        except FileNotFoundError:
            return _error("not found: %s" % show(t))
        units += new
        lock_names += [clean(_lock_name(name, root, t, i >= len(args.paths))) for name, root, _ in new]
        if os.path.islink(t):
            print("note: %s is a link; scanning %s" % (show(t), show(_shown_path(os.path.realpath(t)))), file=sys.stderr)
    if locking:
        twice = sorted({n for n in lock_names if lock_names.count(n) > 1})
        if twice:
            return _error("two units are called %s; use one lockfile for each of the folders" % show(twice[0]))
        if os.path.isdir(locking) or not os.path.isdir(os.path.dirname(os.path.abspath(locking))):
            return _error("not a place for a lockfile: %s" % show(locking))
    lock_code = 0
    if args.check_lock:
        if args.write_lock:
            return _error("--check-lock and --write-lock cannot be combined")
        lock_code = _check_lock(args.check_lock, [(n, r, x) for n, (_, r, x) in zip(lock_names, units)], args.quiet, log)
        if not args.output and not args.sarif and args.stdout == "none":  # the locked content has been scanned before
            return _worse(lock_code, 2 if incomplete else 0)
    if args.stdout != "none" and len(units) > 1:
        return _error("--stdout prints one report, but there are %d units to scan" % len(units))
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base_name = _safe(units[0][0] if len(units) == 1 else (os.path.basename(os.path.abspath(targets[0])) or "scan"))
    outroot = os.path.abspath(args.output or os.path.join("skillaudit-reports", "%s-%s" % (base_name, stamp)))
    try:
        own, inside = _prepare_output(outroot, targets)
    except OSError as exc:
        return _error("cannot write to the output folder: %s" % show(str(exc)))
    if inside and args.write_lock:
        return _error("the reports would be written inside the locked folder and count as a change of it; use -o")
    if inside:
        print("note: the reports are written inside the scanned folder, where the next scan will find them. "
              "Use -o to write them somewhere else.", file=sys.stderr)

    if not args.quiet:
        print("%s %s - offline static skill audit (%d rules). Scanning %d unit(s)..." % (
            TOOL_NAME, __version__, len(scanner.rules), len(units)), file=log)
    results: List[ScanResult] = []
    locked: Dict[str, dict] = {}
    worst = -1
    used = {"index.md", "index.html"}
    for lock_name, (name, root, exclude) in zip(lock_names, units):
        unit_worst, by_score = -1, ""
        try:
            res = scanner.scan_unit(name, root, list(exclude) + own)
            if not res.files and not name.endswith(OUTSIDE):
                raise FileNotFoundError("there are no files to scan in it")  # an empty checkout must not pass
            unit_worst = max([-1] + [sev_rank(f.severity) for f in res.findings])  # before anything is hidden
            verdict = SEVERITIES.index(res.verdict.lower()) if res.verdict.lower() in SEVERITIES else -1
            if res.is_skill:  # a finding that ordinary skills show too has not counted in full: the verdict has the last word
                unit_worst = min(unit_worst, max(verdict, sev_rank("info")))
            if verdict > unit_worst:  # many lesser findings can add up to it
                if unit_worst < (len(SEVERITIES) if args.fail_on == "none" else sev_rank(args.fail_on)) <= verdict:
                    by_score = "the verdict is %s, because %d lesser findings add up to a risk of %d" % (
                        res.verdict, sum(f.severity != "info" for f in res.findings), res.risk_score)
                    print("%s: %s" % (show(name), by_score), file=sys.stderr)
                unit_worst = verdict
            worst = max(worst, unit_worst)
        except Exception as exc:  # never die on one hostile unit, and never leave it out of the reports
            res = scanner.failed_unit(name, root, exc)
        gaps = ", ".join(res.coverage["incomplete"])
        if gaps:
            incomplete = True
            print("error scanning %s: %s" % (show(name), res.error) if res.error else
                  "not scanned completely: %s: %s" % (show(name), gaps), file=sys.stderr)
        if args.write_lock:
            try:
                if args.fail_on != "none" and unit_worst >= sev_rank(args.fail_on):
                    raise ValueError("%s %s (--fail-on %s)" % ("its verdict is" if by_score else "it has", (
                        "%s" if by_score else "%s findings") % SEVERITIES[unit_worst].upper(), args.fail_on))
                if gaps:
                    raise ValueError("it was not scanned completely (%s)" % gaps)
                locked[lock_name] = lock.lock_unit(res, root, list(exclude) + own + _both_paths(args.write_lock))
            except ValueError as exc:
                incomplete = True  # exit 1 when its findings are the reason, else 2
                print("not locked: %s: %s" % (show(lock_name), show(str(exc), 500)), file=sys.stderr)
        hide_below(res, args.min_severity)
        folder = _safe(res.unit_name)  # without a secret that is part of the name
        while folder.lower() in used:  # Windows and macOS do not tell "A" from "a"
            folder += "_"
        used.add(folder.lower())
        res.options.update(_folder=folder, _formats=formats, 
                           _base=clean(_below_cwd(root) or (name if len(units) > 1 and not name.endswith(OUTSIDE) else "")))
        outdir = outroot if len(units) == 1 else os.path.join(outroot, folder)
        written: List[str] = []
        for f in formats:
            try:
                written += write_reports(res, outdir, [f])
            except Exception as exc:
                incomplete = True
                print("error writing report.%s for %s: %s" % (f, show(name), describe_error(exc)), file=sys.stderr)
        own += written
        results.append(res)
        print_summary(res, color, args.quiet, log)
        if not args.quiet:
            for w in written:
                print(_c(color, "dim", "    -> " + show(_shown_path(w))), file=log)
        if args.stdout != "none":
            print(RENDERERS[args.stdout](res))

    if args.sarif:
        try:
            write_file(os.path.abspath(args.sarif), report_data.to_sarif_index(results))
        except OSError as exc:
            incomplete = True
            print("error writing %s: %s" % (show(args.sarif), show(str(exc))), file=sys.stderr)
    if len(results) > 1:
        for f, render in (("md", report_md.render_index), ("html", report_html.render_index)):
            write_file(os.path.join(outroot, "index." + f), render(results, TOOL_NAME, __version__))
        if not args.quiet:
            print("\nSummary index: %s" % _shown_path(os.path.join(outroot, "index.html")), file=log)
    if args.write_lock:
        if locked:
            try:
                write_file(os.path.abspath(args.write_lock), lock.dump(locked))
            except OSError as exc:
                return _error("cannot write the lockfile: %s" % show(str(exc)))
        print("Locked %d of %d unit(s)%s" % (len(locked), len(units), " in " + show(_shown_path(args.write_lock)) if locked
                                             else "; the lockfile was not written"), file=log)
    return _worse(lock_code, exit_code(worst, incomplete, args.fail_on))
