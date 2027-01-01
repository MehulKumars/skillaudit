"""Scan orchestration: discover units, walk files, run every analyzer, correlate, score."""
from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import sys
import time
import traceback
import zlib
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import TOOL_NAME, __version__, correlate, iocs, learned, redaction, skillmd, structure, taint
from .engine import ContentEngine, IOCSink
from .filetypes import (ARCHIVE_MAGICS, JsonTooDeep, DAMAGED_TEXT, EXECUTABLE_MAGICS, EXT_EXPECT, EXT_KIND, NAME_KIND,
                        OPENABLE_ARCHIVES, SCRIPT_KINDS, TEXT_EXTS, decode_text, entropy, extract_strings, is_pyc, kind_for, load_json,
                        other_reading, sniff_magic, surface_for)
from .formats import Limits, analyze_binary, embedded_archive, office_text, open_archive, rtf_checks, svg_html_checks
from .formats import _pickle as pickle_findings
from .model import CONFIDENCES, SEVERITIES, FileRecord, Finding, ScanResult, TextUnit, max_sev, sev_rank
from .rules import CATEGORY_INFO, Rule, all_rules
from .redaction import Redactor
from .sanitize import redact_home, visible
from .walker import Entry, find_skill_dirs, read_ads, walk

BINARY_FIRST = EXECUTABLE_MAGICS | ARCHIVE_MAGICS | {"pdf", "ole", "png", "jpeg", "gif", "webp", "bmp", "ico", "tiff",
                                                     "mp4", "mp3", "wav", "ogg", "flac", "webm", "avi", "woff", "woff2",
                                                     "ttf", "sqlite", "lnk", "chm", "ds_store", "pickle", "pyc"}
VENDORED = ("node_modules", ".git", "__pycache__", ".venv", "venv")   # a SKILL.md in these is not a skill of its own
OUTSIDE = " (files outside skills)"
GIT_OBJECT = re.compile(r"/objects/[0-9a-f]{2}/[0-9a-f]{38}(?:[0-9a-f]{24})?$")
NOT_TEXT = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]")
PADDING = re.compile(r"\s{64,}")
MAX_FINDINGS = 50_000   # listed per unit, the most severe first; more would make reports of hundreds of MB
MANIFEST_CAP = 200_000  # characters of a SKILL.md that get the manifest checks
EMBED_LINE = 20_000     # characters of a source line kept for the report, where it is shown up to 2,000 wide
# A result is incomplete when content was left out that this scanner reads with other limits or permissions. The findings
# that say so are all those named COVERAGE-*, and these. What no setting can open (7z, a password) is no gap of that kind.
LIMIT_IDS = {"ARC-NESTING-LIMIT", "ARC-TOO-LARGE", "ARC-TOO-MANY-MEMBERS", "ARC-BUDGET-EXHAUSTED", "ARC-COMPRESSION-BOMB",
             "META-OVERSIZED"}
LIMITATIONS = [
    "Static analysis only: nothing was executed. Runtime-only behaviour (remote content fetched later, server-side "
    "rug pulls, time/condition-triggered logic) cannot be observed.",
    "Natural-language attacks have no fixed syntax; novel phrasing can evade the injection rules.",
    "Compiled code (.pyc, native binaries, wasm) is only inspected via printable strings.",
    "Pictures are not looked at: text drawn in an image, or hidden in its pixel values, is not found. Metadata, appended "
    "data and readable text between the pixels are searched.",
    "The text of a PDF is read with the character maps in the file. Scanned pages, fonts without a map and encrypted PDFs "
    "are not read.",
    "7z/rar/cab/dmg/iso archives and encrypted zip members cannot be opened offline with the standard library.",
    "Packed git history (.pack files) is not decompressed; loose git objects are.",
    "A clean result is not proof of safety. Pair this report with a sandboxed test run and author verification.",
]


@dataclass
class ScanOptions:
    max_file_bytes: int = 64 * 1024 * 1024
    max_files: int = 50000
    max_archive_depth: int = 4
    max_total_bytes: int = 8 << 30   # read from disk per unit (hashing included)
    max_text_chars: int = 50_000_000  # given to the content engine per unit; every rule reads every character
    embed: str = "flagged"           # none | flagged | all
    embed_line_cap: int = 800
    embed_total_cap: int = 800_000
    extra_rules: Sequence[Rule] = ()
    allowlist: Optional[dict] = None
    baseline: Optional[dict] = None
    split: bool = True
    redact_home: bool = True         # show the home folder as "~" in reports


def discover_units(target: str, split: bool = True, min_skills: int = 2) -> List[Tuple[str, str, List[str]]]:
    """Return [(unit_name, root_path, exclude_paths)]. A folder with fewer than `min_skills` skills stays one unit.

    A target that is itself a link is resolved, because the caller named it (skill managers install skills as links);
    no link found inside it is ever followed."""
    target = os.path.abspath(target)
    if os.path.basename(target).lower() == "skill.md" and not os.path.isdir(target) and os.path.lexists(target):
        d = os.path.dirname(target)
        return [(os.path.basename(d) or d, d, [])]
    base = os.path.basename(target) or target
    if os.path.islink(target):
        target = os.path.realpath(target)
    if not os.path.isdir(target):
        if not os.path.lexists(target) or os.path.islink(target):  # missing, a dangling link, or a loop
            raise FileNotFoundError(target)
        return [(base, target, [])]

    def has_skill_md(d: str) -> bool:
        try:
            return any(n.lower() == "skill.md" and os.path.isfile(os.path.join(d, n)) for n in os.listdir(d))
        except OSError:
            return False

    if has_skill_md(target) or not split:
        return [(base, target, [])]
    # Whatever is skipped or cannot be searched here ends up in the unit for files outside skills.
    skill_dirs = find_skill_dirs(target, VENDORED)[0]
    if len(skill_dirs) < min_skills:
        return [(base, target, [])]
    units = [(os.path.relpath(d, target).replace(os.sep, "/"), d, []) for d in skill_dirs]
    units.append((base + OUTSIDE, target, list(skill_dirs)))
    return units


def _iso_time(t: float) -> str:
    try:
        return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds") if t else ""
    except (ValueError, OverflowError, OSError):  # an archive can give a file any date, also the year 30 million
        return ""


def check_rules(rules: Sequence[Rule]) -> None:
    """A rule whose severity or file kind is misspelt would load, and then never fail a run or never run at all."""
    for r in rules:
        if r.severity not in SEVERITIES or r.confidence not in CONFIDENCES:
            raise ValueError("rule %s: severity must be one of %s and confidence one of %s"
                             % (r.id, "/".join(SEVERITIES), "/".join(CONFIDENCES)))
        unknown = sorted(set(r.kinds or ()) - KNOWN_KINDS)
        if unknown:
            raise ValueError("rule %s: \"kinds\" must be a list of %s; not %s"
                             % (r.id, ", ".join(sorted(KNOWN_KINDS)), ", ".join(map(str, unknown[:5]))))


def check_allowlist(doc) -> None:
    """Refuse an allowlist that is not understood completely: a misspelt "sha256" would turn a suppression that is
    pinned to one file into one that hides the finding for good."""
    if doc is None:
        return
    if not isinstance(doc, dict) or not isinstance(doc.get("suppress", []), list):
        raise ValueError('an allowlist is {"suppress": [{"rule": ..., "path": ..., "reason": ...}]}')
    extra = [k for k in doc if k != "suppress" and not str(k).startswith("_")]
    for i, entry in enumerate(doc.get("suppress", []), 1):
        if not isinstance(entry, dict):
            raise ValueError("allowlist entry %d is not an object" % i)
        extra += [k for k in entry if k not in ALLOWLIST_KEYS and not str(k).startswith("_")]
        if not all(isinstance(v, str) and v for k, v in entry.items() if k in ALLOWLIST_KEYS):
            raise ValueError("allowlist entry %d: every value must be a non-empty text" % i)
        if not {"rule", "path", "sha256"} & set(entry):
            raise ValueError("allowlist entry %d names no rule, path or sha256 and would suppress everything" % i)
        if entry.get("max_severity", "info") not in SEVERITIES:
            raise ValueError("allowlist entry %d: max_severity must be one of %s" % (i, "/".join(SEVERITIES)))
    if extra:
        raise ValueError("unknown allowlist key(s): %s (start a note with _)" % ", ".join(map(str, extra[:5])))


def check_baseline(doc) -> None:
    if doc is None:
        return
    files, findings = (doc.get("files"), doc.get("findings")) if isinstance(doc, dict) else (None, None)
    if not (isinstance(files, list) and all(isinstance(f, dict) and isinstance(f.get("path"), str) for f in files)
            and isinstance(findings, list) and all(isinstance(f, dict) for f in findings)):
        raise ValueError("the baseline is not a skillaudit report.json")


def _text_part(data: bytes) -> bytes:
    """The complete lines in front of the first byte that text does not contain."""
    m = NOT_TEXT.search(data)
    return data[:data.rfind(b"\n", 0, m.start()) + 1] if m else data


def describe_error(exc: BaseException) -> str:
    """'ValueError: text (engine.py:12)' with the text made safe to print: it can quote the scanned content."""
    frames = traceback.extract_tb(exc.__traceback__)
    where = " (%s:%d)" % (os.path.basename(frames[-1].filename), frames[-1].lineno) if frames else ""
    text = visible(redaction.clean(str(exc)), 200)
    return type(exc).__name__ + (": " + text if text else "") + where


ALLOWLIST_KEYS = {"rule", "path", "sha256", "max_severity", "reason"}
KNOWN_KINDS = set(EXT_KIND.values()) | set(NAME_KIND.values()) | {"binary-strings", "decoded", "hidden"}


class _Unit:
    """What the analyzers of one scan unit share."""

    def __init__(self, engine: ContentEngine, cov: dict):
        self.engine = engine
        self.findings: List[Finding] = []
        self.cov = cov
        self.limits = Limits()
        self.texts: Dict[str, Tuple[List[str], int]] = {}   # {path: (lines that may be embedded, lines in total)}
        self.kept = 0                    # characters in texts
        self.chars = 0                   # characters given to the content engine
        self.over_budget: List[str] = []
        self.manifest_links: Dict[str, str] = {}   # {file that a SKILL.md link leads to: folder of that link}
        self.failed: List[str] = []      # analyzers that raised
        self.redactor = Redactor()       # remembers the secrets in the texts it is shown
        self.started: set = set()        # names of files that some text hands to an interpreter
        self.python: Dict[str, str] = {}   # the Python files, which are also read together: see taint.py


class Scanner:
    def __init__(self, options: Optional[ScanOptions] = None):
        self.opts = options or ScanOptions()
        check_rules(self.opts.extra_rules)
        check_allowlist(self.opts.allowlist)
        check_baseline(self.opts.baseline)
        self.rules = all_rules(self.opts.extra_rules)

    # ------------------------------------------------------------------
    def scan_unit(self, name: str, root: str, exclude: Sequence[str] = ()) -> ScanResult:
        t0 = time.time()
        started = datetime.now(timezone.utc).isoformat(timespec="seconds")
        res = ScanResult(tool=TOOL_NAME, version=__version__, unit_name=name, target=root, started=started)
        sink = IOCSink()
        records: List[FileRecord] = []
        errors: List[str] = []
        skill_units: List[TextUnit] = []
        cov = {"files": 0, "text_files": 0, "binary_files": 0, "archives_opened": 0, "archive_members": 0,
               "bytes_read": 0, "partial": [], "unreadable": [], "encrypted": [], "ads_streams": 0, "errors": errors}
        ctx = _Unit(ContentEngine(self.rules, sink), cov)
        findings, texts = ctx.findings, ctx.texts
        gaps: List[Tuple[str, str, str]] = []
        all_entries: List[Entry] = []
        queue = deque(sorted(walk(root, self.opts.max_files, errors=errors, gaps=gaps,
                                  exclude=[os.path.abspath(e) for e in exclude]),
                             key=lambda e: e.name.lower() != "skill.md"))  # first, whatever the budgets allow after it
        for rel, reason, kind in gaps:
            findings.append(Finding(
                rule_id="COVERAGE-TREE-INCOMPLETE", title="Part of the folder was not looked at",
                # over a limit: an agent can read what this scanner did not. Unreadable: neither of them can.
                severity="high" if kind == "limit" else "medium", category="filesystem", path=rel, confidence="high",
                origin="coverage", message="%s. Nothing in it was scanned." % (reason[:1].upper() + reason[1:])))
        if not queue and any(not rel for rel, _, _ in gaps):
            raise OSError("the folder could not be read: %s" % "; ".join(errors))
        ctx.manifest_links = self._linked_manifests(queue, root)
        root_for_links = root if os.path.isdir(root) else os.path.dirname(root)

        read = 0
        while queue:
            e = queue.popleft()
            all_entries.append(e)
            findings.extend(self._guard(ctx, e.relpath, "the name and attribute checks", structure.check_entry, e,
                                        root_for_links))
            for stream, size in e.ads:
                cov["ads_streams"] += 1
                try:
                    data = read_ads(e.abspath, stream, self.opts.max_file_bytes)
                except OSError as exc:
                    errors.append("cannot read ADS %s:%s: %s" % (e.relpath, stream, exc))
                    findings.append(self._unreadable("%s:%s" % (e.relpath, stream), exc))
                    continue
                if stream.lower() == "zone.identifier":
                    txt = data.decode("utf-8", "replace")
                    urls = re.findall(r"(?:HostUrl|ReferrerUrl)=(\S+)", txt)
                    for u in urls:
                        sink.add("urls", u, e.relpath + ":Zone.Identifier", 0, iocs.classify_host(iocs.parse_url(u)[0], u))
                    if urls:
                        findings.append(Finding(rule_id="FS-MARK-OF-THE-WEB", title="File was downloaded from the internet",
                                                severity="info", category="filesystem", path=e.relpath, confidence="high",
                                                message="Zone.Identifier source: %s" % ", ".join(visible(u, 200) for u in urls),
                                                origin="ads"))
                    continue
                sub = Entry(relpath="%s:%s" % (e.relpath, stream), size=size, data=data, container=e.relpath,
                            depth=e.depth)
                sub.meta["ads"] = True
                queue.append(sub)
            if e.is_dir or e.is_link or e.is_junction or e.special:
                rec = FileRecord(path=e.relpath, kind="directory" if e.is_dir else ("link" if (e.is_link or e.is_junction)
                                                                                    else "special"),
                                 size=e.size, link_target=visible(e.link_target, 300), container=e.container,
                                 flags=self._flags(e))
                if not e.is_dir:
                    records.append(rec)
                continue
            if e.meta.get("encrypted"):
                cov["encrypted"].append(e.relpath)
                records.append(FileRecord(path=e.relpath, kind="encrypted", size=e.size, container=e.container,
                                          flags=self._flags(e) + ["encrypted-unscannable"]))
                continue
            if e.data is None and not e.container:
                read += e.size
                if read > self.opts.max_total_bytes:
                    ctx.over_budget.append(e.relpath)
                    records.append(FileRecord(path=e.relpath, kind="unreadable", size=e.size,
                                              flags=self._flags(e) + ["unscanned"]))
                    continue
            rec, subs, unit = self._guard(ctx, e.relpath, "the file scan", self._process_file, e, ctx,
                                          default=(None, (), None))
            if rec is None:
                rec = FileRecord(path=e.relpath, kind="unreadable", size=e.size, container=e.container,
                                 flags=self._flags(e) + ["unscanned"])
            records.append(rec)
            if unit is not None and unit.is_skill_md:
                skill_units.append(unit)
            queue.extend(subs)
            e.data = None  # an archive's members are in the queue now; keeping both would fill the memory

        if ctx.over_budget:
            n = len(ctx.over_budget)
            cov["partial"].extend(ctx.over_budget)
            findings.append(Finding(
                rule_id="COVERAGE-BUDGET", title="The unit is larger than what is scanned", severity="high",
                category="filesystem", path=ctx.over_budget[0] if n == 1 else "", confidence="high", origin="coverage",
                message="%d file(s) were NOT scanned completely, because one unit is read up to %d MB and %d million "
                        "characters of text: %s%s. Scan them on their own, or raise --max-text-size."
                        % (n, self.opts.max_total_bytes >> 20, self.opts.max_text_chars // 1_000_000,
                           ", ".join(visible(p, 120) for p in ctx.over_budget[:10]), " ..." if n > 10 else "")))
        findings.extend(self._guard(ctx, "", "the folder-level check", structure.check_tree, all_entries, root_for_links))

        # ---- SKILL.md analysis
        all_paths = {e.relpath for e in all_entries if not e.is_dir}
        skills = []
        containers = {r.path: r.container for r in records}
        for u in sorted(skill_units, key=lambda x: x.path.count("/")):
            skill_dir = ctx.manifest_links.get(u.path, posixpath.dirname(u.path))
            dir_name = posixpath.basename(skill_dir.replace("!/", "/")) if skill_dir else os.path.basename(
                root if os.path.isdir(root) else os.path.dirname(root))
            if containers.get(u.path) and skill_dir == containers[u.path] + "!":
                dir_name = ""  # at the top of an archive: "main.zip" or "x (1).zip" says nothing about the skill's name
            if len(u.text) > MANIFEST_CAP:  # no agent loads such a manifest, and the checks are not built for its size
                findings.append(Finding(
                    rule_id="META-OVERSIZED", title="SKILL.md is far too long", severity="high", category="manifest",
                    path=u.path, confidence="high", origin="coverage",
                    message="%d characters. The manifest checks only covered the first %d; the content rules covered it "
                            "all." % (len(u.text), MANIFEST_CAP)))
                u = TextUnit(u.path, u.text[:MANIFEST_CAP], u.kind, u.origin, is_skill_md=True)
            f, meta = self._guard(ctx, u.path, "the manifest analyzer", skillmd.analyze_skill_md, u, skill_dir, dir_name,
                                  all_paths, default=((), {"path": u.path}))
            findings.extend(f)
            skills.append(meta)
        if not skills:
            findings.append(Finding(rule_id="META-NO-SKILL-MD", title="No SKILL.md found", severity="info",
                                    category="manifest", path="", confidence="high", origin="manifest",
                                    message="Scanned as a generic folder/file. Skill-manifest checks were skipped."))

        # ---- secrets followed from file to file
        findings.extend(self._guard(ctx, "", "the data flow check", taint.flows, ctx.python))

        # ---- correlation
        findings.extend(self._guard(ctx, "", "the correlation step", correlate.chains, findings, skills))

        # ---- known-bad file hashes
        for r in records:
            if r.sha256 and r.sha256 in iocs.KNOWN_BAD_SHA256:
                findings.append(Finding(rule_id="IOC-KNOWN-BAD-HASH", title="File hash matches known malware",
                                        severity="critical", category="known-ioc", path=r.path, confidence="high",
                                        message="SHA-256 %s - %s" % (r.sha256, iocs.KNOWN_BAD_SHA256[r.sha256]),
                                        origin="ioc"))

        if ctx.failed:
            res.error = "%d analyzer(s) failed: %s" % (len(ctx.failed), "; ".join(ctx.failed[:3]))
            errors.extend(ctx.failed)
        findings = self._dedupe(findings)
        learned.mark_started(findings, ctx.started)
        clean = ctx.redactor.clean  # every file has been read, so all of its secrets are known
        for f in findings:
            if not f.references:
                f.references = list(CATEGORY_INFO.get(f.category, ("", []))[1])
            # Every analyzer cleans what it quotes, but one that forgets must not get raw text into a report.
            f.title, f.message, f.snippet = visible(f.title), visible(f.message), clean(visible(f.snippet))
            f.compute_fingerprint(clean(f.path))
            f.evidence = [visible(e) for e in f.evidence]
        kept, suppressed = self._apply_allowlist(findings, records)
        kept.sort(key=lambda f: (-sev_rank(f.severity), f.path, f.line, f.rule_id))

        per_file: Dict[str, List[Finding]] = {}
        for f in kept:
            per_file.setdefault(visible(f.path), []).append(f)  # findings about odd names use the visible form
        for r in records:
            fs = per_file.get(visible(r.path), [])
            r.finding_count = len(fs)
            r.max_severity = max_sev(*[f.severity for f in fs]) if fs else ""

        res.files = records
        res.findings = kept
        res.suppressed = suppressed
        res.is_skill = bool(skills)
        res.skill = {"manifests": skills}
        res.iocs = sink.export()
        res.capabilities = correlate.capability_summary(kept)
        res.risk_score, res.verdict, res.verdict_detail = correlate.score_and_verdict(
            kept, skill=res.is_skill, own={r.id for r in self.opts.extra_rules})
        cov["files"] = len(records)
        cov["incomplete"] = sorted({f.rule_id for f in kept if f.rule_id.startswith("COVERAGE") or f.rule_id in LIMIT_IDS} |
                                   ({"COVERAGE-ANALYZER-ERROR"} if res.error else set()))
        cov["limitations"] = LIMITATIONS
        res.coverage = cov
        res.stats = self._stats(kept, records)
        res.sources = self._embed_sources(kept, texts, skills)
        res.options = {"max_file_bytes": self.opts.max_file_bytes, "embed": self.opts.embed,
                       "custom_rules": len(self.opts.extra_rules), "rules": len(self.rules),
                       "allowlist": bool(self.opts.allowlist), "baseline": bool(self.opts.baseline)}
        if len(kept) > MAX_FINDINGS:  # verdict, score and counts have been computed from all of them
            res.findings = kept[:MAX_FINDINGS]
            res.stats["omitted_findings"] = len(kept) - MAX_FINDINGS
        if self.opts.baseline:
            res.baseline = self._baseline_diff(self.opts.baseline, records, kept, clean)
        res._hashes = {r.path: r.sha256 for r in records}  # for the lockfile, and in no report: names before redaction
        res._clean = clean
        ctx.redactor.clean_all(res)
        if self.opts.redact_home:
            self._redact_home(res)
        res.finished = datetime.now(timezone.utc).isoformat(timespec="seconds")
        res.duration_s = round(time.time() - t0, 2)
        return res

    def _guard(self, ctx: "_Unit", path: str, what: str, fn, *args, default=()):
        """Run one analyzer. When it raises, say so in a finding and carry on: a crash on one hostile file must not
        lose what the other analyzers, and the other files, have to say."""
        try:
            return fn(*args)
        except Exception as exc:
            why = describe_error(exc)
            ctx.failed.append("%s (%s): %s" % (visible(path) or "(package)", what, why))
            ctx.findings.append(Finding(
                rule_id="COVERAGE-ANALYZER-ERROR", title="An analyzer failed on this file", severity="high",
                category="filesystem", path=path, confidence="high", origin="coverage",
                message="%s stopped with %s. This part of the file was NOT scanned; input that breaks a scanner can be "
                        "deliberate." % (what, why)))
            return default

    @staticmethod
    def _linked_manifests(entries: Iterable[Entry], root: str) -> Dict[str, str]:
        """An agent that opens SKILL.md reads whatever a link of that name leads to. When that is another file of the
        same unit (which is scanned anyway), it has to pass the manifest checks. No link is followed on disk."""
        by_path = {e.relpath: e for e in entries}
        out = {}
        for e in [e for e in by_path.values() if e.is_link and e.name.lower() == "skill.md"]:
            cur, hops = e, 0
            while cur is not None and cur.is_link and hops < 40:
                target = os.path.join(os.path.dirname(cur.relpath), cur.link_target)
                target = os.path.relpath(target, root) if os.path.isabs(target) else os.path.normpath(target)
                cur, hops = by_path.get(target.replace(os.sep, "/")), hops + 1
            if cur is not None and not cur.is_link and not cur.is_dir and cur.name.lower() != "skill.md":
                out[cur.relpath] = posixpath.dirname(e.relpath)
        return out

    def failed_unit(self, name: str, root: str, exc: BaseException) -> ScanResult:
        """The result for a unit whose scan raised: it is reported as not scanned instead of being left out."""
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        why = describe_error(exc)
        f = Finding(rule_id="COVERAGE-SCAN-FAILED", title="The scan of this unit did not complete", severity="high",
                    category="filesystem", confidence="high", origin="coverage",
                    message="%s. None of its content can be considered scanned." % why)
        f.compute_fingerprint()
        res = ScanResult(tool=TOOL_NAME, version=__version__, unit_name=name, target=root, started=now, finished=now,
                         findings=[f], stats=self._stats([f], []), verdict="ERROR", error=why,
                         verdict_detail="The scan did not complete. Treat this unit as NOT scanned.",
                         coverage={"files": 0, "errors": [why], "incomplete": [f.rule_id], "limitations": LIMITATIONS},
                         options={"rules": len(self.rules)})
        Redactor().clean_all(res)
        if self.opts.redact_home:
            self._redact_home(res)
        return res

    # ------------------------------------------------------------------
    def _flags(self, e: Entry) -> List[str]:
        flags = []
        if e.name.startswith(".") or e.win_attrs & 0x2:
            flags.append("hidden")
        if e.win_attrs & 0x4:
            flags.append("system")
        if e.is_link:
            flags.append("symlink")
        if e.is_junction:
            flags.append("junction")
        if e.ads:
            flags.append("has-ads")
        if e.meta.get("ads"):
            flags.append("alternate-data-stream")
        if e.container:
            flags.append("archive-member" if "!/" in e.relpath else "derived")
        if e.special:
            flags.append(e.special)
        return flags

    @staticmethod
    def _unreadable(path: str, exc: OSError) -> Finding:
        return Finding(rule_id="COVERAGE-UNREADABLE", title="File could not be read", severity="medium", category="filesystem",
                       path=path, confidence="high", origin="coverage",
                       message="%s - its content was NOT scanned." % visible(str(exc), 200))

    def _process_file(self, e: Entry, ctx: _Unit):
        findings, cov = ctx.findings, ctx.cov
        name = e.name
        ext = os.path.splitext(name)[1].lower()
        subs: List[Entry] = []
        try:
            data, tail, e.size, sha = e.load(self.opts.max_file_bytes)
        except OSError as exc:
            cov["unreadable"].append(e.relpath)
            findings.append(self._unreadable(e.relpath, exc))
            return FileRecord(path=e.relpath, kind="unreadable", size=e.size, flags=self._flags(e) + ["unreadable"]), [], None
        flags = self._flags(e)
        cov["bytes_read"] += len(data)
        partial = len(data) < e.size or bool(e.meta.get("partial"))
        if e.meta.get("partial"):
            sha = ""  # only the beginning was unpacked, and its hash is not that of the file
        if not sha:
            flags.append("too-large-to-hash")
        if "/.git/objects/" in "/" + e.relpath and GIT_OBJECT.search(e.relpath):
            history = self._git_object(e, ctx, data)
        else:
            history = False
        magic = sniff_magic(data[:65536], tail)
        if is_pyc(data, name):
            magic = "pyc"
        manifest = name.lower() == "skill.md" or e.relpath in ctx.manifest_links
        text, enc = decode_text(data)
        binary = magic in BINARY_FIRST
        disguised = False
        if (binary or text is None) and not history:
            broken, subs = self._scan_binary(e, ctx, data, magic, partial, whole=text is not None)
            # Text that merely starts like a GIF ("GIF89a=1" is valid shell and Python) must be read as text. Real
            # images can begin with kilobytes of text too, so damaged text only counts when their format is broken.
            disguised = binary and text is not None and (enc != DAMAGED_TEXT or broken) and not (magic == "pdf" and ext == ".pdf")
            if not disguised:
                text, enc = None, "binary"
        if magic not in ARCHIVE_MAGICS and not subs and not partial and not history:
            at, inner = embedded_archive(data)
            script = magic == "shebang" or kind_for(name, "", data[:4096], True) in SCRIPT_KINDS
            if inner == "zip":  # Python runs any file that ends with a zip; zip tools open it from the end
                subs = self._open_archive(e, ctx, data, "zip")
            elif inner and (script or disguised or magic == ""):
                subs = [Entry(relpath="%s!/(embedded %s)" % (e.relpath, inner), size=len(data) - at, data=data[at:],
                              container=e.relpath, depth=e.depth + 1)]
                findings.append(Finding(
                    rule_id="ARC-EMBEDDED", title="Archive embedded in another file", severity="medium", category="archive",
                    path=e.relpath, confidence="high", origin="format", capabilities=["hidden"],
                    message="A %s archive starts at byte %d, as in a script that unpacks itself from its own tail. It is "
                            "scanned as '%s'." % (inner, at, visible(subs[0].relpath))))
            if text is None and script and data:
                # what the interpreter runs is the text in front of the first binary byte
                text = decode_text(data[:at] if inner else _text_part(data))[0] or None
                enc = DAMAGED_TEXT if text else "binary"
                if text and not inner:  # without any text it is just another format, such as a .ts video
                    findings.append(Finding(
                        rule_id="BIN-SCRIPT-BINARY-PAYLOAD", title="Script followed by unidentified binary data",
                        severity="high", category="binary", path=e.relpath, confidence="high", origin="format",
                        capabilities=["hidden"], message="The %d bytes behind the script could not be identified and were only "
                        "searched for printable text. They may be an encrypted or packed payload."
                        % (len(data) - len(_text_part(data)))))
        if manifest and text is None and data:  # an agent reads SKILL.md as text, whatever is in it
            text, enc = data.decode("utf-8", "replace"), DAMAGED_TEXT
        is_text = text is not None
        kind = kind_for(name, "" if is_text and binary else magic, data[:4096], is_text)
        if partial:
            flags.append("partially-scanned")
        rec = FileRecord(path=e.relpath, kind=kind, size=e.size, sha256=sha, magic=magic, ext=ext, encoding=enc,
                         is_text=is_text, entropy=round(entropy(data[:1_000_000]), 2), surface=surface_for(kind, name),
                         flags=flags, container=e.container,
                         mode=oct(e.mode & 0o7777) if e.mode and sys.platform not in ("emscripten", "wasi") else "",
                         mtime=_iso_time(e.mtime))
        if partial:
            cov["partial"].append(e.relpath)
            findings.append(Finding(rule_id="COVERAGE-PARTIAL", title="File only partially scanned",
                                    severity="high" if is_text or magic == "shebang" or ext in TEXT_EXTS else "medium",
                                    category="filesystem", path=e.relpath, confidence="high", origin="coverage",
                                    message="Only the first %d of %d bytes were analysed. Raise --max-file-size to scan "
                                            "everything (padding attacks rely on scanners truncating)." % (len(data), e.size)))

        # extension / content mismatch
        expected = EXT_EXPECT.get(ext)
        if expected and magic not in expected and magic != "empty" and data:
            danger = magic in EXECUTABLE_MAGICS | ARCHIVE_MAGICS or magic == "shebang" or (is_text and ext in (
                ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".webp", ".ico", ".zip"))
            findings.append(Finding(rule_id="FS-EXTENSION-MISMATCH", title="File content does not match its extension",
                                    severity="high" if danger else "medium", category="filesystem", path=e.relpath,
                                    confidence="high", origin="structure",
                                    message="Extension %s but content is %s." % (ext, magic or ("text" if is_text else
                                                                                               "unknown binary")),
                                    capabilities=["hidden"]))
        elif ext in TEXT_EXTS and not is_text and data and magic not in ("empty", "shebang") and ext not in EXT_EXPECT:
            findings.append(Finding(rule_id="FS-TEXT-EXTENSION-BINARY", title="Binary content behind a text extension",
                                    severity="high" if magic in EXECUTABLE_MAGICS | ARCHIVE_MAGICS else "medium",
                                    category="filesystem", path=e.relpath, confidence="high", origin="structure",
                                    message="Extension %s but content is %s." % (ext, magic or "unidentified binary"),
                                    capabilities=["hidden"]))
        if is_text and enc.startswith(("utf-16", "utf-32")) and kind not in ("registry",):
            findings.append(Finding(rule_id="FS-UTF16-TEXT", title="Text stored as UTF-16/32", severity="low",
                                    category="obfuscation", path=e.relpath, confidence="high", origin="structure",
                                    message="Encoding %s. grep-based reviews and many scanners miss UTF-16 content "
                                            "(decoded and scanned here)." % enc))

        other, sure = other_reading(data, text, enc) if is_text else ("", False)
        if disguised:
            findings.append(Finding(rule_id="FS-DISGUISED-TEXT", title="Text file disguised by a binary signature",
                                    severity="high", category="obfuscation", path=e.relpath, confidence="high",
                                    origin="structure", capabilities=["hidden"],
                                    message="It starts like a %s file, but it is text. Tools that trust the first bytes "
                                            "skip it, while a shell or an agent reads it. It was scanned as text." % magic))
        elif sure or enc == DAMAGED_TEXT and (manifest or ext in TEXT_EXTS or magic == "shebang"):
            findings.append(Finding(rule_id="FS-TEXT-BROKEN-BYTES", title="Text file with NUL or invalid bytes",
                                    severity="medium", category="obfuscation", path=e.relpath, confidence="high",
                                    origin="structure", capabilities=["hidden"],
                                    message="grep and many scanners take such a file for binary and skip it. It was "
                                            "scanned as text%s." % (", and a second time the way a shell or another decoder "
                                                                    "reads the same bytes" if other else "")))
        if not is_text:
            cov["binary_files"] += 1
            return rec, subs, None

        cov["text_files"] += 1
        rec.lines = text.count("\n") + 1
        origin = "ads" if e.meta.get("ads") else "file"
        unit = TextUnit(e.relpath, text, kind, origin=origin, is_skill_md=manifest)
        self._scan_text(ctx, unit)
        if other:
            self._scan_text(ctx, TextUnit(e.relpath, other, kind, origin="other-encoding", is_skill_md=manifest))
        findings.extend(self._guard(ctx, e.relpath, "the special-file check", structure.special_content_checks, e.relpath,
                                    text))
        if kind in ("svg", "html"):
            findings.extend(self._guard(ctx, e.relpath, "the SVG/HTML check", svg_html_checks, e.relpath, text))
        if magic == "rtf" or ext == ".rtf":
            findings.extend(self._guard(ctx, e.relpath, "the RTF check", rtf_checks, e.relpath, text))
        if ext in (".pkl", ".pickle", ".joblib", ".dill", ".pck"):  # protocol-0 pickles are plain ASCII
            findings.extend(self._guard(ctx, e.relpath, "the pickle reader", pickle_findings, e.relpath, data))
        if kind == "notebook":
            cells, problems = self._guard(ctx, e.relpath, "the notebook reader", self._notebook_cells, e.relpath, text,
                                          default=("", ()))
            findings.extend(problems)
            if cells:
                self._scan_text(ctx, TextUnit(e.relpath + "#cells", cells, "python", origin="notebook-cells"))
        self._keep_source(ctx, e.relpath, text)
        return rec, subs, unit

    def _scan_text(self, ctx: _Unit, unit: TextUnit) -> None:
        """Run the content engine on one text, within the text budget of the unit."""
        self._guard(ctx, unit.path, "the search for secrets", ctx.redactor.learn, unit.text, unit.kind)
        cost = len(unit.text)
        if cost > 1_000_000:  # padding is cheap to scan, and using up the budget with it must not hide what follows
            cost = len(PADDING.sub(" ", unit.text))
        left = self.opts.max_text_chars - ctx.chars
        if cost > left:
            ctx.over_budget.append(unit.path)
            if left <= 0:
                return
            unit.text = unit.text[:left]
        ctx.chars += min(cost, left)
        if unit.kind == "python" and unit.origin == "file":
            ctx.python[unit.path] = unit.text
        ctx.started |= learned.started_files(unit.text)
        ctx.findings.extend(self._guard(ctx, unit.path, "the content engine", ctx.engine.scan, unit))

    def _scan_binary(self, e: Entry, ctx: _Unit, data: bytes, magic: str, partial: bool, whole: bool):
        """Look inside an archive, image, document or unknown binary. Returns (is its format broken, entries found)."""
        if magic in ARCHIVE_MAGICS:
            if e.depth >= self.opts.max_archive_depth + 64 or e.relpath.count("!/") >= self.opts.max_archive_depth:
                ctx.findings.append(Finding(rule_id="ARC-NESTING-LIMIT", title="Nested archive depth limit reached",
                                            severity="high", category="archive", path=e.relpath, confidence="high",
                                            origin="coverage", message="An archive nested this deeply was NOT opened."))
                return False, []
            if partial and magic == "zip":
                ctx.findings.append(Finding(rule_id="ARC-TOO-LARGE", title="Archive larger than the scan limit",
                                            severity="high", category="archive", path=e.relpath, confidence="high",
                                            origin="coverage", message="It was NOT opened. Raise --max-file-size to "
                                                                       "inspect it."))
                return False, []
            before = len(ctx.findings)
            subs = self._open_archive(e, ctx, data, magic)
            return any(f.rule_id == "ARC-PARSE-ERROR" for f in ctx.findings[before:]), subs
        found, units, subs = self._guard(ctx, e.relpath, "the binary-format analyzer", analyze_binary, e.relpath, data,
                                         magic, e.name, default=((), (), ()))
        ctx.findings.extend(found)
        size = sum(len(s.data or b"") for s in subs)
        if subs and (e.relpath.count("!/") >= self.opts.max_archive_depth + 2 or ctx.limits.used + size > ctx.limits.total_cap):
            ctx.findings.append(Finding(rule_id="ARC-NESTING-LIMIT", title="Nested archive depth limit reached", severity="high",
                                        category="archive", path=e.relpath, confidence="high", origin="coverage",
                                        message="The files inside it were NOT scanned: too many levels, or too much in all."))
            subs = ()
        ctx.limits.used += size
        if whole:  # mostly text, so search all of it and not only the parts where this format keeps text
            units = [u for u in units if u.origin != "strings"] + [
                TextUnit(e.relpath, extract_strings(data), "binary-strings", origin="strings")]
        for u in units:
            self._scan_text(ctx, u)
        return any(f.rule_id == "BIN-IMAGE-DAMAGED" for f in found), list(subs)

    def _open_archive(self, e: Entry, ctx: _Unit, data: bytes, magic: str) -> List[Entry]:
        if magic in OPENABLE_ARCHIVES:
            ctx.cov["archives_opened"] += 1
        found, members = self._guard(ctx, e.relpath, "the archive reader", open_archive, e.relpath, data, magic, e.depth + 1,
                                     ctx.limits, default=((), ()))
        ctx.findings.extend(found)
        ctx.cov["archive_members"] += len(members)
        for mem in members:
            if mem.data is not None:
                text = self._guard(ctx, mem.relpath, "the Office text reader", office_text, mem.relpath, mem.data)
                if text:
                    self._scan_text(ctx, TextUnit(mem.relpath, text, "text", origin="office-text"))
        return list(members)

    def _git_object(self, e: Entry, ctx: _Unit, data: bytes) -> bool:
        """Scan a loose git object (compressed history). False when it is not one."""
        try:
            d = zlib.decompressobj()
            obj = d.decompress(data, 20_000_000)
        except zlib.error:
            return False
        header, _, body = obj.partition(b"\0")
        if not re.match(rb"(?:blob|tree|commit|tag) \d+$", header):
            return False
        if d.unconsumed_tail:
            ctx.over_budget.append(e.relpath)
        text = None if header.startswith(b"tree") else decode_text(body)[0]
        if text:
            self._scan_text(ctx, TextUnit(e.relpath + " (git %s)" % header.split()[0].decode(), text, "text",
                                          origin="git-history"))
        return True

    def _keep_source(self, ctx: _Unit, path: str, text: str) -> None:
        """Keep what the report may embed: the first lines, cut to a sane length. Whole files would fill the memory."""
        lines = text.split("\n", self.opts.embed_line_cap)[:self.opts.embed_line_cap]
        lines = [ln if len(ln) <= EMBED_LINE else ln[:EMBED_LINE] + " ...[truncated]" for ln in lines]
        size = sum(map(len, lines))
        if self.opts.embed == "none" or ctx.kept + size > 40 * self.opts.embed_total_cap:
            lines = []
        else:
            ctx.kept += size
        ctx.texts[path] = (lines, text.count("\n") + 1)

    @staticmethod
    def _redact_home(res: ScanResult) -> None:
        res.target = redact_home(res.target)
        res.error = redact_home(res.error)

        def deep(v):
            return (redact_home(v) if isinstance(v, str) else [deep(x) for x in v] if isinstance(v, list) else
                    {k: deep(x) for k, x in v.items()} if isinstance(v, dict) else v)
        res.iocs, res.skill = deep(res.iocs), deep(res.skill)
        for f in list(res.findings) + list(res.suppressed):
            f.message = redact_home(f.message)
            f.snippet = redact_home(f.snippet)
            f.evidence = [redact_home(e) for e in f.evidence]
        for r in res.files:
            r.link_target = redact_home(r.link_target)
        res.coverage["errors"] = [redact_home(e) for e in res.coverage.get("errors", [])]
        for s in res.sources:
            s["content"] = redact_home(s.get("content", ""))

    @staticmethod
    def _notebook_cells(path: str, text: str) -> Tuple[str, Sequence[Finding]]:
        """Cell sources and text outputs. The file is hostile, so every level may have any JSON type."""
        try:
            nb = load_json(text)
        except JsonTooDeep as exc:
            return "", [structure.json_too_deep(path, exc)]
        except (ValueError, RecursionError):
            return "", ()  # the raw text has been scanned already

        def items(obj, key):
            v = obj.get(key) if isinstance(obj, dict) else None
            return v if isinstance(v, list) else []

        def joined(v):
            return "".join(map(str, v)) if isinstance(v, list) else str(v or "")
        parts = []
        for i, cell in enumerate(items(nb, "cells")):
            if not isinstance(cell, dict):
                cell = {"source": cell}
            parts.append("# --- cell %d (%s) ---\n%s" % (i, cell.get("cell_type", "?"), joined(cell.get("source"))))
            for out in items(cell, "outputs"):
                if isinstance(out, dict):
                    data = out.get("data")
                    parts.append(joined(out.get("text") or (data.get("text/plain") if isinstance(data, dict) else "")))
        return "\n".join(parts), ()

    @staticmethod
    def _dedupe(findings: List[Finding]) -> List[Finding]:
        seen = {}
        out = []
        for f in findings:
            key = (f.rule_id, f.path, f.line, f.origin.split(">")[0], f.snippet[:120], f.message[:80])
            if key in seen:
                continue
            seen[key] = f
            out.append(f)
        return out

    def _apply_allowlist(self, findings: List[Finding], records: List[FileRecord]):
        al = self.opts.allowlist or {}
        rules = al.get("suppress", [])
        if not rules:
            return findings, []
        hashes: Dict[str, set] = {}  # two members of an archive can share a path; a pin has to match both
        for r in records:
            hashes.setdefault(r.path, set()).add(r.sha256)
        kept, supp = [], []
        for f in findings:
            reason = None
            for s in rules:
                if not fnmatch.fnmatchcase(f.rule_id, s.get("rule", "*")):
                    continue
                if not fnmatch.fnmatchcase(f.path, s.get("path", "*")):
                    continue
                if s.get("sha256") and hashes.get(f.path) != {s["sha256"].lower()}:
                    continue
                if s.get("max_severity") and sev_rank(f.severity) > sev_rank(s["max_severity"]):
                    continue
                reason = s.get("reason", "allowlisted")
                break
            if reason:
                f.suppressed = True
                f.suppression_reason = reason
                supp.append(f)
            else:
                kept.append(f)
        return kept, supp

    @staticmethod
    def _stats(findings: List[Finding], records: List[FileRecord]) -> dict:
        by_sev = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
        by_cat: Dict[str, int] = {}
        for f in findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1
        surfaces: Dict[str, int] = {}
        for r in records:
            surfaces[r.surface or r.kind] = surfaces.get(r.surface or r.kind, 0) + 1
        return {"by_severity": by_sev, "by_category": dict(sorted(by_cat.items(), key=lambda x: -x[1])),
                "files": len(records), "surfaces": surfaces, "total_findings": len(findings),
                "total_bytes": sum(r.size for r in records if not r.container),
                "min_severity": "info", "hidden_findings": 0}  # --min-severity changes both (cli.hide_below)

    def _embed_sources(self, findings: List[Finding], texts: Dict[str, Tuple[List[str], int]],
                       skills: List[dict]) -> List[dict]:
        if self.opts.embed == "none":
            return []
        worst: Dict[str, str] = {}
        lines_of: Dict[str, set] = {}
        for f in findings:
            worst[f.path] = max_sev(worst.get(f.path, "info"), f.severity)
            if f.line:
                lines_of.setdefault(f.path, set()).add(f.line)
        chosen = []
        for sk in skills:
            if sk["path"] in texts:
                chosen.append(sk["path"])
        for path in texts:
            if path in chosen:
                continue
            if self.opts.embed == "all" or sev_rank(worst.get(path, "info")) >= sev_rank("medium"):
                chosen.append(path)
        chosen.sort(key=lambda p: (0 if p.lower().endswith("skill.md") else 1, -sev_rank(worst.get(p, "info")), p))
        out, total = [], 0
        for p in chosen:
            lines, line_count = texts[p]
            body = None
            if lines and total + sum(map(len, lines)) <= 2 * self.opts.embed_total_cap:  # do not render what cannot fit
                flagged = lines_of.get(p, set())
                body = "\n".join("%s%5d | %s" % ("!" if i in flagged else " ", i, visible(ln.rstrip("\r"), 2000))
                                 for i, ln in enumerate(lines, 1))
            if body is None or total + len(body) > self.opts.embed_total_cap:
                out.append({"path": p, "content": "", "truncated": True, "omitted": True,
                            "max_severity": worst.get(p, "")})
                continue
            total += len(body)
            out.append({"path": p, "content": body, "truncated": line_count > len(lines), "omitted": False,
                        "total_lines": line_count, "max_severity": worst.get(p, "")})
        return out

    @staticmethod
    def _baseline_diff(base: dict, records: List[FileRecord], findings: List[Finding], clean) -> dict:
        def fingerprint(f: dict) -> str:
            """1.0.0 hashed snippets that still held secrets; the redacted snippet is in the report as well."""
            path, snippet, rule = (str(f.get(k) or "") for k in ("path", "snippet", "rule_id"))
            if rule not in redaction.SECRET_RULES and clean(snippet) == snippet and clean(path) == path:
                return str(f.get("fingerprint"))
            return Finding(rule, "", "", "", clean(path), snippet=clean(snippet), origin=str(f.get("origin", "")))\
                .compute_fingerprint()
        old_files = {clean(f["path"]): f.get("sha256", "") for f in base.get("files", [])}
        new_files = {clean(r.path): r.sha256 for r in records}
        old_fp = {fingerprint(f): f for f in base.get("findings", [])}
        new_fp = {f.fingerprint: f for f in findings}
        return {
            "baseline_scan": base.get("started", ""),
            "added_files": sorted(set(new_files) - set(old_files)),
            "removed_files": sorted(set(old_files) - set(new_files)),
            "changed_files": sorted(p for p in set(new_files) & set(old_files) if new_files[p] != old_files[p]),
            "new_findings": [{"rule_id": f.rule_id, "severity": f.severity, "path": f.path, "line": f.line,
                              "title": f.title} for fp, f in new_fp.items() if fp not in old_fp],
            "resolved_findings": [{"rule_id": f.get("rule_id"), "severity": f.get("severity"), "path": f.get("path"),
                                   "title": f.get("title")} for fp, f in old_fp.items() if fp not in new_fp],
        }
