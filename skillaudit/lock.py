"""Hash-pinned lockfile: record the skills that passed a scan, and notice later when one of them changed (rug pull).

{"schema": "skillaudit-lock/1",
 "units": {NAME: {"verdict": "LOW", "tool": "skillaudit 1.0.0", "files": {PATH: SHA-256, ...}}}}

The file is meant to be committed: sorted, one file per line, plain ASCII (an invisible character in a name shows as an
escape in a diff), and without times, absolute paths or the home folder. A check compares content only. It never trusts
sizes or times, and it does not scan: the content that matches has been scanned when it was locked.

Not recorded: permission bits (Windows, zip downloads and git settings change them, and the reviewed content is the
same) and empty folders.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Dict, Iterable, List, Tuple

from . import TOOL_NAME, __version__
from .model import ScanResult
from .redaction import clean
from .walker import HASH_CAP, read_ads, walk

SCHEMA = "skillaudit-lock/1"
VALUE = re.compile(r"[0-9a-f]{64}|link:.*|special:[a-z-]+", re.S)


def snapshot(root: str, exclude: Iterable[str] = ()) -> Tuple[Dict[str, str], List[str]]:
    """({path: SHA-256, or what a link or special file is}, what could not be read) for every file of a unit. A file
    that could not be read has the value ""."""
    files: Dict[str, str] = {}
    problems: List[str] = []
    for e in walk(root, errors=problems, exclude=exclude):
        if e.is_link or e.is_junction:
            absolute = os.path.isabs(e.link_target) or re.match(r"[A-Za-z]:|\\\\", e.link_target)
            target = e.link_target.encode("utf-8", "surrogateescape")  # an absolute one could name the home folder
            files[e.relpath] = "link:" + ("sha256:" + hashlib.sha256(target).hexdigest() if absolute else e.link_target)
        elif e.special:
            files[e.relpath] = "special:" + e.special
        elif not e.is_dir:
            try:
                sha = e.load(0)[3]
            except OSError as exc:
                problems.append("cannot read %s: %s" % (e.relpath, exc.strerror or exc))
                files[e.relpath] = ""
                continue
            files[e.relpath] = sha
            if not sha:
                problems.append("%s is larger than %d MB" % (e.relpath, HASH_CAP >> 20))
        for stream, _ in e.ads:
            if stream.lower() != "zone.identifier":  # set by browsers on every download
                try:
                    files["%s:%s" % (e.relpath, stream)] = hashlib.sha256(read_ads(e.abspath, stream, HASH_CAP)).hexdigest()
                except OSError as exc:
                    problems.append("cannot read %s:%s: %s" % (e.relpath, stream, exc.strerror or exc))
    return files, problems


def lock_unit(res: ScanResult, root: str, exclude: Iterable[str] = ()) -> dict:
    """The lock entry of a scanned unit. ValueError when its present content is not certain to be what was scanned."""
    files, problems = snapshot(root, exclude)
    if problems:
        raise ValueError("; ".join(problems[:3]))
    scanned = getattr(res, "_hashes", {})
    changed = [p for p, value in files.items() if not value.startswith(("link:", "special:")) and scanned.get(p) != value]
    if changed:
        raise ValueError("%s changed while it was scanned, or could not be scanned" % ", ".join(sorted(changed)[:3]))
    in_reports = getattr(res, "_clean", clean)
    named = [p for p in sorted(files) if in_reports(p) != clean(p)]
    if named:  # only the scan of the contents can tell that the name is a secret, so a check would not find the file
        raise ValueError("the file name %s holds a password that the skill also contains; rename it" % in_reports(named[0]))
    return {"verdict": res.verdict, "tool": "%s %s" % (TOOL_NAME, __version__), "files": without_secrets(files)}


def without_secrets(files: Dict[str, str]) -> Dict[str, str]:
    """The names as they are written to a lockfile, which is meant to be shared: a name can hold a key as well."""
    out: Dict[str, str] = {}
    for p, value in sorted(files.items()):
        name = clean(p)
        while name in out:
            name += "+"
        out[name] = clean(value) if value.startswith("link:") else value
    return out


def dump(units: Dict[str, dict]) -> str:
    doc = {"schema": SCHEMA, "units": {name: dict(units[name], files=dict(sorted(units[name]["files"].items())))
                                       for name in sorted(units)}}
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def load(path: str) -> Dict[str, dict]:
    """The units of a lockfile. ValueError when it is not one, or not clear."""
    def unique(pairs):
        doc = dict(pairs)
        if len(doc) != len(pairs):  # the last one would win silently
            raise ValueError("the same name appears twice")
        return doc
    with open(path, encoding="utf-8-sig") as fh:
        try:
            doc = json.load(fh, object_pairs_hook=unique)
        except RecursionError:
            raise ValueError("not a lockfile") from None
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise ValueError('not a lockfile with "schema": "%s"' % SCHEMA)
    units = doc.get("units")
    if not isinstance(units, dict):
        raise ValueError('"units" is missing')
    for name, unit in units.items():
        files = unit.get("files") if isinstance(unit, dict) else None
        if not isinstance(files, dict) or not all(isinstance(unit.get(k), str) for k in ("verdict", "tool")):
            raise ValueError("unit %r needs verdict, tool and files" % name)
        for p, value in files.items():
            if not isinstance(value, str) or not VALUE.fullmatch(value):
                raise ValueError("unit %r: %r has no valid SHA-256" % (name, p))
    return units


def compare(locked: Dict[str, dict], present: Dict[str, Dict[str, str]]) -> List[Tuple[str, str]]:
    """[(unit, what drifted)], empty when everything is exactly as it was locked."""
    out: List[Tuple[str, str]] = []
    gone: Dict[str, Tuple[str, str]] = {}  # {hash: (unit, path)} of locked files that are no longer where they were
    for name, unit in sorted(locked.items()):
        for p, value in sorted(unit["files"].items()):
            if present.get(name, {}).get(p) != value and not value.startswith(("link:", "special:")):
                gone.setdefault(value, (name, p))
    for name in sorted(set(locked) | set(present)):
        if name not in present:
            out.append((name, "missing: it is in the lockfile but not in the scanned folders"))
            continue
        if name not in locked:
            out.append((name, "not in the lockfile (%d file(s))" % len(present[name])))
            continue
        old, new = locked[name]["files"], present[name]
        for p in sorted(set(old) | set(new)):
            if p not in new:
                out.append((name, "removed: " + p))
            elif p not in old:
                source = gone.get(new[p])
                out.append((name, "added: " + p + (" (the content of %s%s)" % (
                    source[1], "" if source[0] == name else " in " + source[0]) if source else "")))
            elif old[p] != new[p] and new[p]:  # what could not be read is an error of its own, not a change
                out.append((name, "changed: " + p))
    return out
