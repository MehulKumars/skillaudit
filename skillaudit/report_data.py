"""JSON and SARIF 2.1.0 output."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Dict, List, Tuple
from urllib.parse import quote

from .model import FileRecord, Finding, ScanResult, sev_rank
from .rules import CATEGORY_INFO, all_rules
from .sanitize import visible

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def to_json(res: ScanResult) -> str:
    doc = res.to_dict()
    doc["schema"] = "skillaudit-report/1"
    doc["options"] = {k: v for k, v in doc.get("options", {}).items() if not k.startswith("_")}
    return _dumps(doc)


def _dumps(doc) -> str:
    """JSON text that UTF-8 can store: half characters (from file names that are not UTF-8) stay \\udcxx escapes."""
    return json.dumps(doc, indent=2, ensure_ascii=False).encode("utf-8", "backslashreplace").decode("utf-8")


SARIF_RESULTS = 25_000   # GitHub rejects a run with more


def _uri(path: str) -> str:
    """Percent-encoded relative reference. The raw bytes of a name that is not UTF-8 are kept."""
    try:
        raw = path.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        raw = path.encode("utf-8", "backslashreplace")
    return quote(raw, safe="/!$&'()*+,;=@~-._") or "."


def _location(f: Finding, res: ScanResult, records: Dict[str, FileRecord], fallback: str) -> Tuple[str, bool]:
    """(file on disk that a finding belongs to, is the finding in that very file). Code scanning can only show files of
    the repository, so a finding inside an archive points at the archive."""
    path = f.path
    if path not in records:
        path = re.sub(r"(?:#cells| \(git \w+\))$", "", path)
    rec = records.get(path)
    exact = rec is not None and not rec.container and path == f.path
    for _ in range(100):
        if rec is None or not rec.container:
            break
        path, rec = rec.container, records.get(rec.container)
    return (path if rec is not None else fallback), exact


def _message(text: str) -> str:
    return text[:2000].replace("](", "] (")  # SARIF viewers turn [text](url) into a link


def to_sarif(res: ScanResult) -> str:
    """The findings of one unit, with paths relative to it."""
    return _dumps(_sarif_doc(res, "", res.options.get("_folder") or visible(res.unit_name)))


def to_sarif_index(results: List[ScanResult]) -> str:
    """All units as one run, with paths relative to the folder the scan was started in. This is the file for code
    scanning (--sarif), which looks for the paths in the repository and refuses several runs of one tool."""
    docs = [_sarif_doc(r, r.options.get("_base", ""), "", r.options.get("_folder", "")) for r in results]
    run = docs[0]["runs"][0]
    merged = [x for d in docs for x in d["runs"][0]["results"]]
    merged.sort(key=lambda x: -sev_rank(x["properties"]["severity"]))
    rules: Dict[str, dict] = {}
    for d in docs:
        for rule in d["runs"][0]["tool"]["driver"]["rules"]:
            known = rules.setdefault(rule["id"], rule)
            if float(rule["properties"]["security-severity"]) > float(known["properties"]["security-severity"]):
                rules[rule["id"]] = rule
    run["tool"]["driver"]["rules"] = [rules[i] for i in sorted({x["ruleId"] for x in merged[:SARIF_RESULTS]})]
    run["results"] = merged[:SARIF_RESULTS]
    failed = [n for d in docs for n in d["runs"][0]["invocations"][0].get("toolExecutionNotifications", [])]
    run["invocations"] = [{"executionSuccessful": not failed, **({"toolExecutionNotifications": failed} if failed else {})}]
    run["automationDetails"] = {"id": "skillaudit/"}
    run["properties"] = {
        "units": len(results), "hiddenFindings": sum(d["runs"][0]["properties"]["hiddenFindings"] for d in docs),
        "omittedResults": sum(d["runs"][0]["properties"]["omittedResults"] for d in docs) + len(merged) - len(run["results"])}
    return _dumps(docs[0])


def _sarif_doc(res: ScanResult, base: str, category: str, unit: str = "") -> dict:
    """`base` is put in front of every path. `unit` tells the findings of several units in one run apart."""
    rules_meta: Dict[str, dict] = {}
    known = {r.id: r for r in all_rules()}
    results: List[dict] = []
    records = {r.path: r for r in res.files}
    for r in res.files:
        records.setdefault(visible(r.path), r)
    on_disk = [r.path for r in res.files if not r.container]
    fallback = next((m["path"] for m in res.skill.get("manifests", []) if m.get("path") in on_disk), (on_disk or [""])[0])
    if len(on_disk) == 1 and base.rpartition("/")[2] == on_disk[0]:
        base = base.rpartition("/")[0]           # a single file was scanned
    seen: Dict[str, int] = {}
    for f in res.findings[:SARIF_RESULTS]:
        if f.rule_id not in rules_meta:
            r = known.get(f.rule_id)
            desc = (r.description if r and r.description else f.title)
            rules_meta[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", ""),
                "shortDescription": {"text": _message(f.title)[:1000]},
                "fullDescription": {"text": _message(desc)[:1000]},
                "help": {"text": _message(r.remediation if r and r.remediation else desc)},
                "properties": {"tags": ["security", f.category] + f.references[:4],
                               "security-severity": SECURITY_SEVERITY.get(f.severity, "5.0"),
                               "precision": {"high": "high", "medium": "medium", "low": "low"}.get(f.confidence, "medium")},
            }
        path, exact = _location(f, res, records, fallback)
        uri = "/".join(x for x in (base if base != "." else "", path) if x)
        region = {"startLine": max(1, f.line) if exact else 1}
        if exact and f.line and f.column > 0:
            region["startColumn"] = f.column
        loc: dict = {"physicalLocation": {"artifactLocation": {"uri": _uri(uri)}, "region": region}}
        text = f.title + (" - " + f.message if f.message else "")
        if not exact and f.path:
            where = visible(f.path)
            loc["logicalLocations"] = [{"fullyQualifiedName": where}]
            text += " (in %s%s)" % (where, ", line %d" % f.line if f.line else "")
        seen[f.fingerprint] = seen.get(f.fingerprint, 0) + 1
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": _message(text) or f.rule_id},
            "locations": [loc],
            "partialFingerprints": {"skillauditFingerprint/v1": f.fingerprint,
                                    "primaryLocationLineHash": "%s:%d" % (
                                        hashlib.sha256((unit + "|" + f.fingerprint).encode()).hexdigest()[:16] if unit else
                                        f.fingerprint, seen[f.fingerprint])},
            "properties": {"severity": f.severity, "confidence": f.confidence, "category": f.category,
                           "origin": f.origin, "snippet": f.snippet[:500], "tags": f.tags},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": res.tool, "version": res.version,
                                "informationUri": "https://github.com/MehulKumars/skillaudit",
                                "rules": list(rules_meta.values())}},
            # one category per unit: GitHub refuses several runs of one tool in the same category
            "automationDetails": {"id": "skillaudit/" + (category + "/" if category else "")},
            "results": results,
            "invocations": [{"executionSuccessful": not res.error, **({"toolExecutionNotifications": [
                {"level": "error", "message": {"text": visible(res.error)}}]} if res.error else {})}],
            "properties": {"verdict": res.verdict, "riskScore": res.risk_score, "unit": visible(res.unit_name),
                           "hiddenFindings": res.stats.get("hidden_findings", 0),
                           "omittedResults": max(0, len(res.findings) - SARIF_RESULTS)},
        }],
    }
    return sarif
