"""Runs inside Pyodide: scans a path the way `python -m skillaudit <path>` does.

It calls the same functions as skillaudit's own command line (main() in skillaudit/cli.py) with the
command line's default options. runtime.ts writes the files, then calls discover(), then scan_unit()
once per unit, so that the page can show how far the scan is.
"""
from __future__ import annotations

import json
import platform

import skillaudit
from skillaudit import report_data, report_html, report_md
from skillaudit.scanner import ScanOptions, Scanner, discover_units

RENDERERS = {"json": report_data.to_json, "sarif": report_data.to_sarif, "md": report_md.render, "html": report_html.render}

_options = ScanOptions()  # the command line's defaults
_scanner = Scanner(_options)


def environment() -> str:
    return json.dumps({"python": platform.python_version(), "skillaudit": skillaudit.__version__})


def discover(target: str) -> str:
    """The units skillaudit finds under target, as JSON: [[name, root, [excluded paths]], ...]."""
    return json.dumps(discover_units(target, split=_options.split))


def scan_unit(unit_json: str) -> str:
    """Scan one unit from discover(). Returns JSON: {"exports": {format: text}, "paths": [...]} or
    {"error": text}.

    `paths` is every file skillaudit accounted for, by its real name. The reports redact a secret
    that appears in a file's name, so the page cannot check its own file list against them; it uses
    this list, which is not redacted, instead.

    Every exception is caught, as on the command line: one hostile unit must not end the scan. The
    command line prints the error; here it goes back to the page, which must show it. A crash that
    Python cannot catch (a C-stack overflow in a hostile file) takes the whole worker down; the page
    starts a new one and goes on without this unit.
    """
    name, root, exclude = json.loads(unit_json)
    try:
        result = _scanner.scan_unit(name, root, exclude)
        exports = {fmt: render(result) for fmt, render in RENDERERS.items()}
        return json.dumps({"exports": exports, "paths": sorted(result._hashes)})
    except Exception as exc:
        return json.dumps({"error": "%s: %s" % (type(exc).__name__, exc)})
