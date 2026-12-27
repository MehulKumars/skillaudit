# 0001. Run skillaudit in the browser with Pyodide

Status: **in use**. Proposed in November 2026; every demo skill then gave the same result as the command line

## Context

The app has to run skillaudit's checks on files a visitor provides. Those files are untrusted and may be private. skillaudit is written in Python, has no dependencies, and uses only the standard library.

## Options

1. **Pyodide in the page.** Run the existing Python code in the browser as WebAssembly.
2. **A server.** Upload the files to an API that runs skillaudit and returns the report.
3. **A rewrite.** Port the rules to TypeScript.

## Decision

Option 1, if milestone 0 shows the results match the command line.

## Why

- Files never leave the visitor's machine, which is the reason to use the tool at all.
- One rule set. A rewrite would mean two copies that drift apart.
- No server to run, pay for or secure.

## What it costs

- Pyodide is a download of several megabytes the first time. It must load only when a scan starts, with a visible progress state.
- Pyodide leaves some standard-library modules out by default. skillaudit imports `lzma`, `bz2`, `zlib`, `tarfile` and `zipfile`; milestone 0 has to check each one loads. (Checked on 24 November 2026 against Pyodide's change log: from version 314.0.0 `lzma` is bundled, so this cost may be gone. It still has to be confirmed by running.)
- Scans are slower than native Python. Milestone 0 should record how long the demo skills take.

## If it fails

Fall back to option 2 with files deleted after the scan, and say so plainly on the page.
