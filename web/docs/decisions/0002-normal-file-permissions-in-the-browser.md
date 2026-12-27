# 0002. Give files normal permissions in the browser (a workaround)

Status: **replaced** on 24 December 2026 by the fix in skillaudit 1.1.0 (option 2 below). It was
accepted as a workaround on 26 November 2026. What follows is the record from then; the last section
says what changed.

## Context

Milestone 0 compared skillaudit's reports in the browser with the command line's for the same
files. Every unit differed, for one reason. Pyodide creates every file in its in-memory file system
with permission bits `0o666` ("anyone may write"). skillaudit checks permission bits whenever it is
not running on Windows, so it reported a "world-writable file" finding for each of the 30 demo
files. That turned the clean demo skill from CLEAN into LOW.

Python's `os.umask` does not help: Pyodide ignores it when creating files (checked by running it).

A browser never receives a file's real permissions. A dropped folder or a picked file arrives as a
name and bytes, nothing more.

## Options

1. **The page sets every file to `0o644` after unpacking.** That is what an ordinary saved file has
   on Linux, so skillaudit's permission checks find nothing.
2. **Change skillaudit** to skip its permission checks under Pyodide, as it already does on
   Windows, and pin a release with that change.
3. **Keep the false findings and hide them on the page.**

## Decision

Option 1, as a workaround. With it, all 11 demo units match the command line field for field.

## What it costs

- File permissions are **not checked** in the browser. A skill that hides a trick in its
  permissions, such as an executable bit on a `.png`, will not be caught here. The page and the
  README say so, so nobody reads "no permission problems" as a real result.
- The page picks a value that skillaudit then judges. That is only honest because the browser has
  no real value to give it.

Option 3 was rejected because skillaudit computes the risk score and the verdict with every finding
included: hiding the finding afterwards would still show a clean skill as LOW. Option 2 is the
right long-term fix, but it changes another repository and needs a release first.

## What replaced it

skillaudit 1.1.0 skips its checks of permission bits on disk when it runs in a browser, as it already
did on Windows. The page no longer sets any permissions, and every report still matches the command
line's.

- What a visitor gets is unchanged: the permissions of a dropped folder or a picked file are **not
  checked** in the browser, and the page says so.
- Permissions stored inside a zip or tar file are real, and skillaudit checks them everywhere, the
  browser included. The page hands archives over unopened for that reason, among others (decision
  0003).
