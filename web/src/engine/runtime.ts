// skillaudit inside a started Pyodide: puts a visitor's files into Python's in-memory file system,
// scans them one unit at a time, and clears them away. The worker and tests/parity.test.ts both use
// this file, so the test checks the code that visitors run.
import type { PyodideAPI } from "pyodide";
import { isFolderName, problemWithPaths } from "./paths.ts";
import type { ReportTexts } from "./protocol.ts";
import scanPy from "./scan.py?raw";
import { EngineError, type ExportFormat, type Page, type Progress, type Report, type ScanInput, type ScanOutcome } from "./types.ts";

const CODE = "/app";
/** Where a visitor's files go: a file system of its own, thrown away after every scan. */
const ROOT = "/scan";
const MIME: Record<ExportFormat, string> = {
  json: "application/json",
  sarif: "application/sarif+json",
  md: "text/markdown",
  html: "text/html",
};

/** scan.py, as JavaScript sees it. */
interface ScanModule {
  environment(): string;
  discover(target: string): string;
  scan_unit(unitJson: string): string;
}
type Unit = [name: string, root: string, exclude: string[]];
/** `paths` is every file skillaudit accounted for, by its real name (before any redaction). */
type UnitResult = { exports: Record<ExportFormat, string>; paths: string[] } | { error: string };

/** What the page learns about one finished unit. */
export interface UnitOutcome {
  /** Its place in the list that onUnits gives. */
  index: number;
  /** null when the scanner errored on the unit before it could produce one. */
  report: Report | null;
  exports: ReportTexts | null;
  /** Why there is no report, or null. */
  failure: string | null;
}

export interface ScanHooks {
  /** Units (by their place) a fresh worker must not scan again, because an earlier one did or crashed on them. */
  skip?: ReadonlySet<number>;
  /** Every unit the scanner found, as soon as discovery is done. */
  onUnits?: (names: string[]) => void;
  /** One finished unit, as it finishes, so the page keeps what is done before a later unit can crash. */
  onUnit?: (unit: UnitOutcome) => void;
}

export interface Runtime {
  environment: ScanOutcome["environment"];
  scan(input: ScanInput, onProgress: (progress: Progress) => void, hooks?: ScanHooks): { outcome: ScanOutcome; exports: ReportTexts[] };
}

export function createRuntime(pyodide: PyodideAPI, pyz: Uint8Array): Runtime {
  const { FS } = pyodide;
  FS.mkdirTree(CODE);
  FS.writeFile(`${CODE}/skillaudit.pyz`, pyz);
  FS.writeFile(`${CODE}/scan.py`, scanPy);
  FS.mkdirTree(ROOT);
  // Python imports straight from a zip on sys.path, so the .pyz needs no unpacking.
  pyodide.runPython(`import sys; sys.path[:0] = ["${CODE}", "${CODE}/skillaudit.pyz"]`);
  const python = pyodide.pyimport("scan") as ScanModule;
  const environment = {
    ...(JSON.parse(python.environment()) as { python: string; skillaudit: string }),
    pyodide: pyodide.version,
  };

  /** Returns the path to scan, as it would be given to the command line, and the files under it. */
  function write(input: ScanInput): { target: string; written: string[] } {
    const problem = isFolderName(input.name)
      ? input.kind === "files" && problemWithPaths(input.files.map((file) => file.path))
      : `${JSON.stringify(input.name)} cannot be the name of a file or folder`;
    if (problem) throw new EngineError("scan-failed", `Nothing was scanned: ${problem}.`);

    // skillaudit compares the folder's name with the name in SKILL.md, so it is used as it is.
    const target = `${ROOT}/${input.name}`;
    if (input.kind === "archive") {
      FS.writeFile(target, input.bytes, { canOwn: true });
      return { target, written: [target] };
    }
    const written = input.files.map((file) => {
      const path = `${target}/${file.path}`;
      FS.mkdirTree(path.slice(0, path.lastIndexOf("/")));
      FS.writeFile(path, file.bytes, { canOwn: true });
      return path;
    });
    return { target, written };
  }

  function scanTarget(target: string, written: string[], isArchive: boolean, onProgress: (progress: Progress) => void, hooks: ScanHooks) {
    const units = JSON.parse(python.discover(target)) as Unit[];
    hooks.onUnits?.(units.map(([name]) => name));
    const outcome: ScanOutcome = { reports: [], failures: [], scanMs: 0, environment };
    const exports: ReportTexts[] = [];
    const start = performance.now();
    units.forEach((unit, index) => {
      const [name, , exclude] = unit;
      if (hooks.skip?.has(index)) return;
      onProgress({ stage: "scanning", done: index, total: units.length, unit: name });
      const result = JSON.parse(python.scan_unit(JSON.stringify(unit))) as UnitResult;

      const finished: UnitOutcome = { index, report: null, exports: null, failure: null };
      if ("error" in result) {
        finished.failure = `skillaudit stopped with an error, so this was not checked (${result.error}).`;
        outcome.failures.push({ unit: name, message: finished.failure });
      } else {
        const report = JSON.parse(result.exports.json) as FullReport;
        const missed: string[] = [];
        const paths = isArchive ? [] : notChecked(unit, written, result.paths);
        if (paths.length > 0) {
          const names = paths.slice(0, 5).join(", ") + (paths.length > 5 ? `, and ${paths.length - 5} more` : "");
          missed.push(`${paths.length === 1 ? "1 file was" : `${paths.length} files were`} not checked: ${names}.`);
        } else if (isArchive && !hasContent(report)) {
          missed.push("Nothing inside this archive could be read, so its content was not checked.");
        }
        const { sources, ...shown } = report;
        // Which unit holds the files that belong to no skill: decided by the data (it excludes the
        // skill folders), never by the unit's name, which an author chooses.
        finished.report = { ...shown, outside: exclude.length > 0, missed, pages: pagesOf(sources) };
        finished.exports = { json: blob(result, "json"), sarif: blob(result, "sarif"), md: blob(result, "md"), html: blob(result, "html") };
        outcome.reports.push(finished.report);
        exports.push(finished.exports);
      }
      hooks.onUnit?.(finished);
    });
    outcome.scanMs = performance.now() - start;
    // Every unit failed: there is nothing to show. After a crash (`skip`) the page may hold reports of
    // earlier units, so then it is the page that decides.
    if (!hooks.skip?.size && outcome.reports.length === 0) {
      throw new EngineError("scan-failed", outcome.failures.map(({ unit, message }) => `${unit}: ${message}`).join("\n"));
    }
    return { outcome, exports };
  }

  return {
    environment,
    scan(input, onProgress, hooks = {}) {
      onProgress({ stage: "preparing" });
      // Unmounting drops every file at once, whatever its name. Deleting them one by one does not
      // work: Python cannot see the full name of a file longer than 255 bytes, so it stays.
      FS.mount(FS.filesystems.MEMFS, {}, ROOT);
      try {
        const { target, written } = write(input);
        return scanTarget(target, written, input.kind === "archive", onProgress, hooks);
      } finally {
        FS.unmount(ROOT);
      }
    },
  };
}

const blob = (result: Extract<UnitResult, { exports: unknown }>, format: ExportFormat) =>
  new Blob([result.exports[format]], { type: MIME[format] });

/** The JSON report has a part the page does not get: `sources`, the text of the files, can be large. */
type FullReport = Report & { sources?: { path: string; content: string; total_lines?: number }[] };

/** What the page gets instead: only how long each line is. A line of a source reads "!   12 | text". */
const pagesOf = (sources: FullReport["sources"] = []): Page[] =>
  sources
    .filter(({ content }) => content !== "")
    .map(({ path, content, total_lines }) => {
      const lines = content.split("\n").map((line) => Math.max(0, line.length - (line.indexOf(" | ") + 3)));
      return { path, total: total_lines ?? lines.length, lines };
    });

/**
 * Whether anything came out of an archive. An empty one, or a .gz around nothing, has no findings,
 * and "CLEAN" would then be a verdict about nothing. The first record is the archive itself.
 */
const hasContent = (report: Report): boolean =>
  report.files.slice(1).some((file) => file.size > 0 && file.surface !== "archive");

/**
 * Files of this unit that skillaudit did not account for, for example files it passed over without
 * a word. It says itself when it could not look at part of a folder (COVERAGE-TREE-INCOMPLETE), but
 * only by the name Python can see. This is the page's own, independent check: every file handed
 * over, by its real name, is either accounted for or listed as not checked. `accounted` is the
 * scanner's file list by real name, compared before redaction, so a file whose own name holds a
 * secret (the scanner masks it in the report) is not taken for missing.
 */
function notChecked([, root, exclude]: Unit, written: string[], accounted: string[]): string[] {
  const listed = new Set(accounted.map((path) => `${root}/${path}`));
  return written
    .filter((path) => path.startsWith(`${root}/`) && !exclude.some((folder) => path.startsWith(`${folder}/`)))
    .filter((path) => !listed.has(path))
    .map((path) => path.slice(root.length + 1));
}
