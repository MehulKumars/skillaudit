// The messages between the page's half of the engine (engine.ts) and the worker (worker.ts).
//
// A scan is reported unit by unit, not all at once, so that when one unit crashes the whole Pyodide
// (a hostile file can overflow its C stack, which no Python try/except catches) the page knows which
// units were already finished. It then starts a fresh worker and scans the rest, skipping the one
// that crashed. See engine.ts.
import type { ExportFormat, Progress, Report, ScanInput, ScanOutcome } from "./types.ts";

/** Where the scanner's files are, as absolute addresses, and how large each one is. */
export interface EngineFiles {
  pyodideDir: string;
  pyz: string;
  /** Exact size in bytes of every file above, by its absolute address. */
  sizes: Record<string, number>;
}

export type ToWorker =
  /** The first message, sent once: download and start the scanner. */
  | { type: "load"; files: EngineFiles }
  /** Sent only after "ready". `skip` lists the units a fresh worker must not scan again, by their place in "units". */
  | { type: "scan"; input: ScanInput; skip: number[] };

export type FromWorker =
  | { type: "progress"; progress: Progress }
  | { type: "ready" }
  /**
   * Every unit the scanner found, in order, so the page can tell which one a crash was in. From here on a unit is
   * known by its place in this list, never by its name: two can have the same name, and an author chooses it.
   */
  | { type: "units"; names: string[]; environment: ScanOutcome["environment"] }
  /** One finished unit: a report with its downloads, or the reason why there is none. */
  | { type: "unit"; index: number; report: Report | null; exports: ReportTexts | null; failure: string | null }
  /** This worker has scanned every unit it was asked to. */
  | { type: "done"; scanMs: number }
  /** A unit crashed the whole Pyodide (a thrown error no Python try/except can catch). The worker is
   *  now unusable; the page throws it away, starts a fresh one, and scans the rest without this unit. */
  | { type: "crashed"; message: string }
  /** The worker cannot go on. The page throws it away; a crash it recovers from on its own. */
  | { type: "failed"; code: "load-failed" | "nothing-to-scan" | "scan-failed"; message: string };

/**
 * One report in every format, as skillaudit wrote it. They are Blobs so that megabytes of text
 * reach the page without being copied into it, and stay available when the worker is gone.
 */
export type ReportTexts = Record<ExportFormat, Blob>;
