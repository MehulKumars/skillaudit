// The page's half of the engine: owns the worker, and turns its messages into the promises of the
// Engine contract. It holds no Python and no Pyodide, so it costs the page almost nothing.
//
// A scan arrives unit by unit (see protocol.ts). The engine keeps what is finished, so that when a
// unit crashes the whole worker it can start a fresh one, scan the rest, and report the dead unit as
// not checked instead of losing the whole scan.
import type { FromWorker, ReportTexts, ToWorker } from "./protocol.ts";
import { startWorker } from "./start-worker.ts";
import { type Engine, EngineError, type ExportFormat, type Progress, type Report, type ScanInput, type ScanOutcome } from "./types.ts";

interface Session {
  worker: Worker;
  ready: boolean;
  /** The latest news about loading, for a scan that joins after preload(). */
  progress: Progress | null;
}

interface Job {
  input: ScanInput;
  onProgress: (progress: Progress) => void;
  resolve: (outcome: ScanOutcome) => void;
  reject: (error: EngineError) => void;
  /** The names of the units the scanner found; null until the first worker gets through discovery. Everything below
   *  knows a unit by its place in this list, because two units can have the same name. */
  units: string[] | null;
  environment: ScanOutcome["environment"] | null;
  /** Units a worker has finished, whether with a report or a scanner error: never scanned again. */
  finished: Set<number>;
  /** Units a worker crashed on: left out of the next worker's run, and shown as not checked. */
  crashed: Set<number>;
  reports: Map<number, Report>;
  exports: Map<number, ReportTexts>;
  /** Why a unit has no report. */
  failures: Map<number, string>;
  scanMs: number;
  restarts: number;
}

const UNKNOWN_ENVIRONMENT: ScanOutcome["environment"] = { python: "", pyodide: "", skillaudit: "" };
const CRASH =
  "The scanner stopped while reading this, so it was not checked. A file can be built to crash a scanner on purpose.";

const isEmpty = (input: ScanInput) => (input.kind === "archive" ? input.bytes : input.files).length === 0;
const textOf = (error: unknown) => (error instanceof Error ? error.message : String(error));

/** `start` is replaced in tests by one that returns a stand-in for the worker. */
export function createEngine(start: () => Worker = startWorker): Engine {
  let session: Session | null = null;
  let job: Job | null = null;
  let exports: ReportTexts[] = [];

  /** Throw the worker away, whatever it is doing, and fail the scan. */
  function end(error: EngineError): void {
    session?.worker.terminate();
    session = null;
    const ended = job;
    job = null;
    ended?.reject(error);
  }

  /** Throw away the current worker and start a fresh one, keeping the job and all it has finished. */
  function restart(): void {
    session?.worker.terminate();
    session = null;
    open();
  }

  /** The scan is over: put the finished units in the scanner's order and hand back the result. */
  function finish(done: Job): void {
    const reports: Report[] = [];
    const reportExports: ReportTexts[] = [];
    const failures: ScanOutcome["failures"] = [];
    (done.units ?? []).forEach((unit, index) => {
      const report = done.reports.get(index);
      const failure = done.failures.get(index);
      if (report) {
        reports.push(report);
        reportExports.push(done.exports.get(index)!);
      } else {
        failures.push({ unit, message: failure ?? CRASH }); // never left out in silence, whatever the reason
      }
    });
    exports = reportExports;
    job = null;
    done.resolve({ reports, failures, scanMs: done.scanMs, environment: done.environment ?? UNKNOWN_ENVIRONMENT });
  }

  function sendJob(to: Session, run: Job): void {
    try {
      const skip = [...run.finished, ...run.crashed];
      // Copied, not transferred: the caller keeps its bytes, and a fresh worker can scan them again.
      to.worker.postMessage({ type: "scan", input: run.input, skip } satisfies ToWorker);
    } catch (error) {
      end(new EngineError("scan-failed", `The files could not be handed to the scanner (${textOf(error)}).`));
    }
  }

  function open(): void {
    let worker: Worker;
    try {
      worker = start();
    } catch (error) {
      return end(new EngineError("load-failed", `This browser could not start the scanner (${textOf(error)}).`));
    }
    const opened: Session = { worker, ready: false, progress: null };
    session = opened;
    // Messages already on their way when a worker is thrown away must not reach the next one.
    const whileCurrent = <E>(handle: (event: E) => void) => (event: E) => {
      if (session === opened) handle(event);
    };
    opened.worker.addEventListener("message", whileCurrent(({ data }: MessageEvent<FromWorker>) => receive(opened, data)));
    opened.worker.addEventListener("error", whileCurrent((event: ErrorEvent) => crash(opened, event)));
  }

  /** The worker fell over on its own (an abort hard enough to fire an error event). Before "ready" it
   *  never loaded; after it, a unit crashed it, which `recover` handles like a "crashed" message. */
  function crash(from: Session, event: ErrorEvent): void {
    const detail = event.message ? ` (${event.message})` : "";
    if (!from.ready) {
      end(new EngineError("load-failed", `The scanner could not be downloaded or started${detail}.`));
    } else {
      recover(detail);
    }
  }

  /** A unit has crashed this worker beyond use. Give up on that one unit, not the whole scan: a fresh
   *  worker scans the rest, and the crashed unit is shown as not checked. */
  function recover(detail: string): void {
    const run = job;
    if (!run) return;
    if (!run.units) {
      // It crashed before it even said what it found, so there is nothing to go on.
      return end(new EngineError("scan-failed", `The scanner stopped unexpectedly, so nothing was scanned${detail}.`));
    }
    // The unit it was on is the first a fresh worker has not finished. `restart()` throws the broken
    // worker away; its `skip` then leaves out everything already finished and this crashed unit.
    const inFlight = run.units.findIndex((_, index) => !run.finished.has(index) && !run.crashed.has(index));
    if (inFlight >= 0 && run.restarts < run.units.length) {
      run.crashed.add(inFlight);
      run.restarts += 1;
      restart();
      return;
    }
    // No unit left to blame, or too many crashes: throw the broken worker away and finish with what
    // there is. `finish` lists every unit without a report as not checked.
    session?.worker.terminate();
    session = null;
    finish(run);
  }

  function receive(from: Session, message: FromWorker): void {
    switch (message.type) {
      case "progress":
        from.progress = message.progress;
        job?.onProgress(message.progress);
        break;
      case "ready":
        from.ready = true;
        if (job) sendJob(from, job);
        break;
      case "units":
        if (job && !job.units) {
          job.units = message.names;
          job.environment = message.environment;
        }
        break;
      case "unit":
        if (!job) break;
        job.finished.add(message.index);
        if (message.report && message.exports) {
          job.reports.set(message.index, message.report);
          job.exports.set(message.index, message.exports);
        }
        if (message.failure) job.failures.set(message.index, message.failure);
        break;
      case "crashed":
        recover(message.message ? ` (${message.message})` : "");
        break;
      case "done":
        if (job) {
          job.scanMs += message.scanMs;
          finish(job);
        }
        break;
      case "failed":
        end(new EngineError(message.code, message.message));
        break;
    }
  }

  return {
    preload() {
      if (!session) open();
    },
    scan: (input, onProgress = () => {}) =>
      new Promise((resolve, reject) => {
        if (job) return reject(new EngineError("scan-failed", "Another scan is still running."));
        if (isEmpty(input)) return reject(new EngineError("nothing-to-scan", "There are no files to scan."));
        job = {
          input, onProgress, resolve, reject,
          units: null, environment: null, finished: new Set(), crashed: new Set(),
          reports: new Map(), exports: new Map(), failures: new Map(), scanMs: 0, restarts: 0,
        };
        if (!session) open();
        else if (session.ready) sendJob(session, job);
        else if (session.progress) onProgress(session.progress);
      }),
    async exportReport(reportIndex: number, format: ExportFormat) {
      const texts = exports[reportIndex];
      if (!texts) throw new EngineError("scan-failed", "There is no such report. Run a scan first.");
      return texts[format].text();
    },
    cancel() {
      if (job) end(new EngineError("cancelled", "The scan was cancelled."));
    },
  };
}
