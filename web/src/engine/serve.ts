// What the worker does with the page's messages: load Python and skillaudit once, then scan what
// the page sends, reporting each unit as it finishes. Apart from worker.ts so that tests/e2e can
// start the same thing without the lockdown, to show that the ways out it tries are real ones.
import type { EngineFiles, FromWorker, ToWorker } from "./protocol.ts";
import type { Runtime } from "./runtime.ts";
import { EngineError, type Progress } from "./types.ts";

// The project's TypeScript describes the page's `self`; a worker's postMessage takes no origin.
const send = (message: FromWorker) => (self.postMessage as (message: FromWorker) => void)(message);
const sendProgress = (progress: Progress) => send({ type: "progress", progress });
const textOf = (error: unknown) => (error instanceof Error ? error.message : String(error));

/** `load` must leave the worker without network access: "ready" is what makes the page send files. */
export function serveScans(load: (files: EngineFiles, onProgress: (progress: Progress) => void) => Promise<Runtime>): void {
  let loading: Promise<Runtime> | undefined;
  let runtime: Runtime | undefined;

  self.addEventListener("message", async ({ data: message }: MessageEvent<ToWorker>) => {
    if (message.type === "load") {
      // Once. Code in here can send itself messages too, and loading imports code from the address
      // that the message names.
      if (loading) return;
      try {
        loading = load(message.files, sendProgress);
        runtime = await loading;
        send({ type: "ready" });
      } catch (error) {
        send({ type: "failed", code: "load-failed", message: `The scanner could not be downloaded or started (${textOf(error)}).` });
      }
      return;
    }
    try {
      if (!runtime) throw new Error("the scanner is not loaded");
      const { outcome } = runtime.scan(message.input, sendProgress, {
        skip: new Set(message.skip),
        onUnits: (names) => send({ type: "units", names, environment: runtime!.environment }),
        onUnit: (unit) => send({ type: "unit", ...unit }),
      });
      send({ type: "done", scanMs: outcome.scanMs });
    } catch (error) {
      // A controlled failure (every unit errored, or a bad path) is reported as such. Anything else is
      // a crash that has corrupted this Pyodide: the page starts a fresh worker and goes on.
      if (error instanceof EngineError && error.code !== "cancelled") {
        send({ type: "failed", code: error.code, message: error.message });
      } else {
        send({ type: "crashed", message: textOf(error) });
      }
    }
  });
}
