// A page without the interface, so that engine.spec.ts can drive the engine directly.
import { createEngine } from "../../../src/engine/index.ts";
import { engineFiles, startWorker } from "../../../src/engine/start-worker.ts";
import type { ScanInput } from "../../../src/engine/types.ts";
import { fromDrop, fromFileList, fromPastedText, loadExample } from "../../../src/input/index.ts";
import openWorkerUrl from "./open-worker.ts?worker&url";
import walkWorkerUrl from "./walk-worker.ts?worker&url";
import type { WalkReply } from "./walk-worker.ts";

const drop = document.querySelector("#drop")!;
let dropped: Promise<ScanInput> | undefined;
drop.addEventListener("dragover", (event) => event.preventDefault());
drop.addEventListener("drop", (event) => {
  event.preventDefault();
  dropped = fromDrop((event as DragEvent).dataTransfer!);
});

const harness = {
  engine: createEngine(),
  createEngine,
  /** Its worker keeps its network access. */
  openEngine: createEngine(() => startWorker(openWorkerUrl)),
  /** The same, but started from its own address, so that it does not inherit the page's policy. */
  openEngineWithoutPolicy: createEngine(() => {
    const worker = new Worker(openWorkerUrl, { type: "module" });
    worker.postMessage({ type: "load", files: engineFiles() });
    return worker;
  }),
  walk: () =>
    new Promise<WalkReply>((resolve, reject) => {
      const worker = startWorker(walkWorkerUrl);
      worker.addEventListener("message", ({ data }) => resolve(data as WalkReply));
      worker.addEventListener("error", (event) => reject(new Error(event.message || "the worker did not start")));
    }),
  dropped: () => dropped,
  fromFileList,
  fromPastedText,
  loadExample,
};
export type Harness = typeof harness;
Object.assign(window, { harness });
