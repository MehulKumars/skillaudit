// Starts the worker so that the page's Content-Security-Policy applies to it.
//
// A worker started from an ordinary address does not inherit the page's policy: it gets whatever
// headers its own file was served with, which on a host like GitHub Pages is none. A worker started
// from a blob: address does inherit it, including a policy that came from a <meta> tag. So the
// worker starts as one line in a blob that imports the real file.
// https://html.spec.whatwg.org/multipage/browsers.html#initialize-worker-policy-container
import files from "virtual:engine-files";
import type { EngineFiles } from "./protocol.ts";
import workerUrl from "./worker.ts?worker&url";

const absolute = (path: string) => new URL(path, new URL(import.meta.env.BASE_URL, document.baseURI)).href;

export const engineFiles = (): EngineFiles => ({
  pyodideDir: absolute(files.pyodideDir),
  pyz: absolute(files.pyz),
  sizes: Object.fromEntries(Object.entries(files.sizes).map(([path, bytes]) => [absolute(path), bytes])),
});

export function startWorker(address: string = workerUrl): Worker {
  const code = `import ${JSON.stringify(new URL(address, document.baseURI).href)};`;
  const blobUrl = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
  const worker = new Worker(blobUrl, { type: "module", name: "skillaudit" });
  const release = () => URL.revokeObjectURL(blobUrl);
  worker.addEventListener("message", release, { once: true });
  worker.addEventListener("error", release, { once: true });
  worker.postMessage({ type: "load", files: engineFiles() });
  return worker;
}
