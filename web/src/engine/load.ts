// Downloads and starts Python and skillaudit, inside the worker.
import type { loadPyodide, PyodideAPI } from "pyodide";
import { createDownloads } from "./downloads.ts";
import type { EngineFiles } from "./protocol.ts";
import { createRuntime, type Runtime } from "./runtime.ts";
import type { Progress } from "./types.ts";

const PROGRESS_EVERY_MS = 50;

export async function loadRuntime(
  { pyodideDir, pyz, sizes }: EngineFiles,
  onProgress: (progress: Progress) => void,
  browserFetch: typeof fetch,
  /** For tests/e2e, which looks at everything that can be reached from Pyodide. */
  onStarted?: (pyodide: PyodideAPI) => void,
): Promise<Runtime> {
  const totalBytes = Object.values(sizes).reduce((sum, bytes) => sum + bytes, 0);
  let lastSent = 0;
  const downloads = createDownloads(sizes, (loadedBytes) => {
    const now = performance.now();
    if (loadedBytes < totalBytes && now - lastSent < PROGRESS_EVERY_MS) return;
    lastSent = now;
    onProgress(loadedBytes < totalBytes ? { stage: "loading", loadedBytes, totalBytes } : { stage: "starting" });
  }, browserFetch);
  onProgress({ stage: "loading", loadedBytes: 0, totalBytes });

  globalThis.fetch = downloads.fetch;
  // Pyodide only logs it when WebAssembly cannot be started (blocked, or out of memory).
  const { instantiateStreaming } = WebAssembly;
  WebAssembly.instantiateStreaming = (...args) => {
    const started = instantiateStreaming(...args);
    started.catch(downloads.fail);
    return started;
  };
  const importCounted = async <T>(address: string): Promise<T> => {
    const module = (await import(/* @vite-ignore */ address)) as T;
    downloads.arrived(address);
    return module;
  };

  const start = async () => {
    const pyzBytes = downloads.fetch(pyz).then((response) => response.arrayBuffer());
    for (const name of ["pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"]) downloads.prefetch(pyodideDir + name);
    const [pyodideModule] = await Promise.all([
      importCounted<{ loadPyodide: typeof loadPyodide }>(`${pyodideDir}pyodide.mjs`),
      importCounted(`${pyodideDir}pyodide.asm.mjs`), // Pyodide imports it too, and gets this copy
    ]);
    const pyodide = await pyodideModule.loadPyodide({ indexURL: pyodideDir });
    onStarted?.(pyodide);
    return createRuntime(pyodide, new Uint8Array(await pyzBytes));
  };
  const runtime = await Promise.race([start(), downloads.failed]);
  WebAssembly.instantiateStreaming = instantiateStreaming;
  downloads.close();
  return runtime;
}
