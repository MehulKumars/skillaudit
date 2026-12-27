// The engine's worker without the lockdown. It shows that the ways out in hostile/scanner.py are
// real: from here they work, unless the page's policy stops them.
import { loadRuntime } from "../../../src/engine/load.ts";
import { serveScans } from "../../../src/engine/serve.ts";

const browserFetch = globalThis.fetch;

serveScans(async (files, onProgress) => {
  const runtime = await loadRuntime(files, onProgress, browserFetch.bind(globalThis));
  globalThis.fetch = browserFetch; // the loader's stand-in refuses other addresses by itself
  return runtime;
});
