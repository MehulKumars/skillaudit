// The worker: gives up the network, loads Python and skillaudit, then scans what the page sends.
// Loading and scanning run for seconds at a time, which is why none of it is on the page.
import { loadRuntime } from "./load.ts";
import { lockDown } from "./lockdown.ts";
import { serveScans } from "./serve.ts";

const { browserFetch, removeFetch } = lockDown(); // before anything is loaded, so nothing can keep a way out

serveScans(async (files, onProgress) => {
  const runtime = await loadRuntime(files, onProgress, browserFetch);
  removeFetch(); // before "ready", so no visitor's file is ever in a worker with network access
  return runtime;
});
