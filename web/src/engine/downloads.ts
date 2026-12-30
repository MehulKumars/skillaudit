// Downloads the scanner's files while counting bytes, and makes sure a failed or cut-short
// download is noticed. Runs in the worker.
//
// Pyodide fetches most of its files itself. While it does, `fetch` here stands in for the
// browser's, for two reasons: the browser reports no progress for a fetch, and Pyodide 314.0.8
// only logs a WebAssembly file that did not arrive and then waits for ever.

export interface Downloads {
  /** Stands in for the browser's fetch while the scanner loads. Refuses any other address. */
  fetch: (address: string | URL | Request) => Promise<Response>;
  /** Ask for a file before Pyodide does. `fetch` then hands out that response, once. */
  prefetch: (address: string) => void;
  /** Count a file the browser loads by itself (an import) once it is there. */
  arrived: (address: string) => void;
  /** Report a failure that is not a download, to reject `failed` with it. */
  fail: (error: unknown) => void;
  /** Never resolves. Rejects as soon as anything goes wrong. */
  failed: Promise<never>;
  /** Refuse every address from now on, also for code that has kept `fetch` from above. */
  close: () => void;
}

/**
 * `sizes` holds the exact size of every file, known when the site was built. The size the server
 * announces is no use here: with compression it is the compressed one, while a stream hands over
 * uncompressed bytes.
 */
export function createDownloads(
  sizes: Record<string, number>,
  onProgress: (loadedBytes: number) => void,
  browserFetch: typeof fetch,
): Downloads {
  // A Map, because an object also answers for whatever somebody puts on Object.prototype.
  const allowed = new Map(Object.entries(sizes));
  let loadedBytes = 0;
  const count = (bytes: number) => {
    loadedBytes += bytes;
    onProgress(loadedBytes);
  };

  let fail: Downloads["fail"] = () => {};
  const failed = new Promise<never>((_, reject) => {
    fail = reject;
  });
  failed.catch(() => {}); // whoever races against it sees the error; nobody else has to

  /** Reads a copy of the response to its end, counting. */
  async function watch(copy: Response, name: string, expected: number): Promise<void> {
    if (!copy.ok || !copy.body) throw new Error(`${name}: the server answered ${copy.status}`);
    const reader = copy.body.getReader();
    let received = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      count(value.byteLength);
    }
    if (received !== expected) throw new Error(`${name}: ${received} bytes arrived instead of ${expected}`);
  }

  async function countedFetch(request: string | URL | Request): Promise<Response> {
    const address = request instanceof Request ? request.url : String(request);
    const expected = allowed.get(address);
    const name = address.split("/").pop() ?? address;
    if (expected === undefined) throw new Error(`${name} is not one of the scanner's files`);
    try {
      const response = await browserFetch(address);
      watch(response.clone(), name, expected).catch(fail);
      // The browser's own response, not one built around a counting stream: Chrome keeps compiled
      // WebAssembly for the next visit only if it comes straight from the network.
      return response;
    } catch (error) {
      fail(error);
      throw error;
    }
  }

  // Pyodide asks for its files only once its own code has arrived. Asking at once saves that wait.
  const early = new Map<string, Promise<Response>>();
  const prefetch = (address: string) => {
    const response = countedFetch(address);
    response.catch(() => {}); // `failed` has it
    early.set(address, response);
  };
  const handOut: Downloads["fetch"] = (request) => {
    const address = request instanceof Request ? request.url : String(request);
    const started = early.get(address);
    early.delete(address);
    return started ?? countedFetch(address);
  };

  const close = () => {
    early.clear();
    allowed.clear();
  };
  return { fetch: handOut, prefetch, arrived: (address) => count(allowed.get(address) ?? 0), fail, failed, close };
}
