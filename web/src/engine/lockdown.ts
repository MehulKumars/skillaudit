// Takes the network, lasting storage and the means to turn text into code away from the worker.
// worker.ts does this before it loads anything, so nothing that is loaded later (Pyodide,
// skillaudit, or whatever a hostile file might one day trick them into) ever sees the originals.
//
// It keeps a list of what may stay and removes everything else, because a list of what to remove
// would miss the next network API a browser adds.
//
// This is a second layer and cannot be the promise. Nothing in JavaScript can prove that it is
// complete: `import(address)` is syntax and cannot be removed, only kept out of reach; a browser can
// add a way out under a name that stays; and there may be a way that nobody here has thought of. The
// promise that no file leaves rests on the Content-Security-Policy, which the browser itself
// enforces. What the lockdown adds is what that policy leaves open: requests to this site itself,
// and storage that outlives the tab. tests/e2e/hostile/scanner.py holds the ways out that are known
// and tries them in the real worker.

/** Everything the JavaScript language itself defines, and the web APIs Pyodide and we need. */
const KEEP = new Set(
  `Object Array Number Boolean String Symbol BigInt Math JSON Reflect Proxy Date RegExp Intl Temporal Iterator
   Promise Map Set WeakMap WeakSet WeakRef FinalizationRegistry DisposableStack AsyncDisposableStack Atomics
   Error AggregateError EvalError RangeError ReferenceError SyntaxError TypeError URIError SuppressedError InternalError
   ArrayBuffer SharedArrayBuffer DataView Int8Array Uint8Array Uint8ClampedArray Int16Array Uint16Array Int32Array
   Uint32Array BigInt64Array BigUint64Array Float16Array Float32Array Float64Array
   globalThis Infinity NaN undefined parseInt parseFloat isNaN isFinite escape unescape
   decodeURI decodeURIComponent encodeURI encodeURIComponent
   self name location performance crypto console WebAssembly postMessage onmessage WorkerGlobalScope
   addEventListener removeEventListener dispatchEvent constructor
   clearTimeout clearInterval queueMicrotask structuredClone atob btoa
   TextDecoder TextEncoder URL URLSearchParams Blob Headers Request Response ReadableStream
   AbortController AbortSignal Event EventTarget MessageEvent MessageChannel MessagePort DOMException`.split(/\s+/),
);

/** Ways to the network, or to storage that outlives the tab, that browsers have today. */
const MUST_BE_GONE = `XMLHttpRequest WebSocket WebSocketStream EventSource WebTransport RTCPeerConnection
  Worker SharedWorker importScripts BroadcastChannel FontFace fonts Notification caches indexedDB cookieStore
  webkitRequestFileSystem webkitRequestFileSystemSync webkitResolveLocalFileSystemURL`.split(/\s+/);

const refuse = () => {
  throw new Error("This worker has no network access: it was removed before any file was opened.");
};

function fix(target: object, key: PropertyKey, value: unknown): void {
  Object.defineProperty(target, key, { value, writable: false, enumerable: false, configurable: false });
}

/** A worker's global names live partly on the global object and partly on its prototypes. */
function levelsOf(scope: object): object[] {
  const levels: object[] = [];
  for (let level = scope; level !== Object.prototype; level = Object.getPrototypeOf(level) as object) levels.push(level);
  return levels;
}

export interface LoadingAccess {
  /** The browser's fetch, for load.ts to get the scanner's files with. */
  browserFetch: typeof fetch;
  /** Call it when loading is over. Until then `fetch` can be set, because Pyodide gets its files by that name. */
  removeFetch: () => void;
}

/** Throws if anything on the second list survives. Nothing must be loaded then. */
export function lockDown(scope: typeof globalThis = globalThis): LoadingAccess {
  const browserFetch = scope.fetch.bind(scope);

  // `import(address)` takes new code to reach it, so stop text from becoming code: eval, the four
  // Function constructors, and timers.
  function NoFunction() {
    refuse();
  }
  NoFunction.prototype = Function.prototype; // Pyodide asks whether things are `instanceof Function`
  for (const sample of [function () {}, async function () {}, function* () {}, async function* () {}]) {
    fix(Object.getPrototypeOf(sample) as object, "constructor", NoFunction);
  }
  const functionsOnly = (timer: "setTimeout" | "setInterval") => {
    const original = scope[timer].bind(scope) as (handler: () => void, ...rest: unknown[]) => unknown;
    return (handler: unknown, ...rest: unknown[]) => (typeof handler === "function" ? original(handler as () => void, ...rest) : refuse());
  };
  const { userAgent, language } = scope.navigator;
  const replacements: Record<string, unknown> = {
    Function: NoFunction,
    eval: refuse,
    setTimeout: functionsOnly("setTimeout"),
    setInterval: functionsOnly("setInterval"),
    // The real one also carries sendBeacon and storage. Pyodide only reads these two.
    navigator: Object.freeze({ userAgent, language }),
  };

  // Every level, because a method or a getter that is only covered up can still be taken from the
  // prototype below: WorkerGlobalScope.prototype.setTimeout, or the getter behind `navigator`.
  const levels = levelsOf(scope);
  for (const level of levels) {
    for (const key of Object.getOwnPropertyNames(level)) {
      if (KEEP.has(key) || !Object.getOwnPropertyDescriptor(level, key)?.configurable) continue;
      if (key === "fetch" && level === scope) continue;
      fix(level, key, Object.hasOwn(replacements, key) ? replacements[key] : undefined);
    }
  }
  for (const [key, value] of Object.entries(replacements)) if (!Object.hasOwn(scope, key)) fix(scope, key, value);
  Object.defineProperty(scope, "fetch", { value: undefined, writable: true, configurable: true }); // until removeFetch()

  for (const level of levels) {
    for (const key of [...MUST_BE_GONE, ...Object.keys(replacements)]) {
      const found = Object.getOwnPropertyDescriptor(level, key);
      if (found && (found.get || found.value !== replacements[key])) throw new Error(`This browser does not let the page remove ${key}`);
    }
  }
  return { browserFetch, removeFetch: () => fix(scope, "fetch", undefined) };
}
