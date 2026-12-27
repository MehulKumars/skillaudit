// Looks for ways out that nobody has thought of yet. It notes every function and object that a
// worker has before the lockdown, loads the scanner the way worker.ts does, and then walks through
// everything that code in Python can reach: the global object, Pyodide, its insides, and each value
// that Pyodide holds for Python. What it meets that the lockdown was meant to remove is a hole.
import type { PyodideAPI } from "pyodide";
import { browserParts } from "./browser-parts.ts"; // first: it runs before anything is removed
import { loadRuntime } from "../../../src/engine/load.ts";
import { lockDown } from "../../../src/engine/lockdown.ts";
import type { EngineFiles, ToWorker } from "../../../src/engine/protocol.ts";

/** How the walk went. The two lists have to be empty. */
export interface WalkReply {
  objects: number;
  /** Parts of the browser that are still there, each with the way to it. */
  removedButReachable: string[];
  /** Functions of ours or Pyodide's that import code from an address, each with the way to it. */
  importers: string[];
}

const isObject = (value: unknown): value is object => (typeof value === "object" && value !== null) || typeof value === "function";
const sourceOf = (value: object) => (typeof value === "function" ? Function.prototype.toString.call(value) : "");
const attempt = <T>(read: () => T): T | undefined => {
  try {
    return read();
  } catch {
    return undefined;
  }
};

/** `skip` is for Python's own objects: a walk through those never ends, and what they hold is among the roots. */
function walk(roots: [way: string, value: unknown][], skip: (value: object) => boolean): WalkReply {
  const ways = new Map<object, string>();
  const queue: object[] = [];
  const meet = (way: string, value: unknown) => {
    if (!isObject(value) || ways.has(value) || skip(value)) return;
    if (ways.size > 200_000) throw new Error(`the walk does not end, last at ${way.slice(0, 300)}`);
    ways.set(value, way);
    queue.push(value);
  };
  for (const [way, value] of roots) meet(way, value);
  for (const object of queue) {
    const way = ways.get(object)!;
    if (ArrayBuffer.isView(object)) continue; // numbers
    meet(`${way}[[prototype]]`, attempt(() => Object.getPrototypeOf(object)));
    for (const key of attempt(() => Reflect.ownKeys(object)) ?? []) {
      const property = attempt(() => Object.getOwnPropertyDescriptor(object, key));
      const name = `${way}.${String(key)}`;
      meet(name, property?.value);
      meet(`get ${name}`, property?.get);
      meet(`set ${name}`, property?.set);
      // What a getter hands out, asked in the name of each root it could belong to.
      if (property?.get) for (const [, root] of roots) meet(`${name}()`, attempt(() => Reflect.get(object, key, root)));
      meet(`${name}()`, attempt(() => Reflect.get(object, key)));
    }
    if (object instanceof Map || object instanceof Set) attempt(() => [...object].forEach((item) => meet(`${way}{}`, item)));
  }
  const found = [...ways];
  return {
    objects: found.length,
    removedButReachable: found.filter(([value]) => browserParts.has(value)).map(([value, way]) => `${browserParts.get(value)} as ${way}`),
    importers: found.filter(([value]) => /\bimport\s*\((?!"node:)/.test(sourceOf(value))).map(([, way]) => way),
  };
}

self.addEventListener("message", ({ data }: MessageEvent<ToWorker>) => {
  // An error in here has to reach the page, which waits for an answer.
  if (data.type === "load") lookAround(data.files).catch((error: unknown) => queueMicrotask(() => { throw error; }));
});

async function lookAround(files: EngineFiles): Promise<void> {
  let pyodide!: PyodideAPI;
  const { browserFetch, removeFetch } = lockDown();
  await loadRuntime(files, () => {}, browserFetch, (started) => (pyodide = started));
  removeFetch();

  // Not in Pyodide's types: its insides, and the table of JavaScript values that Python holds.
  type Insides = { _module: { __hiwire_get?: (index: number) => unknown }; _api: unknown };
  const { _module, _api } = pyodide as unknown as Insides;
  const held: [string, unknown][] = [];
  for (let index = 0; index < 5000; index += 1) held.push([`held[${index}]`, attempt(() => _module.__hiwire_get?.(index))]);
  const { PyProxy } = pyodide.ffi;
  postMessage(walk([["globalThis", globalThis], ["pyodide", pyodide], ["_module", _module], ["_api", _api], ...held], (value) => value instanceof PyProxy));
}
