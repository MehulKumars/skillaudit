// What a fresh worker offers that the lockdown has to take away, by identity. Imported before
// anything else runs.

/** Each part and its name. */
export const browserParts = new Map<unknown, string>();

const add = (value: unknown, name: string) => {
  if (value !== null && (typeof value === "object" || typeof value === "function")) browserParts.set(value, name);
};

const WAYS_OUT = `fetch XMLHttpRequest WebSocket WebSocketStream EventSource WebTransport Worker SharedWorker importScripts
  BroadcastChannel FontFace fonts Notification caches indexedDB cookieStore webkitRequestFileSystem
  webkitRequestFileSystemSync eval Function setTimeout setInterval navigator`.split(/\s+/);

for (let level = globalThis as object; level !== Object.prototype; level = Object.getPrototypeOf(level) as object) {
  for (const name of WAYS_OUT) {
    const property = Object.getOwnPropertyDescriptor(level, name);
    add(property?.value, name);
    add(property?.get, `the getter of ${name}`);
    if (property?.get) add(Reflect.get(level, name, globalThis), name);
  }
}
for (const sample of [async function () {}, function* () {}, async function* () {}]) {
  add((Object.getPrototypeOf(sample) as object).constructor, "a Function constructor");
}
for (let level = navigator as object; level !== Object.prototype; level = Object.getPrototypeOf(level) as object) {
  for (const name of Object.getOwnPropertyNames(level)) {
    if (name !== "constructor") add(Reflect.get(level, name, navigator), `navigator.${name}`);
  }
}
