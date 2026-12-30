// Times a first scan: from pressing an example to the report, with nothing cached.
//
//   npm run build && node tools/measure.mjs            both devices, 5 runs each
//   node tools/measure.mjs --runs 3 --trace            also lists when each file was asked for and had arrived
//   node tools/measure.mjs --site <old> --site dist    two builds, taking turns, so that both meet the same load
//   node tools/measure.mjs --dwell 500                 the pointer rests on the button before the press
//
// The network is shaped by the server in this file, not by the browser: Chrome's own emulation does
// not reliably reach the requests of a worker, which is where the scanner is downloaded. Every
// response is compressed, as GitHub Pages does it, waits one round trip, and shares the bandwidth.
// The processor is slowed by Chrome. That slows the page more than it slows a worker (about 2x for
// a busy loop where the page gets 3.5x), so a real mid-range phone is likely slower than "phone".
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, join, normalize, resolve } from "node:path";
import { parseArgs } from "node:util";
import { gzipSync } from "node:zlib";
import { chromium } from "@playwright/test";

const { values } = parseArgs({
  options: {
    site: { type: "string", multiple: true, default: ["dist"] },
    dwell: { type: "string", default: "0" },
    runs: { type: "string", default: "5" },
    example: { type: "string", default: "A stealer behind a clean page" },
    trace: { type: "boolean", default: false },
  },
});
const sites = values.site.map((folder) => resolve(folder));
let site = sites[0];

const DEVICES = {
  phone: { cpu: 4, latency: 80, bytesPerSecond: 1.2e6, context: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true } },
  laptop: { cpu: 1, latency: 0, bytesPerSecond: Infinity, context: { viewport: { width: 1440, height: 900 } } },
};
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".wasm": "application/wasm", ".json": "application/json", ".svg": "image/svg+xml" };
const CHUNK = 16 * 1024;

let network = DEVICES.laptop;
let freeAt = 0; // when the shared line has sent everything that was given to it
let log = [];
const compressed = new Map();
const wait = (ms) => new Promise((done) => setTimeout(done, ms));

const server = createServer(async (request, response) => {
  const path = new URL(request.url ?? "/", "http://localhost").pathname;
  const file = join(site, normalize(path === "/" ? "/index.html" : path));
  const asked = performance.now();
  try {
    let body = compressed.get(file);
    if (!body) compressed.set(file, (body = gzipSync(await readFile(file), { level: 6 })));
    await wait(network.latency);
    response.writeHead(200, {
      "Content-Type": TYPES[extname(file)] ?? "application/octet-stream",
      "Content-Encoding": "gzip",
      "Content-Length": body.length,
      "Cache-Control": "max-age=600",
    });
    for (let at = 0; at < body.length && !response.destroyed; at += CHUNK) {
      const chunk = body.subarray(at, at + CHUNK);
      freeAt = Math.max(freeAt, performance.now()) + (chunk.length / network.bytesPerSecond) * 1000;
      await wait(freeAt - performance.now());
      response.write(chunk);
    }
    response.end();
    log.push({ path, asked, arrived: performance.now(), bytes: body.length });
  } catch {
    response.writeHead(404).end("not found");
  }
});
await new Promise((listening) => server.listen(0, "127.0.0.1", listening));
const address = `http://127.0.0.1:${server.address().port}/`;

const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" });
const median = (numbers) => [...numbers].sort((a, b) => a - b)[Math.floor(numbers.length / 2)];
const seconds = (ms) => (ms / 1000).toFixed(2);

try {
  for (const [name, device] of Object.entries(DEVICES)) {
    const times = sites.map(() => []);
    for (let run = 0; run <= Number(values.runs); run += 1) {
      for (const [which, folder] of sites.entries()) {
        site = folder;
        network = run === 0 ? DEVICES.laptop : device; // run 0 only fills the server's memory, and is not counted
        const context = await browser.newContext(device.context);
        const page = await context.newPage();
        const chrome = await context.newCDPSession(page);
        await page.goto(address, { waitUntil: "networkidle" });
        await chrome.send("Emulation.setCPUThrottlingRate", { rate: device.cpu });
        const button = page.getByRole("button", { name: values.example });
        await button.scrollIntoViewIfNeeded();
        log = [];
        freeAt = 0;
        if (Number(values.dwell) > 0 && !device.context.hasTouch) {
          await button.hover();
          await wait(Number(values.dwell));
        }
        const pressed = performance.now();
        await (device.context.hasTouch ? button.tap() : button.click());
        await page.locator(".report").waitFor({ timeout: 120_000 });
        const time = performance.now() - pressed;
        if (run > 0) times[which].push(time);
        if (run > 0 && values.trace) {
          console.log(`${name} ${values.site[which]} run ${run}: ${seconds(time)} s`);
          for (const { path, asked, arrived, bytes } of log) {
            console.log(`  ${seconds(asked - pressed)} -> ${seconds(arrived - pressed)}  ${(bytes / 1024).toFixed(0).padStart(6)} KB  ${path}`);
          }
        }
        await context.close();
      }
    }
    times.forEach((each, which) => {
      console.log(`${name} ${values.site[which]}: median ${seconds(median(each))} s of ${each.length} runs (${each.map(seconds).join(", ")})`);
    });
  }
} finally {
  await browser.close();
  server.close();
}
