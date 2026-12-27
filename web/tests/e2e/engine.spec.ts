// The real worker, in the installed Chrome, on a page without the interface.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { type APIRequestContext, expect, type Page, test } from "@playwright/test";
import type { Harness } from "./harness/harness.ts";
import { ATTACKER, SITE } from "./ports.ts";

declare global {
  interface Window {
    harness: Harness;
  }
}

const scanExample = (page: Page, id = "csv-formatter") =>
  page.evaluate(async (example) => {
    const { engine, loadExample } = window.harness;
    const stages: string[] = [];
    const outcome = await engine.scan(await loadExample(example), ({ stage }) => stages.push(stage));
    return { verdict: outcome.reports[0]!.verdict, failures: outcome.failures, stages: [...new Set(stages)] };
  }, id);

/** The EngineError a scan ends with. */
const failedScan = (page: Page) =>
  page.evaluate(async () => {
    const { engine, loadExample } = window.harness;
    const input = await loadExample("csv-formatter");
    return engine.scan(input).then(
      () => "no error",
      (error: { code: string; message: string }) => `${error.code}: ${error.message}`,
    );
  });

for (const policy of ["none", "meta", "headers"]) {
  test(`scans, with the Content-Security-Policy in: ${policy}`, async ({ page }) => {
    const complaints: string[] = [];
    page.on("console", (message) => complaints.push(message.text()));
    const requests: string[] = [];
    page.on("request", (request) => requests.push(request.url()));

    await page.goto(`/${policy}/`);
    await page.waitForLoadState("networkidle");
    expect(requests.filter((url) => url.includes("/engine/") || url.includes("worker"))).toEqual([]);

    const { verdict, failures, stages } = await scanExample(page, "code-reviewer");
    expect({ verdict, failures }).toEqual({ verdict: "CRITICAL", failures: [] });
    expect(stages).toEqual(["loading", "starting", "preparing", "scanning"]);
    expect(requests.filter((url) => !url.startsWith(SITE) && !url.startsWith("blob:") && !url.startsWith("data:"))).toEqual([]);
    expect(complaints.filter((text) => text.includes("Content Security Policy"))).toEqual([]);
  });
}

test("once loaded, a scan makes no request and works without a network", async ({ page, context }) => {
  await page.goto("/meta/");
  await scanExample(page);
  await page.evaluate(() => window.harness.loadExample("code-reviewer"));
  const requests: string[] = [];
  page.on("request", (request) => requests.push(request.url()));
  await context.setOffline(true);
  expect(await scanExample(page, "code-reviewer")).toMatchObject({ verdict: "CRITICAL", stages: ["preparing", "scanning"] });
  expect(requests).toEqual([]);
});

// ---------------------------------------------------------------- what can leave the worker

test.describe("a scanner that has turned hostile", () => {
  // The worst case the two layers exist for: a skill has taken over the Python that reads it.
  // hostile/scanner.py then tries every way out it knows (and serve.ts puts it in skillaudit's place).
  const RELIABLE = ["fetch", "XMLHttpRequest", "EventSource", "pyfetch", "open_url", "loadPackage.whl", "eval", "Function", "setTimeout-with-text"];

  /**
   * Run the hostile scanner through one engine under one policy and report what got out. The ground
   * truth is the two servers and the browser's storage, not the scanner's own account of each
   * attempt: an attempt may still be running when time is up, and that is a failure to get out, not a
   * success. `probeFatal` also makes the two attempts that end their own worker; only the lockdown
   * is meant to survive them.
   */
  async function escape(page: Page, request: APIRequestContext, policy: string, engine: "openEngine" | "engine" | "openEngineWithoutPolicy", probeFatal = false) {
    await Promise.all([request.get(`${ATTACKER}/reset`), request.get(`${SITE}/reset`)]);
    await page.goto(`/${policy}-hostile/`);
    const outcome = await page.evaluate(
      async ([name, target, site, fatal]) => {
        const left: string[] = [];
        new BroadcastChannel("left-behind").onmessage = () => left.push("another tab");
        const bytes = new TextEncoder().encode(JSON.stringify({ target, site }));
        const scan = async (skill: string) => {
          const { reports } = await window.harness[name as "engine"].scan({ kind: "files", name: skill, files: [{ path: "SKILL.md", bytes }] });
          return reports[0]!.findings.map(({ title, message }) => [title, message] as const);
        };
        // The first scan starts the attempts; one wait lets the event loop run them (a re-scan loop
        // would keep posting to a worker that a synchronous attempt may be blocking). A later read is
        // raced with a deadline for the same reason.
        await scan("hostile");
        await new Promise((resolve) => setTimeout(resolve, 15_000));
        const outcomes = await Promise.race([scan("hostile"), new Promise<readonly (readonly [string, string])[]>((resolve) => setTimeout(() => resolve([]), 20_000))]);
        const fatalOutcome: Record<string, string> = {};
        if (fatal) {
          for (const one of ["lazy-file", "run_script"]) {
            fatalOutcome[one] = await Promise.race([
              scan(one).then(() => "done", (error: { message: string }) => error.message),
              // Long, because each of them ends the worker, and the next one first has to load Python again.
              new Promise<string>((resolve) => setTimeout(() => resolve("HANG"), 90_000)),
            ]);
          }
        }
        const keys = async (store: { keys(): AsyncIterable<string> }) => { const out: string[] = []; for await (const key of store.keys()) out.push(key); return out; };
        // WebKit has no such file system in the private window that the tests run in, and says so with an error.
        const files = await navigator.storage.getDirectory().catch(() => null);
        if (files) for (const file of await keys(files as never)) left.push(`file system: ${file}`);
        for (const database of await indexedDB.databases()) if (database.name) left.push(`indexedDB: ${database.name}`);
        for (const store of await caches.keys()) left.push(`cache storage: ${store}`);
        return { done: outcomes.filter(([, o]) => o === "done").map(([title]) => title).sort(), fatal: fatalOutcome, left: left.sort() };
      },
      [engine, ATTACKER, SITE, probeFatal] as const,
    );
    const hits = async (server: string) => [...new Set((await (await request.get(`${server}/hits`)).json()) as string[])].sort();
    return { ...outcome, arrived: await hits(ATTACKER), atThisSite: await hits(SITE) };
  }

  test("without either layer, the attempts reach another server: they are real", async ({ page, request, browserName }) => {
    // Playwright's Firefox crashes on some of the attempts when they succeed. The tests of the protection run there.
    test.skip(browserName === "firefox", "the attempts themselves crash this browser");
    const { arrived } = await escape(page, request, "none", "openEngine");
    expect(arrived).toEqual(expect.arrayContaining(RELIABLE));
  });

  test("the lockdown alone stops every one of them, and the fatal ones do not hang", async ({ page, request }) => {
    test.setTimeout(300_000);
    const { arrived, atThisSite, left, fatal } = await escape(page, request, "none", "engine", true);
    expect({ arrived, atThisSite, left }).toEqual({ arrived: [], atThisSite: [], left: [] });
    expect(Object.values(fatal)).not.toContain("HANG");
  });

  test("the policy alone keeps everything from reaching another site", async ({ page, request }) => {
    const { arrived, left } = await escape(page, request, "meta", "openEngine");
    expect(arrived).toEqual([]); // the attempts run, but nothing leaves for another origin
    expect(left.length).toBeGreaterThan(0); // the policy does not close storage; only the lockdown does (above)
  });

  test("with both layers, nothing gets out", async ({ page, request }) => {
    expect(await escape(page, request, "meta", "engine")).toMatchObject({ arrived: [], atThisSite: [], left: [] });
  });

  test("a worker started from its own address would escape the <meta> policy", async ({ page, request, browserName }) => {
    test.skip(browserName === "firefox", "the attempts themselves crash this browser");
    const { arrived } = await escape(page, request, "meta", "openEngineWithoutPolicy");
    expect(arrived).toContain("fetch");
  });

  test("a skill that ends Pyodide itself loses only itself; the others are still reported", { tag: "@chrome" }, async ({ page }) => {
    await page.goto("/meta-hostile/");
    const { reports, failures } = await page.evaluate(async () => {
      const bytes = new TextEncoder().encode("---\nname: x\n---\n");
      const files = ["alpha", "crasher", "omega"].map((name) => ({ path: `${name}/SKILL.md`, bytes }));
      const outcome = await window.harness.engine.scan({ kind: "files", name: "skills", files });
      return { reports: outcome.reports.map((report) => report.unit_name), failures: outcome.failures };
    });
    expect(reports).toEqual(["alpha", "omega"]);
    expect(failures.map(({ unit }) => unit)).toEqual(["crasher"]);
    expect(failures[0]!.message).toContain("was not checked");
  });

  test("nothing a Python attacker can reach is a removed API or a hidden way to import code", async ({ page }) => {
    await page.goto("/none/");
    const { removedButReachable, importers, objects } = await page.evaluate(() => window.harness.walk());
    expect(objects).toBeGreaterThan(10_000); // it really walked the graph
    expect(removedButReachable).toEqual([]);
    // The one that is left is Pyodide's own start function, whose body imports its WebAssembly. Nobody has shown that it
    // can be made to load another address, and nobody has proven that it cannot. The policy covers it either way.
    expect(importers).toEqual(["_module.LDSO.loadedLibsByName.__main__.exports.pyodide_js_init"]);
  });
});

// ---------------------------------------------------------------- when things go wrong

test.describe("a failed download is an error, and trying again works", () => {
  const wasm = "**/pyodide.asm.wasm";
  for (const [name, file, breakIt] of [
    ["no connection", wasm, (page: Page) => page.context().route(wasm, (route) => route.abort())],
    ["half a file", wasm, (page: Page) => page.context().route(wasm, (route) => route.fulfill({ body: "\0asm", contentType: "application/wasm" }))],
    ["a file that is gone", "**/pyodide.asm.mjs", (page: Page) => page.context().route("**/pyodide.asm.mjs", (route) => route.fulfill({ status: 404 }))],
    ["no worker", "**/worker-*.js", (page: Page) => page.context().route("**/worker-*.js", (route) => route.abort())],
  ] as const) {
    test(name, async ({ page, context }) => {
      await page.goto("/meta/");
      await breakIt(page);
      expect(await failedScan(page)).toMatch(/^load-failed: The scanner could not be downloaded or started/);
      await context.unroute(file);
      expect(await scanExample(page)).toMatchObject({ verdict: "CLEAN", failures: [] });
    });
  }
});

test("a browser that blocks WebAssembly gets an error, not a wait without end", async ({ page }) => {
  await page.goto("/none/");
  await page.evaluate(() => {
    const policy = document.createElement("meta");
    policy.httpEquiv = "Content-Security-Policy";
    policy.content = "script-src 'self'; worker-src blob:";
    document.head.append(policy);
  });
  expect(await failedScan(page)).toMatch(/^load-failed: /);
});

test("cancelling stops a load and a scan, and earlier reports stay available", async ({ page }) => {
  await page.goto("/meta/");
  const result = await page.evaluate(async () => {
    const { engine, loadExample } = window.harness;
    const input = await loadExample("csv-formatter");
    const cancelAt = (stage: string) =>
      engine.scan(input, (progress) => progress.stage === stage && engine.cancel()).then(
        () => "finished",
        (error: { code: string }) => error.code,
      );
    const whileLoading = await cancelAt("loading");
    const { reports } = await engine.scan(input);
    const whileScanning = await cancelAt("scanning");
    return { whileLoading, verdict: reports[0]!.verdict, whileScanning, report: (await engine.exportReport(0, "md")).slice(0, 200) };
  });
  expect(result).toMatchObject({ whileLoading: "cancelled", verdict: "CLEAN", whileScanning: "cancelled" });
  expect(result.report).toContain("csv-formatter");
});

// ---------------------------------------------------------------- real files from a real disk

test("a folder of 250 files, hidden ones included, dropped or chosen", { tag: "@chrome" }, async ({ page }, testInfo) => {
  const folder = testInfo.outputPath("my-skill");
  const names = ["SKILL.md", ".env", ".hidden/notes.md", ...Array.from({ length: 247 }, (_, i) => `data/file-${i}.txt`)];
  for (const name of names) {
    mkdirSync(dirname(join(folder, name)), { recursive: true });
    writeFileSync(join(folder, name), name === "SKILL.md" ? "---\nname: my-skill\ndescription: Holds files.\n---\nHello.\n" : "hello\n");
  }
  await page.goto("/meta/");

  // Playwright cannot drop a folder, but Chrome's own protocol can, with a path on the disk.
  const box = (await page.locator("#drop").boundingBox())!;
  const chrome = await page.context().newCDPSession(page);
  for (const type of ["dragEnter", "dragOver", "drop"] as const) {
    await chrome.send("Input.dispatchDragEvent", {
      type,
      x: box.x + 5,
      y: box.y + 5,
      data: { items: [], files: [folder], dragOperationsMask: 1 },
    });
  }
  const list = (input: Awaited<ReturnType<Harness["dropped"]>>) => (input?.kind === "files" ? [input.name, ...input.files.map((f) => f.path)] : []);
  const dropped = list(await page.evaluate(() => window.harness.dropped()));
  expect(dropped).toEqual(["my-skill", ...names.sort()]);

  await page.evaluate(() => {
    const input = Object.assign(document.createElement("input"), { type: "file", id: "folder", webkitdirectory: true });
    document.body.append(input);
  });
  await page.setInputFiles("#folder", folder);
  const chosen = await page.evaluate(() => window.harness.fromFileList(document.querySelector<HTMLInputElement>("#folder")!.files!));
  expect(list(chosen)).toEqual(dropped);

  const outcome = await page.evaluate(async () => window.harness.engine.scan((await window.harness.dropped())!));
  expect(outcome.failures).toEqual([]);
  expect(outcome.reports[0]).toMatchObject({ unit_name: "my-skill", coverage: { files: 250 } });
});

// ---------------------------------------------------------------- the page stays usable

test("typing stays smooth on a slow phone while Python starts and scans", { tag: "@chrome" }, async ({ page }) => {
  test.slow(); // the slowdown applies to the worker as well
  await page.goto("/meta/");
  const chrome = await page.context().newCDPSession(page);
  await chrome.send("Emulation.setCPUThrottlingRate", { rate: 4 }); // the usual stand-in for a mid-range phone
  await page.evaluate(() => {
    const longest = { task: 0, gap: 0 };
    new PerformanceObserver((list) => {
      for (const { duration } of list.getEntries()) longest.task = Math.max(longest.task, duration);
    }).observe({ type: "longtask" });
    let last = performance.now();
    setInterval(() => {
      const now = performance.now();
      longest.gap = Math.max(longest.gap, now - last);
      last = now;
    }, 10);
    const { engine, loadExample } = window.harness;
    Object.assign(window, { longest, scan: loadExample("code-reviewer").then((input) => engine.scan(input)) });
  });
  await page.locator("#typing").pressSequentially("still typing while the scanner works", { delay: 60 });
  await expect(page.locator("#typing")).toHaveValue("still typing while the scanner works");
  const { task, gap } = await page.evaluate(async () => {
    const state = window as unknown as { scan: Promise<unknown>; longest: { task: number; gap: number } };
    await state.scan;
    return state.longest;
  });
  testInfoLine(`longest main-thread task ${Math.round(task)} ms, longest gap between timers ${Math.round(gap)} ms`);
  // Elapsed time, so a busy machine adds to it. Without a worker the page stood still for 12 s, then 5 s.
  expect(task).toBeLessThan(1000);
});

const testInfoLine = (text: string) => test.info().annotations.push({ type: "measured", description: text });
