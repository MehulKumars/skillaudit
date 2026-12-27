// The page's half of the engine against a stand-in for the worker: every state, and the recovery
// when a unit crashes the whole worker.
import { describe, expect, test, vi } from "vitest";
import { createEngine } from "../../../src/engine/engine.ts";
import type { FromWorker, ReportTexts, ToWorker } from "../../../src/engine/protocol.ts";
import type { Progress, Report, ScanInput } from "../../../src/engine/types.ts";

class FakeWorker extends EventTarget {
  received: ToWorker[] = [];
  terminated = false;
  postMessage(message: ToWorker) {
    this.received.push(structuredClone(message));
  }
  terminate() {
    this.terminated = true;
  }
  says(message: FromWorker) {
    this.dispatchEvent(new MessageEvent("message", { data: message }));
  }
  crashes(message = "") {
    this.dispatchEvent(Object.assign(new Event("error"), { message }));
  }
  /** What the page last told it to scan, and which units to skip. */
  get job() {
    return this.received.find((message) => message.type === "scan") as Extract<ToWorker, { type: "scan" }> | undefined;
  }
}

function setUp() {
  const workers: FakeWorker[] = [];
  const engine = createEngine(() => {
    const worker = new FakeWorker();
    workers.push(worker);
    return worker as unknown as Worker;
  });
  return { engine, workers, current: () => workers.at(-1)! };
}

const input: ScanInput = { kind: "files", name: "x", files: [{ path: "SKILL.md", bytes: new Uint8Array([104, 105]) }] };
const environment = { python: "3", pyodide: "314", skillaudit: "1" };
const texts = (label: string): ReportTexts => {
  const blob = (format: string) => new Blob([`${label} ${format}`]);
  return { json: blob("json"), sarif: blob("sarif"), md: blob("md"), html: blob("html") };
};
const report = (unit_name: string): Report =>
  ({ unit_name, verdict: "CLEAN", findings: [], files: [], coverage: { files: 1 } }) as unknown as Report;
const loading: Progress = { stage: "loading", loadedBytes: 1, totalBytes: 2 };

/** Let a worker load, learn the units, scan each with a report, and finish. */
function run(worker: FakeWorker, units: string[]) {
  worker.says({ type: "ready" });
  worker.says({ type: "units", names: units, environment });
  units.forEach((name, index) => worker.says({ type: "unit", index, report: report(name), exports: texts(name), failure: null }));
  worker.says({ type: "done", scanMs: 1 });
}

describe("loading", () => {
  test("nothing starts before preload() or scan()", () => {
    expect(setUp().workers).toHaveLength(0);
  });

  test("preload() starts one worker, and a scan uses it once it is ready", async () => {
    const { engine, workers, current } = setUp();
    engine.preload();
    engine.preload();
    const scan = engine.scan(input);
    expect(workers).toHaveLength(1);
    expect(current().received).toEqual([]);
    run(current(), ["x"]);
    const outcome = await scan;
    expect(current().job).toEqual({ type: "scan", input, skip: [] });
    expect(outcome.reports.map((report) => report.unit_name)).toEqual(["x"]);
    expect(outcome.environment).toEqual(environment);
  });

  test("a scan that joins a preload hears at once how far it is", () => {
    const { engine, current } = setUp();
    engine.preload();
    current().says({ type: "progress", progress: loading });
    const onProgress = vi.fn();
    engine.scan(input, onProgress).catch(() => {});
    expect(onProgress).toHaveBeenCalledExactlyOnceWith(loading);
  });

  test("a failed preload is silent, and the scan after it starts afresh", async () => {
    const { engine, workers, current } = setUp();
    engine.preload();
    current().says({ type: "failed", code: "load-failed", message: "offline" });
    expect(current().terminated).toBe(true);
    const scan = engine.scan(input);
    expect(workers).toHaveLength(2);
    run(current(), ["x"]);
    await expect(scan).resolves.toMatchObject({ reports: [{ unit_name: "x" }] });
  });

  test("a failed download rejects the scan, and trying again works", async () => {
    const { engine, workers, current } = setUp();
    const first = engine.scan(input);
    current().says({ type: "failed", code: "load-failed", message: "offline" });
    await expect(first).rejects.toMatchObject({ name: "EngineError", code: "load-failed", message: "offline" });
    const second = engine.scan(input);
    expect(workers).toHaveLength(2);
    run(current(), ["x"]);
    await expect(second).resolves.toMatchObject({ reports: [{ unit_name: "x" }] });
  });

  test("a worker that cannot even be created is a failed load", async () => {
    const engine = createEngine(() => {
      throw new Error("blocked");
    });
    expect(() => engine.preload()).not.toThrow();
    await expect(engine.scan(input)).rejects.toMatchObject({ code: "load-failed", message: expect.stringContaining("blocked") });
    await expect(engine.scan(input)).rejects.toMatchObject({ code: "load-failed" }); // not "still running"
  });
});

describe("scanning", () => {
  test("progress reaches the scan it belongs to", async () => {
    const { engine, current } = setUp();
    const onProgress = vi.fn();
    const scan = engine.scan(input, onProgress);
    const step: Progress = { stage: "scanning", done: 0, total: 1, unit: "x" };
    current().says({ type: "ready" });
    current().says({ type: "progress", progress: step });
    run(current(), ["x"]);
    await scan;
    expect(onProgress).toHaveBeenCalledWith(step);
  });

  test("the caller keeps its bytes", async () => {
    const { engine, current } = setUp();
    const scan = engine.scan(input);
    run(current(), ["x"]);
    await scan;
    expect(input).toMatchObject({ files: [{ bytes: new Uint8Array([104, 105]) }] });
  });

  test("a second scan while one runs is refused, and the first goes on", async () => {
    const { engine, current } = setUp();
    const first = engine.scan(input);
    await expect(engine.scan(input)).rejects.toMatchObject({ code: "scan-failed", message: "Another scan is still running." });
    run(current(), ["x"]);
    await expect(first).resolves.toMatchObject({ reports: [{ unit_name: "x" }] });
  });

  test.each<ScanInput>([
    { kind: "files", name: "x", files: [] },
    { kind: "archive", name: "x.zip", bytes: new Uint8Array() },
  ])("no files at all: $kind", async (empty) => {
    const { engine, workers } = setUp();
    await expect(engine.scan(empty)).rejects.toMatchObject({ code: "nothing-to-scan" });
    expect(workers).toHaveLength(0);
  });

  test("the scanner reporting it cannot go on ends the scan with its reason", async () => {
    const { engine, current } = setUp();
    const scan = engine.scan(input);
    current().says({ type: "ready" });
    current().says({ type: "failed", code: "scan-failed", message: "x: it all failed" });
    await expect(scan).rejects.toMatchObject({ code: "scan-failed", message: "x: it all failed" });
  });

  test("a crash while loading is a failed load, not a scan that ran out of memory", async () => {
    const { engine, current } = setUp();
    const scan = engine.scan(input);
    current().crashes("boom");
    await expect(scan).rejects.toMatchObject({ code: "load-failed" });
    await expect(scan).rejects.not.toMatchObject({ message: expect.stringContaining("memory") });
  });

  test("files that cannot be sent to the worker are a failed scan", async () => {
    const { engine, current } = setUp();
    const scan = engine.scan(input);
    current().postMessage = () => {
      throw new RangeError("Array buffer allocation failed");
    };
    current().says({ type: "ready" }); // the send happens here, and throws
    await expect(scan).rejects.toMatchObject({ code: "scan-failed", message: expect.stringContaining("allocation failed") });
  });
});

describe("a unit that crashes the whole worker", () => {
  test("is given up on; a fresh worker scans the rest, and it is listed as not checked", async () => {
    const { engine, workers } = setUp();
    const scan = engine.scan(input);
    const first = workers[0]!;
    first.says({ type: "ready" });
    first.says({ type: "units", names: ["a", "boom", "c"], environment });
    first.says({ type: "unit", index: 0, report: report("a"), exports: texts("a"), failure: null });
    first.crashes("RuntimeError: stack overflow");
    // A second worker is started, told to skip the finished and the crashed unit, and scans the rest.
    expect(workers).toHaveLength(2);
    expect(first.terminated).toBe(true);
    const second = workers[1]!;
    second.says({ type: "ready" });
    expect(second.job).toMatchObject({ skip: [0, 1] });
    second.says({ type: "units", names: ["a", "boom", "c"], environment });
    second.says({ type: "unit", index: 2, report: report("c"), exports: texts("c"), failure: null });
    second.says({ type: "done", scanMs: 2 });

    const outcome = await scan;
    expect(outcome.reports.map((report) => report.unit_name)).toEqual(["a", "c"]);
    expect(outcome.failures).toEqual([
      { unit: "boom", message: expect.stringContaining("stopped while reading this") },
    ]);
    expect(outcome.failures[0]!.message).not.toContain("memory");
    expect(await engine.exportReport(1, "md").then((text) => text)).toBe("c md"); // exports still line up with the reports
  });

  test("when it is the only unit, the scan ends with no report and the unit as not checked", async () => {
    const { engine, workers } = setUp();
    const scan = engine.scan(input);
    workers[0]!.says({ type: "ready" });
    workers[0]!.says({ type: "units", names: ["only"], environment });
    workers[0]!.crashes();
    const second = workers[1]!;
    second.says({ type: "ready" });
    second.says({ type: "units", names: ["only"], environment });
    second.says({ type: "done", scanMs: 1 });
    const outcome = await scan;
    expect(outcome.reports).toEqual([]);
    expect(outcome.failures).toEqual([{ unit: "only", message: expect.stringContaining("not checked") }]);
    expect(outcome.environment).toEqual(environment);
  });

  test("is recovered the same way when the worker reports the crash instead of dying outright", async () => {
    const { engine, workers } = setUp();
    const scan = engine.scan(input);
    const first = workers[0]!;
    first.says({ type: "ready" });
    first.says({ type: "units", names: ["a", "boom"], environment });
    first.says({ type: "unit", index: 0, report: report("a"), exports: texts("a"), failure: null });
    first.says({ type: "crashed", message: "Maximum call stack size exceeded" });
    expect(first.terminated).toBe(true);
    const second = workers[1]!;
    expect(workers).toHaveLength(2);
    second.says({ type: "ready" });
    expect(second.job).toMatchObject({ skip: [0, 1] });
    second.says({ type: "units", names: ["a", "boom"], environment });
    second.says({ type: "done", scanMs: 1 });
    const outcome = await scan;
    expect(outcome.reports.map((report) => report.unit_name)).toEqual(["a"]);
    expect(outcome.failures).toEqual([{ unit: "boom", message: expect.stringContaining("not checked") }]);
  });

  test("after a crash, a scanner error in the last unit does not lose the reports of the others", async () => {
    const { engine, workers } = setUp();
    const scan = engine.scan(input);
    workers[0]!.says({ type: "ready" });
    workers[0]!.says({ type: "units", names: ["a", "boom", "c"], environment });
    workers[0]!.says({ type: "unit", index: 0, report: report("a"), exports: texts("a"), failure: null });
    workers[0]!.crashes();
    workers[1]!.says({ type: "ready" });
    workers[1]!.says({ type: "units", names: ["a", "boom", "c"], environment });
    workers[1]!.says({ type: "unit", index: 2, report: null, exports: null, failure: "it raised" });
    workers[1]!.says({ type: "done", scanMs: 1 });
    const outcome = await scan;
    expect(outcome.reports.map((report) => report.unit_name)).toEqual(["a"]);
    expect(outcome.failures.map(({ unit }) => unit)).toEqual(["boom", "c"]);
    expect(outcome.failures[1]!.message).toBe("it raised");
  });

  test("a crash before the worker says what it found cannot be recovered", async () => {
    const { engine, current } = setUp();
    const scan = engine.scan(input);
    current().says({ type: "ready" });
    current().crashes();
    await expect(scan).rejects.toMatchObject({ code: "scan-failed" });
  });
});

test("two units with the same name each keep their own report, also after a crash", async () => {
  // The author of a skill chooses its folder's name, so it can be the one that skillaudit gives to loose files.
  const name = "s (files outside skills)";
  const { engine, workers } = setUp();
  const scan = engine.scan(input);
  const unit = (index: number, verdict: string) =>
    ({ type: "unit", index, report: { ...report(name), verdict } as Report, exports: texts(verdict), failure: null }) as const;
  const [first] = workers as [FakeWorker];
  first.says({ type: "ready" });
  first.says({ type: "units", names: [name, name, name], environment });
  first.says(unit(0, "CRITICAL"));
  first.crashes();
  const second = workers[1]!;
  second.says({ type: "ready" });
  expect(second.job).toMatchObject({ skip: [0, 1] });
  second.says({ type: "units", names: [name, name, name], environment });
  second.says(unit(2, "CLEAN"));
  second.says({ type: "done", scanMs: 1 });
  const outcome = await scan;
  expect(outcome.reports.map(({ verdict }) => verdict)).toEqual(["CRITICAL", "CLEAN"]);
  expect(outcome.failures).toEqual([{ unit: name, message: expect.stringContaining("not checked") }]);
  expect(await engine.exportReport(0, "md")).toBe("CRITICAL md");
});

describe("cancelling", () => {
  test("stops the worker, and the next scan gets a new one", async () => {
    const { engine, workers, current } = setUp();
    const scan = engine.scan(input);
    engine.cancel();
    await expect(scan).rejects.toMatchObject({ code: "cancelled" });
    expect(current().terminated).toBe(true);
    engine.scan(input).catch(() => {});
    expect(workers).toHaveLength(2);
  });

  test("late messages from the stopped worker do not touch the next scan", async () => {
    const { engine, workers, current } = setUp();
    engine.scan(input).catch(() => {});
    engine.cancel();
    const onProgress = vi.fn();
    const next = engine.scan(input, onProgress);
    workers[0]!.says({ type: "progress", progress: loading });
    workers[0]!.says({ type: "units", names: ["old"], environment });
    workers[0]!.crashes();
    expect(onProgress).not.toHaveBeenCalled();
    run(current(), ["x"]);
    await expect(next).resolves.toMatchObject({ reports: [{ unit_name: "x" }] });
  });

  test("without a running scan, a preloaded worker is left alone", () => {
    const { engine, current } = setUp();
    engine.cancel();
    engine.preload();
    engine.cancel();
    expect(current().terminated).toBe(false);
  });
});

describe("exporting", () => {
  test("gives the last finished scan's reports, also after a later scan was cancelled", async () => {
    const { engine, current } = setUp();
    await expect(engine.exportReport(0, "md")).rejects.toMatchObject({ name: "EngineError" });
    const scan = engine.scan(input);
    current().says({ type: "ready" });
    current().says({ type: "units", names: ["first", "second"], environment });
    current().says({ type: "unit", index: 0, report: report("first"), exports: texts("first"), failure: null });
    current().says({ type: "unit", index: 1, report: report("second"), exports: texts("second"), failure: null });
    current().says({ type: "done", scanMs: 1 });
    await scan;
    engine.scan(input).catch(() => {});
    engine.cancel();
    await expect(engine.exportReport(1, "sarif")).resolves.toBe("second sarif");
    await expect(engine.exportReport(2, "json")).rejects.toMatchObject({ name: "EngineError" });
  });
});
