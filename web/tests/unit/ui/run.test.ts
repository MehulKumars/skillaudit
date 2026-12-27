import { describe, expect, test } from "vitest";
import { EngineError, type Progress, type ScanInput } from "../../../src/engine/types";
import { InputError } from "../../../src/input/types";
import { engineProblem, IDLE, inputProblem, runReducer, STEPS, type RunEvent, type RunState } from "../../../src/ui/run";
import { makeOutcome, makeReport } from "./make";

const input: ScanInput = { kind: "files", name: "demo", files: [] };
const play = (events: RunEvent[], from: RunState = IDLE) => events.reduce(runReducer, from);
const progress = (p: Progress, at: number): RunEvent => ({ type: "progress", progress: p, at });
const begin: RunEvent[] = [
  { type: "reading", source: "files", at: 0 },
  { type: "read", name: "demo", at: 5 },
];
const stepsOf = (state: RunState) => {
  if (state.phase !== "running" && state.phase !== "failed") throw new Error(`no steps while ${state.phase}`);
  return STEPS.map((id) => state.steps[id].state);
};
const finished: RunEvent = { type: "finished", outcome: makeOutcome([makeReport()]), date: new Date(0) };

describe("the steps of a scan", () => {
  test("advance one by one and remember how long each took", () => {
    const state = play([
      ...begin,
      progress({ stage: "loading", loadedBytes: 0, totalBytes: 10 }, 10),
      progress({ stage: "loading", loadedBytes: 9, totalBytes: 10 }, 40),
      progress({ stage: "starting" }, 60),
    ]);
    expect(stepsOf(state)).toEqual(["done", "done", "active", "pending", "pending"]);
    expect(state).toMatchObject({ phase: "running", name: "demo", steps: { read: { ms: 10 }, load: { ms: 50 } } });
  });

  test("a second scan skips what is already loaded", () => {
    const state = play([...begin, progress({ stage: "preparing" }, 10)]);
    expect(stepsOf(state)).toEqual(["done", "skipped", "skipped", "active", "pending"]);
  });

  test("a failure marks the step it happened in", () => {
    const problem = engineProblem(new EngineError("load-failed", "offline"), "files");
    const state = play([...begin, progress({ stage: "starting" }, 10), { type: "failed", problem, retry: input, at: 30 }]);
    expect(stepsOf(state)).toEqual(["done", "skipped", "failed", "pending", "pending"]);
    expect(state).toMatchObject({ phase: "failed", problem: { title: "The scanner could not be loaded.", detail: "offline" }, retry: input });
  });

  test("late progress after a cancel changes nothing", () => {
    const cancelled = play([...begin, { type: "cancelled" }]);
    expect(cancelled).toMatchObject({ phase: "idle", notice: "cancelled" });
    expect(runReducer(cancelled, progress({ stage: "scanning", done: 1, total: 2, unit: "x" }, 50))).toBe(cancelled);
    expect(runReducer(cancelled, finished)).toBe(cancelled);
  });
});

describe("the last report", () => {
  const done = play([...begin, finished]);

  test("can be reopened from the form, after a cancel, a refusal or a failure", () => {
    const refused: RunEvent = { type: "input-refused", problem: inputProblem(new InputError("empty", "No files."), "files") };
    const failed: RunEvent = { type: "failed", problem: engineProblem(new Error("x"), "files"), retry: input, at: 9 };
    for (const events of [[{ type: "reset" }], [...begin, { type: "cancelled" }], [begin[0]!, refused], [...begin, failed]] as RunEvent[][]) {
      expect(play([...events, { type: "reopen" }], done)).toBe(done);
    }
  });

  test("is replaced by the next finished scan", () => {
    const next = play([...begin, { ...finished, date: new Date(1) }], done);
    expect(play([{ type: "reset" }, { type: "reopen" }], next)).toBe(next);
  });

  test("without one, there is nothing to reopen", () => {
    expect(runReducer(IDLE, { type: "reopen" })).toBe(IDLE);
  });
});

describe("problems", () => {
  test("a stopped scan is never presented as a result", () => {
    expect(engineProblem(new EngineError("scan-failed", "MemoryError"), "files").message).toContain("no result");
  });

  test("an unknown error still says what happened and what to do", () => {
    for (const problem of [engineProblem("odd", "files"), inputProblem(new TypeError("odd"), "files")]) {
      expect(problem).toMatchObject({ detail: "odd" });
      expect(problem.title).not.toBe("");
      expect(problem.advice).not.toBe("");
    }
  });

  test("a refused input shows the reader's own message", () => {
    expect(inputProblem(new InputError("too-large", "This is 73 MB."), "files")).toMatchObject({
      title: "That is too large for this page.",
      message: "This is 73 MB.",
    });
  });
});
