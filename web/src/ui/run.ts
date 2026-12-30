// The life of one scan, from handing over files to a result. A reducer, so that every state the
// page can be in is written down in one place and can be tested without a browser.
import { EngineError, type EngineErrorCode, type Progress, type ScanInput, type ScanOutcome } from "../engine/types";
import { InputError } from "../input/types";

export const STEPS = ["read", "load", "start", "prepare", "scan"] as const;
export type StepId = (typeof STEPS)[number];
export type StepState = "pending" | "active" | "done" | "skipped" | "failed";

export interface Step {
  state: StepState;
  startedAt: number;
  ms: number;
}

export interface Problem {
  /** Which part of the form the problem belongs to, so it can be shown there. */
  source: Source;
  title: string;
  message: string;
  /** What the visitor can do about it. */
  advice: string;
  /** Technical text from the scanner, shown on demand. */
  detail: string;
}

/** How the files were handed over. */
export type Source = "files" | "link" | "paste" | "example";

export interface Done {
  phase: "done";
  name: string;
  outcome: ScanOutcome;
  finishedAt: Date;
}

export interface Running {
  phase: "running";
  source: Source;
  /** The previous report. It can be reopened until another scan finishes. */
  kept: Done | null;
  /** What is being scanned, as the visitor knows it. "" until the files have been read. */
  name: string;
  steps: Record<StepId, Step>;
  progress: Progress | null;
}

export type RunState =
  | { phase: "idle"; notice: "cancelled" | null; inputProblem: Problem | null; kept: Done | null }
  | Running
  | { phase: "failed"; name: string; steps: Record<StepId, Step>; problem: Problem; retry: ScanInput; kept: Done | null }
  | Done;

export type RunEvent =
  | { type: "reading"; source: Source; at: number }
  | { type: "read"; name: string; at: number }
  | { type: "progress"; progress: Progress; at: number }
  | { type: "finished"; outcome: ScanOutcome; date: Date }
  | { type: "input-refused"; problem: Problem }
  | { type: "failed"; problem: Problem; retry: ScanInput; at: number }
  | { type: "cancelled" }
  | { type: "reset" }
  | { type: "reopen" };

export const IDLE: RunState = { phase: "idle", notice: null, inputProblem: null, kept: null };

const keptBy = (state: RunState): Done | null => (state.phase === "done" ? state : state.kept);

const noSteps = (): Record<StepId, Step> => ({
  read: { state: "pending", startedAt: 0, ms: 0 },
  load: { state: "pending", startedAt: 0, ms: 0 },
  start: { state: "pending", startedAt: 0, ms: 0 },
  prepare: { state: "pending", startedAt: 0, ms: 0 },
  scan: { state: "pending", startedAt: 0, ms: 0 },
});

const STEP_OF: Record<Progress["stage"], StepId> = {
  loading: "load",
  starting: "start",
  preparing: "prepare",
  scanning: "scan",
};

/** Make `current` the active step. Steps before it are done, or skipped if they never started. */
function advance(steps: Record<StepId, Step>, current: StepId, at: number): Record<StepId, Step> {
  if (steps[current].state === "active") return steps;
  const next = { ...steps };
  for (const id of STEPS) {
    if (id === current) {
      next[id] = { state: "active", startedAt: at, ms: 0 };
      break;
    }
    const step = steps[id];
    if (step.state === "active") next[id] = { ...step, state: "done", ms: at - step.startedAt };
    if (step.state === "pending") next[id] = { ...step, state: "skipped" };
  }
  return next;
}

function fail(steps: Record<StepId, Step>, at: number): Record<StepId, Step> {
  const next = { ...steps };
  for (const id of STEPS) {
    if (steps[id].state === "active") next[id] = { ...steps[id], state: "failed", ms: at - steps[id].startedAt };
  }
  return next;
}

export function runReducer(state: RunState, event: RunEvent): RunState {
  switch (event.type) {
    case "reading":
      return {
        phase: "running",
        source: event.source,
        name: "",
        steps: advance(noSteps(), "read", event.at),
        progress: null,
        kept: keptBy(state),
      };
    case "read":
      return state.phase === "running" ? { ...state, name: event.name } : state;
    case "progress":
      if (state.phase !== "running") return state; // late news from a scan that was cancelled
      return {
        ...state,
        steps: advance(state.steps, STEP_OF[event.progress.stage], event.at),
        progress: event.progress,
      };
    case "finished":
      if (state.phase !== "running") return state;
      return { phase: "done", name: state.name, outcome: event.outcome, finishedAt: event.date };
    case "input-refused":
      return { phase: "idle", notice: null, inputProblem: event.problem, kept: keptBy(state) };
    case "failed":
      if (state.phase !== "running") return state;
      return {
        phase: "failed",
        name: state.name,
        steps: fail(state.steps, event.at),
        problem: event.problem,
        retry: event.retry,
        kept: state.kept,
      };
    case "cancelled":
      return state.phase === "running"
        ? { phase: "idle", notice: "cancelled", inputProblem: null, kept: state.kept }
        : state;
    case "reset":
      return { phase: "idle", notice: null, inputProblem: null, kept: keptBy(state) };
    case "reopen":
      return keptBy(state) ?? state;
  }
}

const ENGINE_PROBLEMS: Record<Exclude<EngineErrorCode, "cancelled">, Omit<Problem, "detail" | "source">> = {
  "load-failed": {
    title: "The scanner could not be loaded.",
    message: "The page could not download or start its copy of Python, so nothing was scanned.",
    advice:
      "Check your connection, then try again. A content blocker or a strict company network can also stop the download, " +
      "and a browser without Web Workers cannot run the scanner at all.",
  },
  "nothing-to-scan": {
    title: "There was nothing to scan.",
    message: "What you handed over has no files in it.",
    advice: "Choose the folder that holds the SKILL.md, or the archive the skill came in.",
  },
  "scan-failed": {
    title: "The scan stopped before the end.",
    message: "There is no result. Do not read this as a clean one.",
    advice:
      "Try again. If it stops again, a file may be built to break a scanner, or need more memory than a browser tab has: scan the files with the skillaudit command line instead.",
  },
};

const INPUT_TITLES: Record<InputError["code"], string> = {
  empty: "There is nothing to scan yet.",
  "too-large": "That is too large for this page.",
  "too-many-files": "That is too many files for this page.",
  "unsupported-archive": "That kind of archive cannot be opened here.",
  unreadable: "Some of that could not be read.",
  "bad-link": "That address does not lead to a skill.",
  "not-fetched": "That skill was not fetched.",
};

const textOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));

export function engineProblem(error: unknown, source: Source): Problem {
  const code = error instanceof EngineError && error.code !== "cancelled" ? error.code : "scan-failed";
  return { ...ENGINE_PROBLEMS[code], source, detail: textOf(error) };
}

export function inputProblem(error: unknown, source: Source): Problem {
  if (error instanceof InputError) {
    return { source, title: INPUT_TITLES[error.code], message: error.message, advice: "", detail: "" };
  }
  return {
    source,
    title: INPUT_TITLES.unreadable,
    message: "The files could not be read, so nothing was scanned.",
    advice: "Try choosing them again. If a file has moved or is open in another program, that can get in the way.",
    detail: textOf(error),
  };
}
