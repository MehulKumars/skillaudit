// Runs scans and keeps the page's state in step with them.
import { useCallback, useReducer, useRef } from "react";
import { EngineError, type Progress, type ScanInput } from "../engine/types";
import type { Ports } from "./ports";
import { engineProblem, IDLE, inputProblem, runReducer, type RunState, type Source } from "./run";

export interface Scan {
  state: RunState;
  /** `read` is called at once, inside the event that started it: a drop's files are gone after that. */
  start: (source: Source, read: () => ScanInput | Promise<ScanInput>) => void;
  cancel: () => void;
  /** Back to the form. A finished report can still be reopened. */
  reset: () => void;
  reopen: () => void;
}

export function useScan({ engine }: Pick<Ports, "engine">): Scan {
  const [state, dispatch] = useReducer(runReducer, IDLE);
  // Each scan gets a number. News from any scan but the latest is ignored.
  const latest = useRef(0);
  const scanning = useRef(false);

  const start = useCallback<Scan["start"]>(
    (source, read) => {
      if (scanning.current) return;
      const id = ++latest.current;
      const isCurrent = () => latest.current === id;

      const run = async () => {
        dispatch({ type: "reading", source, at: performance.now() });
        let input: ScanInput;
        try {
          input = await read();
        } catch (error) {
          if (isCurrent()) dispatch({ type: "input-refused", problem: inputProblem(error, source) });
          return;
        }
        if (!isCurrent()) return;
        dispatch({ type: "read", name: input.name, at: performance.now() });

        scanning.current = true;
        const report = onceAFrame((progress) => {
          if (isCurrent()) dispatch({ type: "progress", progress, at: performance.now() });
        });
        try {
          const outcome = await engine.scan(input, report);
          if (isCurrent()) dispatch({ type: "finished", outcome, date: new Date() });
        } catch (error) {
          if (!isCurrent()) return;
          if (error instanceof EngineError && error.code === "cancelled") dispatch({ type: "cancelled" });
          else {
            console.error(error);
            dispatch({ type: "failed", problem: engineProblem(error, source), retry: input, at: performance.now() });
          }
        } finally {
          if (isCurrent()) scanning.current = false;
        }
      };
      void run();
    },
    [engine],
  );

  const cancel = useCallback(() => {
    latest.current += 1;
    if (scanning.current) engine.cancel();
    scanning.current = false;
    dispatch({ type: "cancelled" });
  }, [engine]);

  const reset = useCallback(() => dispatch({ type: "reset" }), []);
  const reopen = useCallback(() => dispatch({ type: "reopen" }), []);

  return { state, start, cancel, reset, reopen };
}

/** Pass on at most one progress message per frame, but never hold back the start of a new stage. */
function onceAFrame(send: (progress: Progress) => void): (progress: Progress) => void {
  let stage: Progress["stage"] | null = null;
  let waiting: Progress | null = null;
  return (progress) => {
    if (progress.stage !== stage) {
      stage = progress.stage;
      waiting = null;
      send(progress);
      return;
    }
    if (waiting === null) {
      requestAnimationFrame(() => {
        if (waiting !== null) send(waiting);
        waiting = null;
      });
    }
    waiting = progress;
  };
}
