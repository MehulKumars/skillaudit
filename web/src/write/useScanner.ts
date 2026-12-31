// The real scanner behind the editor. It starts when the writer asks for it, and from then on follows the text.
import { useEffect, useRef, useState } from "react";
import type { Engine, Progress, Report } from "../engine/types";
import { fromPastedText } from "../input/paste";

export type Scanner =
  | { phase: "off" }
  | { phase: "loading"; progress: Progress | null }
  /** `fresh`: the report is about the text as it is now. */
  | { phase: "on"; report: Report; fresh: boolean }
  | { phase: "failed"; message: string };

const PAUSE = 700;

export function useScanner(engine: Engine, text: string): { scanner: Scanner; start: () => void } {
  const [wanted, setWanted] = useState(false);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [result, setResult] = useState<{ report: Report; text: string } | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const newest = useRef(text);
  const busy = useRef(false);
  newest.current = text;

  useEffect(() => {
    if (!wanted) return;
    const run = async () => {
      if (busy.current) return; // when that one ends, it looks for newer text itself
      busy.current = true;
      try {
        for (let scanned: string | null = null; scanned !== newest.current; ) {
          scanned = newest.current;
          if (scanned.trim() === "") break;
          const { reports, failures } = await engine.scan(fromPastedText(scanned), setProgress);
          const report = reports[0];
          if (!report) throw new Error(failures[0]?.message ?? "The scanner gave no report.");
          setResult({ report, text: scanned });
          setFailure(null);
        }
      } catch (error) {
        setFailure(error instanceof Error ? error.message : String(error));
        setWanted(false);
      } finally {
        busy.current = false;
      }
    };
    const timer = setTimeout(run, result ? PAUSE : 0);
    return () => clearTimeout(timer);
    // `result` only sets the pause: a new one is no reason to scan again.
  }, [engine, text, wanted]);

  const start = () => {
    setFailure(null);
    setWanted(true);
  };
  if (failure !== null) return { scanner: { phase: "failed", message: failure }, start };
  if (result) return { scanner: { phase: "on", report: result.report, fresh: result.text === text }, start };
  return { scanner: wanted ? { phase: "loading", progress } : { phase: "off" }, start };
}
