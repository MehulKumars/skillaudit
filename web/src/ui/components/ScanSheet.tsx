import type { ReactNode, RefObject } from "react";
import type { Progress } from "../../engine/types";
import type { Problem, Step, StepId } from "../run";
import { Elapsed } from "./Elapsed";
import { ProblemBox } from "./ProblemBox";
import { ProgressLog } from "./ProgressLog";
import { Name } from "./Text";

interface SheetProps {
  title: string;
  name: string;
  steps: Record<StepId, Step>;
  progress: Progress | null;
  headingRef: RefObject<HTMLHeadingElement | null>;
  children: ReactNode;
}

function Sheet({ title, name, steps, progress, headingRef, children }: SheetProps) {
  return (
    <section className="sheet scan-sheet" aria-labelledby="scan-title">
      <div>
        <h2 id="scan-title" className="intake-title" tabIndex={-1} ref={headingRef}>
          {title}
        </h2>
        <p className="scan-name">{name === "" ? "Files on their way in" : <Name text={name} max={160} />}</p>
        {children}
      </div>
      <ProgressLog steps={steps} progress={progress} />
    </section>
  );
}

interface RunningSheetProps extends Omit<SheetProps, "title" | "children"> {
  onCancel: () => void;
}

/** Takes the place of the form while a scan runs. */
export function RunningSheet({ onCancel, ...sheet }: RunningSheetProps) {
  const stage = sheet.progress?.stage;
  return (
    <Sheet {...sheet} title="Checking the skill">
      <div className="actions">
        <button type="button" className="button button-quiet" onClick={onCancel}>
          Cancel the scan
        </button>
        <p className="hint">
          Running for <Elapsed since={sheet.steps.read.startedAt} />.{" "}
          {stage === "loading" && "Only the first scan downloads the scanner. "}
          {stage === "scanning" && "Large files can take a few minutes. "}
          Your files stay in this tab.
        </p>
      </div>
    </Sheet>
  );
}

interface FailedSheetProps extends Omit<SheetProps, "title" | "children" | "progress"> {
  problem: Problem;
  problemRef: RefObject<HTMLDivElement | null>;
  onRetry: () => void;
  onReset: () => void;
}

export function FailedSheet({ problem, problemRef, onRetry, onReset, ...sheet }: FailedSheetProps) {
  return (
    <Sheet {...sheet} title="No result" progress={null}>
      <ProblemBox problem={problem} ref={problemRef} />
      <div className="actions">
        <button type="button" className="button" onClick={onRetry}>
          Try again
        </button>
        <button type="button" className="button button-quiet" onClick={onReset}>
          Choose something else
        </button>
      </div>
    </Sheet>
  );
}
