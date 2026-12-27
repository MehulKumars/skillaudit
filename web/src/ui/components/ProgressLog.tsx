import type { Progress } from "../../engine/types";
import { megabytes, seconds } from "../format";
import { STEPS, type Step, type StepId } from "../run";
import { Name } from "./Text";

const STEP_TEXT: Record<StepId, string> = {
  read: "Read the files",
  load: "Load the scanner",
  start: "Start Python",
  prepare: "Unpack in memory",
  scan: "Scan the files",
};

/** 0 to 1, or null while the size of the work is not known. */
function fraction(step: StepId, progress: Progress | null): number | null {
  if (step === "load" && progress?.stage === "loading" && progress.totalBytes > 0) {
    return Math.min(1, progress.loadedBytes / progress.totalBytes);
  }
  if (step === "scan" && progress?.stage === "scanning" && progress.total > 0) {
    return Math.min(1, progress.done / progress.total);
  }
  return null;
}

function result(id: StepId, step: Step, progress: Progress | null): string {
  switch (step.state) {
    case "pending":
      return "waiting";
    case "skipped":
      return id === "load" || id === "start" ? "already loaded" : "nothing to do";
    case "done":
      return seconds(step.ms);
    case "failed":
      return "stopped";
    case "active":
      if (id === "load" && progress?.stage === "loading") {
        return progress.totalBytes > 0
          ? `${megabytes(progress.loadedBytes)} of ${megabytes(progress.totalBytes)} MB`
          : `${megabytes(progress.loadedBytes)} MB`;
      }
      if (id === "scan" && progress?.stage === "scanning") {
        return `${Math.min(progress.done + 1, progress.total)} of ${progress.total}`;
      }
      return "working";
  }
}

/** The five steps of a scan. The dotted line after the active step fills up as it progresses. */
export function ProgressLog({ steps, progress }: { steps: Record<StepId, Step>; progress: Progress | null }) {
  return (
    <ol className="log" aria-label="Steps">
      {STEPS.map((id) => {
        const step = steps[id];
        const part = step.state === "active" ? fraction(id, progress) : null;
        const text = result(id, step, progress);
        return (
          <li key={id} data-step={id} data-state={step.state}>
            <span className="log-glyph" aria-hidden="true" />
            <span className="log-what">{STEP_TEXT[id]}</span>
            {part === null ? (
              <span className="log-leader" aria-hidden="true" />
            ) : (
              <span
                className="log-leader"
                role="progressbar"
                aria-label={STEP_TEXT[id]}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(part * 100)}
                aria-valuetext={text}
              >
                <span className="log-fill" style={{ transform: `scaleX(${part})` }} />
              </span>
            )}
            <span className="log-result">{text}</span>
            {id === "scan" && step.state === "active" && progress?.stage === "scanning" && progress.unit !== "" && (
              <span className="log-unit">
                <Name text={progress.unit} max={120} />
              </span>
            )}
          </li>
        );
      })}
    </ol>
  );
}
