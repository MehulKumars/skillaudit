import { forwardRef } from "react";
import { visible } from "../../visible";
import type { Problem } from "../run";

/** What happened, and what to do about it. Takes focus when it appears, so it is read out once. */
export const ProblemBox = forwardRef<HTMLDivElement, { problem: Problem }>(function ProblemBox({ problem }, ref) {
  return (
    <div className="problem" ref={ref} tabIndex={-1} role="group" aria-label={problem.title}>
      <p className="problem-title">{problem.title}</p>
      <p>
        <bdi>{visible(problem.message)}</bdi>
      </p>
      {problem.advice !== "" && <p>{problem.advice}</p>}
      {problem.detail !== "" && (
        <details>
          <summary>Technical details</summary>
          <pre className="problem-detail" dir="ltr">
            {visible(problem.detail)}
          </pre>
        </details>
      )}
    </div>
  );
});
