import type { Verdict } from "../../engine/types";
import { verdictSeverity } from "../verdicts";

/**
 * The line under a verdict: a ruler from 0 to 100, filled to the risk score in the colour of the
 * verdict. The empty part is hatched when some of the skill was not read, because nothing is known
 * about that part.
 */
export function RiskRule({ score, verdict, complete }: { score: number; verdict: Verdict; complete: boolean }) {
  const part = Math.max(0, Math.min(100, score)) / 100;
  return (
    <div className={complete ? "risk-rule" : "risk-rule risk-rule-incomplete"} aria-hidden="true">
      <span
        className={`risk-fill tone-${verdictSeverity(verdict)}`}
        style={{ clipPath: `inset(0 ${(1 - part) * 100}% 0 0)` }}
      />
    </div>
  );
}
