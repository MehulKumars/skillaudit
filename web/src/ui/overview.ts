// The order and the headline of a scan that found several skills.
import { VERDICTS, type Report, type Verdict } from "../engine/types";
import { isComplete } from "./coverage";
import { isOutsideUnit } from "./labels";
import { plural } from "./format";
import { isReassuring, verdictRank } from "./verdicts";

export interface RankedReport {
  report: Report;
  /** Position in the scan's own list, which is what the engine and the address bar use. */
  index: number;
  /** False when the verdict does not cover all of the unit. */
  complete: boolean;
}

/** Highest risk first. Files outside every skill go last: they are not a skill to install. */
export const rankReports = (reports: readonly Report[]): RankedReport[] =>
  reports
    .map((report, index) => ({ report, index, complete: isComplete(report) }))
    .sort(
      (a, b) =>
        Number(isOutsideUnit(a.report)) - Number(isOutsideUnit(b.report)) ||
        verdictRank(a.report.verdict) - verdictRank(b.report.verdict) ||
        b.report.risk_score - a.report.risk_score ||
        Number(a.complete) - Number(b.complete) ||
        a.report.unit_name.localeCompare(b.report.unit_name),
    );

export interface VerdictCount {
  verdict: Verdict;
  /** A reassuring verdict that covers only part of a skill is counted apart from the others. */
  complete: boolean;
  count: number;
}

export const countVerdicts = (ranked: readonly RankedReport[]): VerdictCount[] =>
  VERDICTS.flatMap((verdict) => {
    const all = ranked.filter(({ report }) => report.verdict === verdict);
    const partial = isReassuring(verdict) ? all.filter(({ complete }) => !complete).length : 0;
    return [
      { verdict, complete: false, count: partial },
      { verdict, complete: true, count: all.length - partial },
    ].filter(({ count }) => count > 0);
  });

/**
 * "9 of 11", and what that says about them. `lostCount` is how many units could not be scanned at
 * all (a crash, for example): when there are any, the headline must not read as a clean one, however
 * the units that did get a verdict came out.
 */
export function headline(ranked: readonly RankedReport[], lostCount = 0): { count: number; text: string } {
  const [worst] = countVerdicts(ranked);
  if (!worst) return { count: 0, text: "could be scanned. There is no verdict." };
  const { verdict, count } = worst;
  const one = count === 1;
  if (verdict === "CRITICAL") return { count, text: "should not be installed." };
  if (verdict === "HIGH") return { count, text: one ? "needs a review before use." : "need a review before use." };
  if (verdict === "MEDIUM") return { count, text: one ? "asks for something worth checking." : "ask for something worth checking." };
  const allComplete = ranked.every(({ complete }) => complete);
  const base = allComplete ? "show nothing significant" : "show nothing significant in the part that could be read";
  if (lostCount > 0) return { count: ranked.length, text: `${base}, but ${plural(lostCount, "part")} could not be checked at all.` };
  return { count: ranked.length, text: allComplete ? `${base}. That is not a proof of safety.` : `${base}.` };
}
