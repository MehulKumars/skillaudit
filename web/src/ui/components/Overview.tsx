import { useMemo, type RefObject } from "react";
import { SEVERITIES, type ScanOutcome } from "../../engine/types";
import { STAGES } from "../attackPath";
import { plural, seconds } from "../format";
import { isOutsideUnit, SEVERITY_LABEL, unitTitle } from "../labels";
import { countVerdicts, headline, rankReports } from "../overview";
import { isReassuring, verdictSeverity } from "../verdicts";
import { LostUnits } from "./Warnings";
import { VerdictMark } from "./Marks";
import { StageStrip } from "./StageStrip";
import { Name } from "./Text";
import { ShowMore } from "./ShowMore";
import { useLimit } from "./useLimit";

const STEP = 100;

interface OverviewProps {
  outcome: ScanOutcome;
  headingRef: RefObject<HTMLHeadingElement | null>;
  onOpen: (index: number) => void;
}

/** Several skills in one scan: one row each, worst first, each opening its own report. */
export function Overview({ outcome, headingRef, onOpen }: OverviewProps) {
  const { reports } = outcome;
  const { limit, more } = useLimit(STEP);
  const ranked = useMemo(() => rankReports(reports), [reports]);
  const verdicts = countVerdicts(ranked);
  const files = reports.reduce((sum, report) => sum + report.coverage.files, 0);
  const incomplete = ranked.filter(({ complete }) => !complete).length;
  const lost = outcome.failures;
  const total = reports.length + lost.length;
  const { count, text } = headline(ranked, lost.length);
  const shown = ranked.slice(0, limit);

  return (
    <article className="report">
      <header className="report-head">
        <h1 ref={headingRef} tabIndex={-1} className="figure">
          <span className="figure-number">
            {count} <span className="figure-of">of</span> {total}
          </span>{" "}
          <span className="figure-text">{text}</span>
        </h1>
        <div className="risk-rule verdict-rule" aria-hidden="true">
          {verdicts.map(({ verdict, complete, count: n }) => (
            <span
              key={`${verdict}-${complete}`}
              className={complete || !isReassuring(verdict) ? `tone-${verdictSeverity(verdict)}` : "tone-unknown"}
              style={{ flexGrow: n }}
            />
          ))}
        </div>
        <p className="summary">
          {verdicts.map(({ verdict, complete, count: n }) => (
            <span key={`${verdict}-${complete}`}>
              <b>{n}</b> {verdict.toLowerCase()}
              {!complete && isReassuring(verdict) && " in part"}
            </span>
          ))}
          <span>
            <b>{files.toLocaleString("en")}</b> {files === 1 ? "file" : "files"}
          </span>
          <span>
            <b>{seconds(outcome.scanMs)}</b> scan
          </span>
        </p>
        <LostUnits units={lost} />
        {incomplete > 0 && (
          <div className="warning">
            <p className="warning-title">
              {plural(incomplete, "verdict covers", "verdicts cover")} only part of a skill.{" "}
              {incomplete === 1 ? "It is" : "They are"} marked below.
            </p>
          </div>
        )}
      </header>

      <div className="table-box ledger-box">
        <table className="table ledger">
          <caption className="visually-hidden">One row per skill, highest risk first. Open a name for its report.</caption>
          <thead>
            <tr>
              <th scope="col">Skill</th>
              <th scope="col">Verdict</th>
              <th scope="col">Stages</th>
              <th scope="col" className="number">Risk</th>
              {SEVERITIES.map((severity) => (
                <th key={severity} scope="col" className="number wide-only">
                  {SEVERITY_LABEL[severity]}
                </th>
              ))}
              <th scope="col" className="number wide-only">Files</th>
            </tr>
          </thead>
          <tbody>
            {shown.map(({ report, index, complete }) => {
              const counts = report.stats.by_severity;
              const present = SEVERITIES.filter((severity) => counts[severity] > 0);
              return (
                <tr key={index}>
                  <th scope="row">
                    <button type="button" className="ledger-open" data-report={index} onClick={() => onOpen(index)}>
                      <Name text={unitTitle(report)} max={120} />
                    </button>
                    {isOutsideUnit(report) && <span className="ledger-note">not part of a skill folder</span>}
                    {!complete && <span className="flag flag-unread">only partly checked</span>}
                    <span className="ledger-note narrow-only">
                      {present.length > 0
                        ? present.map((severity) => `${counts[severity]} ${severity}`).join(", ")
                        : "no findings"}
                    </span>
                  </th>
                  <td>
                    <VerdictMark verdict={report.verdict} complete={complete} />
                  </td>
                  <td>
                    <StageStrip findings={report.findings} />
                  </td>
                  <td className="number risk">
                    <span className="bar" aria-hidden="true">
                      <span
                        className={`tone-${verdictSeverity(report.verdict)}`}
                        style={{ transform: `scaleX(${Math.max(0, Math.min(100, report.risk_score)) / 100})` }}
                      />
                    </span>
                    <span className="risk-number">{report.risk_score}</span>
                  </td>
                  {SEVERITIES.map((severity) => (
                    <td key={severity} className={counts[severity] > 0 ? "number wide-only" : "number wide-only zero"}>
                      {counts[severity]}
                    </td>
                  ))}
                  <td className="number wide-only">{report.coverage.files}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <p className="hint strip-key">
          Stages, from left to right: {STAGES.map(({ name }) => name.toLowerCase()).join(", ")}. A filled square means something was found there.
        </p>
        <ShowMore shown={shown.length} total={ranked.length} step={STEP} noun="report" onMore={more} />
      </div>
    </article>
  );
}
