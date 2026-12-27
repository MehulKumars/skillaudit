import { findingGaps, gaps, type Failure } from "../coverage";
import type { Report } from "../../engine/types";
import { plural } from "../format";
import { unitTitle } from "../labels";
import { goTo } from "./Section";
import { Name, Passage } from "./Text";

/** Units the scanner could not finish. Shown with every result, because they have no verdict. */
export function LostUnits({ units }: { units: readonly Failure[] }) {
  if (units.length === 0) return null;
  return (
    <div className="warning">
      <p className="warning-title">
        {plural(units.length, "part")} of this scan failed. {units.length === 1 ? "It has" : "They have"} no verdict:
        treat {units.length === 1 ? "it" : "them"} as not checked.
      </p>
      <ul>
        {units.map((unit, i) => (
          <li key={i}>
            <strong>
              <Name text={unitTitle({ unit_name: unit.unit })} />
            </strong>
            : <Passage text={unit.message} />
          </li>
        ))}
      </ul>
    </div>
  );
}

const NAMED = 3;

/** Stands between a verdict and its explanation when the verdict does not cover the whole skill. */
export function PartlyChecked({ report }: { report: Report }) {
  const missed = report.missed ?? [];
  const missing = [...gaps(report), ...findingGaps(report)];
  if (missed.length + missing.length === 0) return null;
  return (
    <div className="warning">
      <p className="warning-title">This verdict covers only part of the skill.</p>
      <ul>
        {missed.map((message, i) => (
          <li key={i}>
            <Passage text={message} />
          </li>
        ))}
        {missing.map((gap) => (
          <li key={gap.kind}>
            {gap.title}:{" "}
            {gap.items.slice(0, NAMED).map((item, i) => (
              <span key={i}>
                {i > 0 && ", "}
                <Name text={item} max={160} />
              </span>
            ))}
            {gap.items.length > NAMED && `, and ${(gap.items.length - NAMED).toLocaleString("en")} more`}
          </li>
        ))}
      </ul>
      <button type="button" className="text-button" onClick={() => goTo("coverage")}>
        See everything that was not checked
      </button>
    </div>
  );
}
