// How often the scanner is right, with the misses, and beside other scanners.
import { VERDICTS } from "../../engine/types";
import { EVIDENCE, inHundred, type Side } from "../evidence";
import { SCOREBOARD, SCOREBOARD_SKILLS } from "../scoreboard";
import { verdictSeverity } from "../verdicts";
import { OutsideLink, VerdictMark } from "./Marks";

const RESULTS = "https://github.com/MehulKumars/skillaudit/blob/main/benchmark/results/scoreboard-2026-12.md";

function Hundred({ side, title }: { side: Side; title: string }) {
  const counts = inHundred(side);
  const stopped = counts.CRITICAL + counts.HIGH;
  const cells = VERDICTS.flatMap((each) => Array.from({ length: counts[each] }, () => each));
  return (
    <figure className="hundred">
      <svg viewBox="0 0 100 100" aria-hidden="true">
        {cells.map((each, i) => (
          <rect key={i} className={`tone-${verdictSeverity(each)}`} x={(i % 10) * 10 + 1} y={Math.floor(i / 10) * 10 + 1} width="8" height="8" />
        ))}
      </svg>
      <figcaption>
        <strong>{stopped} of 100</strong> {title}
      </figcaption>
    </figure>
  );
}

const [LEFT, RIGHT, TOP, BOTTOM] = [36, 352, 30, 270];
const x = (percent: number) => LEFT + (percent / 100) * (RIGHT - LEFT);
const y = (percent: number) => BOTTOM - (percent / 100) * (BOTTOM - TOP);

function Field() {
  return (
    <svg className="field" viewBox="0 0 360 312" role="img" aria-labelledby="field-title">
      <title id="field-title">
        {SCOREBOARD.map(({ name, caught, alarms }) => `${name}: catches ${Math.round(caught)}, false alarms ${Math.round(alarms)} of 100`).join(". ")}
      </title>
      <text className="field-words" x={LEFT} y={TOP - 12}>
        malicious skills caught, of 100
      </text>
      <rect className="field-good" x={LEFT} y={TOP} width={x(20) - LEFT} height={y(80) - TOP} />
      <text className="field-words" x={LEFT + 6} y={TOP + 17}>
        Best
      </text>
      {[0, 50, 100].map((at) => (
        <g key={at}>
          <line className="field-line" x1={LEFT} x2={RIGHT} y1={y(at)} y2={y(at)} />
          <text className="field-tick" x={LEFT - 8} y={y(at) + 4} textAnchor="end">
            {at}
          </text>
          <text className="field-tick" x={x(at)} y={BOTTOM + 18} textAnchor={at === 0 ? "start" : at === 100 ? "end" : "middle"}>
            {at}
          </text>
        </g>
      ))}
      {SCOREBOARD.map(({ name, caught, alarms, label }) => (
        <g key={name} className={name === "skillaudit" ? "field-dot is-ours" : "field-dot"}>
          <rect x={x(alarms) - 6} y={y(caught) - 6} width="12" height="12" />
          <text x={x(alarms) + label.dx} y={y(caught) + label.dy} textAnchor={label.end ? "end" : "start"}>
            {name}
          </text>
        </g>
      ))}
      <text className="field-words" x={RIGHT} y={BOTTOM + 38} textAnchor="end">
        ordinary skills stopped by mistake, of 100
      </text>
    </svg>
  );
}

export function Numbers() {
  const { ordinary, malicious } = EVIDENCE;
  return (
    <>
      <p className="prose">
        No scanner catches everything. This one was tried on {malicious.skills.toLocaleString("en")} known malicious and{" "}
        {ordinary.skills.toLocaleString("en")} ordinary skills that were not used to write its rules. One square is one skill in a hundred.
      </p>
      <div className="hundreds">
        <Hundred side={malicious} title="malicious skills are stopped: HIGH or CRITICAL" />
        <Hundred side={ordinary} title="ordinary skills are stopped by mistake" />
      </div>
      <p className="hundreds-key">
        {VERDICTS.map((verdict) => (
          <VerdictMark key={verdict} verdict={verdict} />
        ))}
      </p>
      <h3 className="subheading">Beside other scanners</h3>
      <p className="prose">
        Up is good, and so is left: a scanner that stops everything catches everything, and nobody
        keeps it switched on.
      </p>
      <Field />
      <p className="hint">
        {SCOREBOARD_SKILLS} skills of each kind, all scanners offline and without an AI model, December 2026. With so few skills, points that
        are close to each other are level. <OutsideLink href={RESULTS}>All results and settings</OutsideLink>
      </p>
    </>
  );
}
