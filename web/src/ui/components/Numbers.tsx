// How often the scanner is right. The visitor chooses which verdict is enough to stop a skill, and sees what that catches, what
// it stops by mistake, and what an alarm is then worth. Beside it: other scanners on the same skills.
import { useRef, useState } from "react";
import { type Verdict, VERDICTS } from "../../engine/types";
import { EVIDENCE, inHundred, type Side } from "../evidence";
import { useSeen } from "../motion";
import { type Level, range, SCOREBOARD, SCOREBOARD_SKILLS } from "../scoreboard";
import { verdictSeverity, verdictText } from "../verdicts";
import { OutsideLink, Swatch } from "./Marks";

const RESULTS = "https://github.com/MehulKumars/skillaudit/blob/main/benchmark/results/scoreboard-2027-01.md";
/** From the most severe on. CLEAN stops nothing, so it is no choice. */
const CHOICES = VERDICTS.filter((verdict) => verdict !== "CLEAN");

const share = ({ skills, verdicts }: Side, stop: Verdict): number =>
  VERDICTS.slice(0, VERDICTS.indexOf(stop) + 1).reduce((sum, verdict) => sum + verdicts[verdict], 0) / skills;

/** Of 100 alarms, how many are right when one skill in a hundred is malicious. */
export const rightAlarms = (caught: number, mistaken: number, malicious = 0.01): number =>
  (100 * caught * malicious) / (caught * malicious + mistaken * (1 - malicious));

function Hundred({ side, stop, seen, title }: { side: Side; stop: Verdict; seen: boolean; title: string }) {
  const counts = inHundred(side);
  const cells = VERDICTS.flatMap((each) => Array.from({ length: counts[each] }, () => each));
  const limit = seen ? VERDICTS.indexOf(stop) : -1;
  return (
    <figure className="hundred">
      <figcaption>
        <strong>{(100 * share(side, stop)).toFixed(1)}%</strong> {title}
      </figcaption>
      <svg viewBox="0 0 100 100" aria-hidden="true">
        {cells.map((each, i) => (
          <rect
            key={i}
            className={`tone-${verdictSeverity(each)}${VERDICTS.indexOf(each) <= limit ? "" : " is-let-through"}`}
            style={{ transitionDelay: `${i * 5}ms` }}
            x={(i % 10) * 10 + 1}
            y={Math.floor(i / 10) * 10 + 1}
            width="8"
            height="8"
          />
        ))}
      </svg>
    </figure>
  );
}

const [LEFT, RIGHT, TOP, BOTTOM] = [30, 352, 26, 268];
const x = (percent: number) => LEFT + (percent / 100) * (RIGHT - LEFT);
const y = (percent: number) => BOTTOM - (percent / 100) * (BOTTOM - TOP);

function Field({ level }: { level: Level }) {
  return (
    <svg className="field" viewBox="0 0 360 308" role="img" aria-labelledby="field-title">
      <title id="field-title">
        {SCOREBOARD.map(({ name, at }) => `${name}: ${Math.round(at[level].caught)} of 100 malicious skills caught, ${Math.round(at[level].alarms)} of 100 ordinary ones stopped by mistake`).join(". ")}
      </title>
      <rect className="field-good" x={LEFT} y={TOP} width={x(20) - LEFT} height={y(80) - TOP} />
      <text className="field-words" x={LEFT + 6} y={TOP + 17}>
        Best
      </text>
      <text className="field-words" x={LEFT} y={TOP - 10}>
        % caught
      </text>
      {[0, 50, 100].map((at) => (
        <g key={at}>
          <line className="field-line" x1={LEFT} x2={RIGHT} y1={y(at)} y2={y(at)} />
          <text className="field-tick" x={LEFT - 6} y={y(at) + 4} textAnchor="end">
            {at}
          </text>
          <text className="field-tick" x={x(at)} y={BOTTOM + 17} textAnchor={at === 0 ? "start" : at === 100 ? "end" : "middle"}>
            {at}
          </text>
        </g>
      ))}
      {SCOREBOARD.map(({ name, at }) => {
        const { caught, alarms, dx, dy, end } = at[level];
        const [low, high] = range(caught).map((value) => y(value) - y(caught));
        const [few, many] = range(alarms).map((value) => x(value) - x(alarms));
        return (
          <g key={name} className={name === "skillaudit" ? "field-dot is-ours" : "field-dot"} style={{ transform: `translate(${x(alarms)}px, ${y(caught)}px)` }}>
            <path className="field-range" d={`M0 ${low}V${high}M${few} 0H${many}`} />
            <rect x="-5" y="-5" width="10" height="10" />
            <text x={dx} y={dy} textAnchor={end ? "end" : "start"}>
              {name}
            </text>
          </g>
        );
      })}
      <text className="field-words" x={RIGHT} y={BOTTOM + 34} textAnchor="end">
        % stopped by mistake
      </text>
    </svg>
  );
}

export function Numbers() {
  const root = useRef<HTMLDivElement>(null);
  const seen = useSeen(root);
  const [stop, setStop] = useState<Verdict>("HIGH");
  const [level, setLevel] = useState<Level>("HIGH");
  const { ordinary, malicious } = EVIDENCE;
  const right = Math.round(rightAlarms(share(malicious, stop), share(ordinary, stop)));
  return (
    <div className="numbers" ref={root}>
      <div>
        <h3 className="numbers-title">What each verdict stops</h3>
        <div className="stop-at" role="group" aria-label="Stop a skill at">
          <span aria-hidden="true">Stop at</span>
          {CHOICES.map((verdict) => (
            <button key={verdict} type="button" aria-pressed={verdict === stop} onClick={() => setStop(verdict)}>
              <Swatch tone={verdictSeverity(verdict)} />
              {verdict}
            </button>
          ))}
        </div>
        <p className="stop-means">{verdictText(stop).headline}</p>
        <div className="hundreds">
          <Hundred side={malicious} stop={stop} seen={seen} title="of malicious skills stopped" />
          <Hundred side={ordinary} stop={stop} seen={seen} title="of ordinary skills stopped by mistake" />
        </div>
        <p className="hint">
          Measured with version 1.3.0 on {malicious.skills.toLocaleString("en")} malicious and {ordinary.skills} ordinary skills. If 1 skill in 100 is malicious, about {right} of 100 alarms at this level are right. An alarm is a reason to look, not proof.
        </p>
      </div>
      <div>
        <h3 className="numbers-title">Beside other scanners</h3>
        <div className="stop-at" role="group" aria-label="Compare the scanners at">
          <span aria-hidden="true">Stop at</span>
          {(["HIGH", "MEDIUM"] as const).map((each) => (
            <button key={each} type="button" aria-pressed={each === level} onClick={() => setLevel(each)}>
              <Swatch tone={verdictSeverity(each)} />
              {each}
            </button>
          ))}
        </div>
        <Field level={level} />
        <p className="hint">
          {level === "HIGH" ? "skillaudit has the fewest false alarms here. Only scanners that flag most ordinary skills catch more." : "Cisco’s scanner raises far fewer false alarms here."} {SCOREBOARD_SKILLS} skills of
          each kind, no AI model. The lines show the 95% range. <OutsideLink href={RESULTS}>Method and results</OutsideLink>
        </p>
      </div>
    </div>
  );
}
