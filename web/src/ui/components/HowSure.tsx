// The honest part: how often a verdict like this one, and each rule behind it, turned up in ordinary
// skills and in malicious ones. A finding that ordinary skills have too can well be a false alarm.
import { useMemo } from "react";
import { VERDICTS, type Finding, type Verdict } from "../../engine/types";
import { EVIDENCE, inHundred, onScale, weighAll, type Side, type Weighed, type Weight } from "../evidence";
import { verdictSeverity } from "../verdicts";
import { OutsideLink, Swatch } from "./Marks";
import { ShowMore } from "./ShowMore";
import { Name } from "./Text";
import { useLimit } from "./useLimit";

const STEP = 8;
const DATASET = "https://github.com/protectskills/MaliciousSkillBench";
const WEIGHTS: Record<Weight, string> = {
  strong: "Strong sign",
  some: "Some weight",
  weak: "Weak on its own, can be a false alarm",
  unknown: "Not enough to go on",
};
const TICKS: readonly [number, string][] = [[0, "never"], [1 / 3, "1%"], [2 / 3, "10%"], [1, "all"]];

function Hundred({ side, title, verdict }: { side: Side; title: string; verdict: Verdict }) {
  const counts = inHundred(side);
  const cells = VERDICTS.flatMap((each) => Array.from({ length: counts[each] }, () => each));
  return (
    <figure className="hundred">
      <svg viewBox="0 0 100 100" aria-hidden="true">
        {cells.map((each, i) => (
          <rect
            key={i}
            className={`tone-${verdictSeverity(each)}${each === verdict ? "" : " hundred-other"}`}
            x={(i % 10) * 10 + 1}
            y={Math.floor(i / 10) * 10 + 1}
            width="8"
            height="8"
          />
        ))}
      </svg>
      <figcaption>
        <strong>{counts[verdict]} of 100</strong> {title}
      </figcaption>
    </figure>
  );
}

const percent = (share: number): string => (share === 0 ? "none" : share < 0.01 ? `${(share * 100).toFixed(1)}%` : `${Math.round(share * 100)}%`);

function Rule({ weighed: { finding, ordinary, malicious, weight } }: { weighed: Weighed }) {
  const [from, to] = [onScale(ordinary), onScale(malicious)];
  return (
    <li className="weighed" data-weight={weight}>
      <p className="weighed-title">
        <Swatch tone={finding.severity} /> <Name text={finding.title} max={120} />
      </p>
      <div className="weighed-line" aria-hidden="true">
        <span className="weighed-span" style={{ left: `${Math.min(from, to) * 100}%`, right: `${(1 - Math.max(from, to)) * 100}%` }} />
        <span className="weighed-ordinary" style={{ left: `${from * 100}%` }} />
        <span className="weighed-malicious" style={{ left: `${to * 100}%` }} />
      </div>
      <p className="weighed-words">
        <strong>{WEIGHTS[weight]}.</strong> Ordinary skills: {percent(ordinary)}. Malicious: {percent(malicious)}.
      </p>
    </li>
  );
}

export function HowSure({ findings, verdict }: { findings: readonly Finding[]; verdict: Verdict }) {
  const rules = useMemo(() => weighAll(findings), [findings]);
  const { limit, more } = useLimit(STEP);
  const shown = rules.slice(0, limit);
  const { ordinary, malicious } = EVIDENCE;
  return (
    <>
      <p className="prose">
        No scanner is always right. This is how often skillaudit gave this verdict when it was tried on{" "}
        {ordinary.skills.toLocaleString("en")} ordinary public skills and {malicious.skills.toLocaleString("en")} known malicious ones
        from <OutsideLink href={DATASET}>MaliciousSkillBench</OutsideLink>. None of them was read to write a rule. One check was improved for a kind of malware that is also among them.
      </p>
      <div className="hundreds">
        <Hundred side={ordinary} title="ordinary skills got this verdict" verdict={verdict} />
        <Hundred side={malicious} title="malicious skills got this verdict" verdict={verdict} />
      </div>
      {shown.length > 0 && (
        <>
          <h3 className="subheading">Which findings carry weight</h3>
          <p className="prose">
            <span className="key-ordinary" aria-hidden="true" /> found in ordinary skills, <span className="key-malicious" aria-hidden="true" /> in
            malicious ones. The further the solid square is to the right of the hollow one, the more the finding says.
          </p>
          <p className="prose">
            <strong>These are odds, not proof.</strong> A weak sign can still be a real attack, and a strong one a false alarm: read the line it points at.
          </p>
          <div className="scale" aria-hidden="true">
            {TICKS.map(([at, label]) => (
              <span key={label} style={{ left: `${at * 100}%` }}>
                {label}
              </span>
            ))}
          </div>
          <ul>
            {shown.map((weighed) => (
              <Rule key={weighed.ruleId} weighed={weighed} />
            ))}
          </ul>
          <ShowMore shown={shown.length} total={rules.length} step={STEP} noun="rule" onMore={more} />
        </>
      )}
    </>
  );
}
