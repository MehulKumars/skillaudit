// What one skill can reach: a map of the reader's computer, and the way each kind of attack takes through it.
import { useState } from "react";
import data from "../attacks.json";

type Place = "skill" | "attacker" | "agent" | "programs" | "keys" | "memory";
export interface Attack {
  id: string;
  title: string;
  short: string;
  file: string;
  before: string;
  line: string;
  steps: [from: Place, to: Place, what: string][];
  tell: string;
  caught: string;
}
// The file is ours. Its test checks every place name, which JSON cannot promise to TypeScript.
export const ATTACKS = data as unknown as readonly Attack[];

/** Middle of each place on the map, 340 units wide, so its words stay readable on a phone. */
export const PLACES: Record<Place, { x: number; y: number; name: string; what: string }> = {
  skill: { x: 78, y: 40, name: "The skill", what: "from a stranger" },
  attacker: { x: 262, y: 40, name: "The attacker", what: "somewhere else" },
  agent: { x: 78, y: 190, name: "Your agent", what: "obeys the skill" },
  programs: { x: 262, y: 190, name: "Programs", what: "run as you" },
  memory: { x: 78, y: 330, name: "Its memory", what: "read at every start" },
  keys: { x: 262, y: 330, name: "Your keys", what: "and your files" },
};
const [HALF_WIDTH, HALF_HEIGHT] = [69, 27];

/** Where a straight line from the middle of one box to another leaves the first, with a little air for the arrow. */
function edge(from: { x: number; y: number }, to: { x: number; y: number }, air: number): [number, number] {
  const [dx, dy] = [to.x - from.x, to.y - from.y];
  const reach = Math.min(dx === 0 ? Infinity : (HALF_WIDTH + air) / Math.abs(dx), dy === 0 ? Infinity : (HALF_HEIGHT + air) / Math.abs(dy));
  return [from.x + dx * reach, from.y + dy * reach];
}

function Map({ attack }: { attack: Attack }) {
  const used = new Set(attack.steps.flatMap(([from, to]) => [from, to]));
  return (
    <svg className="reach-map" viewBox="0 0 340 384" aria-hidden="true">
      <defs>
        <marker id="reach-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
          <path d="M0 0 L10 5 L0 10 z" />
        </marker>
      </defs>
      <rect className="reach-home" x="1" y="108" width="338" height="275" />
      <text className="reach-home-name" x="170" y="130">
        Your computer
      </text>
      {(Object.keys(PLACES) as Place[]).map((id) => {
        const { x, y, name, what } = PLACES[id];
        return (
          <g key={id} className={`reach-place${used.has(id) ? " is-used" : ""}${id === "attacker" ? " is-enemy" : ""}`}>
            <rect x={x - HALF_WIDTH} y={y - HALF_HEIGHT} width={HALF_WIDTH * 2} height={HALF_HEIGHT * 2} />
            <text className="reach-name" x={x} y={y - 2}>
              {name}
            </text>
            <text className="reach-what" x={x} y={y + 15}>
              {what}
            </text>
          </g>
        );
      })}
      <g key={attack.id}>
        {attack.steps.map(([from, to], i) => {
          const back = attack.steps.some(([a, b], j) => j < i && a === to && b === from);
          const [x1, y1] = edge(PLACES[from], PLACES[to], 3);
          const [x2, y2] = edge(PLACES[to], PLACES[from], 5);
          const shift = back ? 26 : 0;
          const [cx, cy] = [(x1 + x2) / 2 + shift, (y1 + y2) / 2];
          return (
            <g key={i} className="reach-step" style={{ animationDelay: `${i * 0.35}s` }}>
              <line x1={x1 + shift} y1={y1} x2={x2 + shift} y2={y2} markerEnd="url(#reach-arrow)" />
              <circle cx={cx} cy={cy} r="11" />
              <text x={cx} y={cy + 4.5}>
                {i + 1}
              </text>
            </g>
          );
        })}
      </g>
    </svg>
  );
}

export function Attacks() {
  const [chosen, setChosen] = useState(ATTACKS[0]!.id);
  const attack = ATTACKS.find(({ id }) => id === chosen) ?? ATTACKS[0]!;
  return (
    <div className="reach">
      <p className="prose">
        A skill acts with your rights. These are the five ways that turn up in real malicious skills, each with the line that does it.
      </p>
      <div className="path-choice reach-choice" role="group" aria-label="Kind of attack">
        {ATTACKS.map(({ id, title }) => (
          <button key={id} type="button" aria-pressed={id === attack.id} onClick={() => setChosen(id)}>
            {title}
          </button>
        ))}
      </div>
      <div className="reach-sheet">
        <Map attack={attack} />
        <div className="reach-story">
          <h3 className="reach-title">{attack.short}</h3>
          <p className="reach-file">{attack.file}</p>
          <pre className="reach-code" tabIndex={0} aria-label={`The harmful line in ${attack.file}`}>
            {attack.before}
            <mark>{attack.line}</mark>
          </pre>
          <ol className="reach-steps">
            {attack.steps.map(([from, , what]) => (
              <li key={from + what}>{what}</li>
            ))}
          </ol>
          <p className="reach-tell">
            <strong>What gives it away.</strong> {attack.tell} <code>{attack.caught}</code>
          </p>
        </div>
      </div>
    </div>
  );
}
