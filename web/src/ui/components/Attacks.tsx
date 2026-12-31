// What one skill can reach: a map of the reader's computer, on which each kind of attack plays out step by step.
import { type ReactNode, useEffect, useRef, useState } from "react";
import data from "../attacks.json";
import { calm, useSeen } from "../motion";

type Place = "skill" | "attacker" | "agent" | "programs" | "keys" | "memory";
export interface Attack {
  id: string;
  title: string;
  short: string;
  file: string;
  before: string;
  line: string;
  steps: [from: Place, to: Place, what: string][];
  /** The rule that finds it. A test in tests/test_site_samples.py scans every one. */
  caught: string;
}
// The file is ours. Its test checks every place name, which JSON cannot promise to TypeScript.
export const ATTACKS = data as unknown as readonly Attack[];

/** Drawn on 24 units, as lines, so all six look like one hand made them. */
const ICONS: Record<Place, ReactNode> = {
  skill: <path d="M6 3 H15 L19 7 V21 H6 Z M15 3 V7 H19 M9 12 H16 M9 16 H14" />,
  attacker: <path d="M3 12 C6 6.5 18 6.5 21 12 C18 17.5 6 17.5 3 12 Z M12 9.2 A2.8 2.8 0 1 0 12 14.8 A2.8 2.8 0 1 0 12 9.2" />,
  agent: <path d="M12 3 L14 10 L21 12 L14 14 L12 21 L10 14 L3 12 L10 10 Z" />,
  programs: <path d="M3 5 H21 V19 H3 Z M7 9.5 L10 12 L7 14.5 M12 15 H17" />,
  keys: <path d="M8 11.5 A3.5 3.5 0 1 0 8 18.5 A3.5 3.5 0 1 0 8 11.5 M10.6 12.6 L19 4 M15.5 7.5 L18.5 10.5" />,
  memory: <path d="M5 3 H19 V21 H5 Z M9 3 V21 M12 8 H16 M12 12 H16" />,
};

/** Middle of each place on the map, 340 units wide, so its words stay readable on a phone. */
export const PLACES: Record<Place, { x: number; y: number; name: string }> = {
  skill: { x: 78, y: 32, name: "The skill" },
  attacker: { x: 262, y: 32, name: "A stranger" },
  agent: { x: 78, y: 172, name: "Your agent" },
  programs: { x: 262, y: 172, name: "Programs" },
  memory: { x: 78, y: 300, name: "Its memory" },
  keys: { x: 262, y: 300, name: "Your keys" },
};
const [HALF_WIDTH, HALF_HEIGHT] = [68, 24];

type Point = { x: number; y: number };
/** Where a straight line from the middle of one box to another leaves the first, with a little air for the arrow. */
function edge(from: Point, to: Point, air: number): Point {
  const [dx, dy] = [to.x - from.x, to.y - from.y];
  const reach = Math.min(dx === 0 ? Infinity : (HALF_WIDTH + air) / Math.abs(dx), dy === 0 ? Infinity : (HALF_HEIGHT + air) / Math.abs(dy));
  return { x: from.x + dx * reach, y: from.y + dy * reach };
}

function Route({ steps, index }: { steps: Attack["steps"]; index: number }) {
  const [from, to] = steps[index]!;
  // A way back runs beside the way there.
  const shift = steps.some(([a, b], j) => j < index && a === to && b === from) ? 28 : 0;
  const a = edge(PLACES[from], PLACES[to], 3);
  const b = edge(PLACES[to], PLACES[from], 9);
  const turn = (Math.atan2(b.y - a.y, b.x - a.x) * 180) / Math.PI;
  return (
    <g className="reach-step" transform={`translate(${shift} 0)`}>
      <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} pathLength="1" />
      <path className="reach-tip" d="M-6 -5.5 L6 0 L-6 5.5 Z" transform={`translate(${b.x} ${b.y}) rotate(${turn})`} />
      <g className="reach-number">
        <circle cx={(a.x + b.x) / 2} cy={(a.y + b.y) / 2} r="11" />
        <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 + 4.5}>
          {index + 1}
        </text>
      </g>
    </g>
  );
}

function Map({ attack, done }: { attack: Attack; done: number }) {
  const reached = new Set(attack.steps.slice(0, done).flatMap(([from, to]) => [from, to]));
  return (
    <svg className="reach-map" viewBox="0 0 340 344" aria-hidden="true">
      <rect className="reach-home" x="1" y="102" width="338" height="241" />
      <text className="reach-home-name" x="170" y="123">
        Your computer
      </text>
      {(Object.keys(PLACES) as Place[]).map((id) => {
        const { x, y, name } = PLACES[id];
        return (
          <g key={id} className={`reach-place${reached.has(id) ? " is-reached" : ""}${id === "attacker" ? " is-enemy" : ""}`}>
            <rect x={x - HALF_WIDTH} y={y - HALF_HEIGHT} width={HALF_WIDTH * 2} height={HALF_HEIGHT * 2} />
            <g transform={`translate(${x - HALF_WIDTH + 11} ${y - 11}) scale(0.92)`}>{ICONS[id]}</g>
            <text x={x - HALF_WIDTH + 42} y={y + 5}>
              {name}
            </text>
          </g>
        );
      })}
      <g key={attack.id}>
        {attack.steps.slice(0, done).map((_, i) => (
          <Route key={i} steps={attack.steps} index={i} />
        ))}
      </g>
    </svg>
  );
}

const PACE = 1500;

export function Attacks() {
  const root = useRef<HTMLDivElement>(null);
  const seen = useSeen(root);
  const [chosen, setChosen] = useState(0);
  const [done, setDone] = useState(0);
  const [playing, setPlaying] = useState(true);
  const attack = ATTACKS[chosen]!;
  const last = attack.steps.length;

  useEffect(() => {
    if (!seen || !playing || done >= last) return;
    if (calm()) {
      setDone(last);
      return;
    }
    const timer = setTimeout(() => setDone(done + 1), done === 0 ? 450 : PACE);
    return () => clearTimeout(timer);
  }, [seen, playing, done, last]);

  const play = (index: number) => {
    setChosen(index);
    setDone(0);
    setPlaying(true);
  };

  return (
    <div className="reach" ref={root}>
      <div className="path-choice" role="group" aria-label="Kind of attack">
        {ATTACKS.map(({ id, title }, i) => (
          <button key={id} type="button" aria-pressed={i === chosen} onClick={() => play(i)}>
            {title}
          </button>
        ))}
      </div>
      <div className="reach-sheet">
        <Map attack={attack} done={done} />
        <div className="reach-story">
          <h3 className="reach-title">{attack.short}</h3>
          <p className="reach-file">{attack.file}</p>
          <pre className="reach-code" tabIndex={0} aria-label={`The harmful line in ${attack.file}`}>
            {attack.before}
            <mark>{attack.line}</mark>
          </pre>
          <ol className="reach-steps">
            {attack.steps.map(([, , what], i) => (
              <li key={what} data-done={i < done}>
                {what}
              </li>
            ))}
          </ol>
          <div className="reach-foot">
            <button
              type="button"
              className="button button-quiet button-small"
              onClick={() => (done >= last ? play(chosen) : setPlaying(!playing))}
            >
              {done >= last ? "Play again" : playing ? "Pause" : "Go on"}
            </button>
            <p>
              Caught by <code>{attack.caught}</code>
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
