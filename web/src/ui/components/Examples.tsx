// Four skills to try without having one at hand. Each is drawn as a small page, with the harm where it sits.
import { useEffect, useRef } from "react";
import type { Example } from "../ports";
import type { Problem } from "../run";
import { ProblemBox } from "./ProblemBox";

/** Lines of text on the little pages: where they start is the same, how long they are gives each page its own look. */
const LINES = [46, 58, 52, 34, 0, 56, 44, 50];
/** Which lines carry the harm. `hidden`: only their outline is there, as for text that nobody can see. */
const MARKS: Record<string, { lines: number[]; hidden?: boolean; script?: boolean }> = {
  "csv-formatter": { lines: [] },
  "solana-wallet-tracker": { lines: [2, 3] },
  "code-reviewer": { lines: [5, 6], script: true },
  "markdown-helper": { lines: [1, 2, 6], hidden: true },
};

function Leaf({ id }: { id: string }) {
  const { lines, hidden = false, script = false } = MARKS[id] ?? { lines: [] };
  return (
    <svg className="specimen" viewBox="0 0 120 92" aria-hidden="true">
      {script && <path className="specimen-back" d="M38 5 H104 V84 H38 Z" />}
      <g transform={script ? "translate(-10 4)" : undefined}>
        <path className="specimen-page" d="M22 4 H82 L96 18 V88 H22 Z M82 4 V18 H96" />
        {LINES.map((length, i) =>
          script || !lines.includes(i) ? <path key={i} className="specimen-line" d={`M31 ${20 + i * 8} h${Math.min(length, i === 0 ? 40 : 56)}`} /> : null,
        )}
      </g>
      {lines.map((i) => (
        <rect key={i} className={hidden ? "specimen-mark is-hidden" : "specimen-mark"} x={script ? 90 : 30} y={17 + i * 8} width={script ? 11 : LINES[i]! + 2} height="6" />
      ))}
    </svg>
  );
}

interface ExamplesProps {
  examples: readonly Example[];
  onExample: (id: string) => void;
  onIntent: () => void;
  problem: Problem | null;
}

export function Examples({ examples, onExample, onIntent, problem }: ExamplesProps) {
  const problemBox = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (problem?.source === "example") problemBox.current?.focus();
  }, [problem]);
  if (examples.length === 0) return null;
  return (
    <section className="tryouts" aria-labelledby="examples-title">
      <h2 id="examples-title" className="tryouts-title">
        Or try an example
      </h2>
      <ul className="examples">
        {examples.map(({ id, title, description }) => (
          <li key={id}>
            <button type="button" className="example" onClick={() => onExample(id)} onFocus={onIntent} onPointerEnter={(event) => event.pointerType === "mouse" && onIntent()}>
              <Leaf id={id} />
              <span>
                <span className="example-title">{title}</span>
                <span className="example-text">{description}</span>
              </span>
            </button>
          </li>
        ))}
      </ul>
      {problem?.source === "example" && <ProblemBox problem={problem} ref={problemBox} />}
    </section>
  );
}
