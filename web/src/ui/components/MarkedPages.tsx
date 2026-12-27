// Every file with a finding, drawn as a small page, so that it shows at a glance where to look:
// one line in the middle, a whole file, or something far below the text.
import { useId, useMemo } from "react";
import type { Finding, Page } from "../../engine/types";
import { plural } from "../format";
import { STROKES, markedPages, type DrawnPage } from "../pages";
import { ShowMore } from "./ShowMore";
import { Name } from "./Text";
import { useLimit } from "./useLimit";

const STEP = 6;
const PITCH = 1.8;
const MARGIN = 9;
const WIDTH = 100;
const HEIGHT = 2 * MARGIN + STROKES * PITCH;
const top = (stroke: number) => MARGIN + stroke * PITCH;

function Drawing({ page }: { page: DrawnPage }) {
  const hatch = useId();
  const inner = WIDTH - 2 * MARGIN;
  const text = page.strokes.map((width, i) => (width ? `M${MARGIN} ${(top(i) + PITCH / 2).toFixed(1)}h${(width * inner).toFixed(1)}` : "")).join("");
  const unread = page.strokes.indexOf(null);
  return (
    <svg className="leaf" viewBox={`0 0 ${WIDTH} ${HEIGHT}`} aria-hidden="true">
      {unread >= 0 && (
        <>
          <pattern id={hatch} width="3" height="3" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <path className="page-hatch" d="M0 0v3" />
          </pattern>
          <rect x={MARGIN} y={top(unread)} width={inner} height={(page.strokes.length - unread) * PITCH} fill={`url(#${hatch})`} />
        </>
      )}
      <path className="page-text" d={text} />
      {page.marks.map(({ stroke, severity }) => (
        <g key={stroke} className={`tone-${severity}`}>
          <rect className="page-mark" x="0" y={top(stroke) - 0.5} width={WIDTH} height={PITCH + 1} />
          {!!page.strokes[stroke] && <path className="page-marked-text" d={`M${MARGIN} ${top(stroke) + PITCH / 2}h${page.strokes[stroke]! * inner}`} />}
        </g>
      ))}
    </svg>
  );
}

const linesOf = (page: DrawnPage): string => {
  const lines = page.marks.flatMap((mark) => mark.lines);
  const shown = lines.slice(0, 4).map((line) => line.toLocaleString("en")).join(", ");
  return `${lines.length === 1 ? "line" : "lines"} ${shown}${lines.length > 4 ? `, and ${lines.length - 4} more` : ""}`;
};

export function MarkedPages({ pages, findings, onShowFile }: { pages: readonly Page[]; findings: readonly Finding[]; onShowFile: (path: string) => void }) {
  const drawn = useMemo(() => markedPages(pages, findings), [pages, findings]);
  const { limit, more } = useLimit(STEP);
  const shown = drawn.slice(0, limit);
  const cut = shown.some(({ strokes }) => strokes.includes(null));
  return (
    <>
      <p className="prose">
        Each page is one file, from its first line to its last. A bar marks a line with a finding.
        {cut && " The hatched part was scanned too, but skillaudit keeps only the start of a long file, so there is nothing to draw."}
      </p>
      <ul className="pages">
        {shown.map((page) => (
          <li key={page.path}>
            <button type="button" className="page-button" onClick={() => onShowFile(page.path)}>
              <Drawing page={page} />
              <span className="page-name">
                <Name text={page.path} max={90} />
              </span>
              <span className="page-facts">
                {plural(page.total, "line")}; marked: {linesOf(page)}
              </span>
            </button>
          </li>
        ))}
      </ul>
      <ShowMore shown={shown.length} total={drawn.length} step={STEP} noun="page" onMore={more} />
    </>
  );
}
