// The attack as a map: one line per file, one column per stage, a square where something was found,
// and a stroke through the squares that belong to one chain.
import { useMemo, useState } from "react";
import type { Finding } from "../../engine/types";
import { STAGES, attackMap, type AttackMap, type Route, type Row, type Station } from "../attackPath";
import { plural } from "../format";
import { SEVERITY_LABEL } from "../labels";
import { Swatch } from "./Marks";
import { Name } from "./Text";

const ALL = -1;
/** The drawing's own units. A row is ROW high in both the stylesheet (4.25rem) and here. */
const ROW = 68;
const CENTRE = 45;
const COLUMN = 100;

const place = ({ row, stage }: { row: number; stage: number }) => ({ x: (stage + 0.5) * COLUMN, y: row * ROW + CENTRE });

/** One stroke through a chain's stops: straight along a file, a soft bend from one file to another. */
function strokeOf({ start, stops }: Route): string {
  const [first, ...rest] = (start ? [start, ...stops] : stops).map(place);
  let at = first!;
  let path = `M${at.x} ${at.y}`;
  for (const to of rest) {
    const bend = (to.x - at.x) / 2;
    path += bend === 0 ? `V${to.y}` : `C${at.x + bend} ${at.y} ${to.x - bend} ${to.y} ${to.x} ${to.y}`;
    at = to;
  }
  return path;
}

const fileName = (row: Row) => (row.path === "" ? "The whole skill" : row.path);
const titlesOf = ({ findings }: Station) => [...new Set(findings.map(({ title }) => title))];

function Reading({ map, at, route }: { map: AttackMap; at: { row: number; stage: number } | null; route: Route | undefined }) {
  const row = at && map.rows[at.row];
  const station = row && row.stations[at.stage];
  if (!station) {
    return route ? (
      <>Follow the line from left to right: these findings belong together. Choose a square to read what is there.</>
    ) : (
      <>Each square is what was found in one file, for one stage of an attack. Choose one to read what is there.</>
    );
  }
  const titles = titlesOf(station);
  return (
    <>
      <strong>{STAGES[at.stage]!.name}</strong>, in <Name text={fileName(row)} max={90} />: <Name text={titles.slice(0, 3).join("; ")} max={300} />
      {titles.length > 3 && `; and ${titles.length - 3} more`}
    </>
  );
}

export function AttackPath({ findings, onShowFile }: { findings: readonly Finding[]; onShowFile: (path: string) => void }) {
  const map = useMemo(() => attackMap(findings), [findings]);
  const [chosen, setChosen] = useState(map.routes.length > 0 ? 0 : ALL);
  const [at, setAt] = useState<{ row: number; stage: number } | null>(null);
  const route = map.routes[chosen];
  const onRoute = (row: number, stage: number) => !route || route.stops.some((stop) => stop.row === row && stop.stage === stage);

  return (
    <figure className="path">
      {map.routes.length > 0 && (
        <div className="path-choice" role="group" aria-label="What to draw">
          {map.routes.map(({ title, severity }, i) => (
            <button key={i} type="button" aria-pressed={chosen === i} onClick={() => setChosen(i)}>
              <Swatch tone={severity} />
              <Name text={title} max={90} />
            </button>
          ))}
          <button type="button" aria-pressed={chosen === ALL} onClick={() => setChosen(ALL)}>
            Everything that was found
          </button>
        </div>
      )}

      <div className="path-map">
        <ol className="path-stages">
          {STAGES.map(({ name, meaning }) => (
            <li key={name}>
              <span className="path-stage">{name}</span>
              <span className="path-meaning">{meaning}</span>
            </li>
          ))}
        </ol>
        <div className="path-field">
          <ol>
            {map.rows.map((row, r) => (
              <li key={row.path} className="path-row">
                <p className="path-file">
                  <Name text={fileName(row)} max={70} />
                </p>
                <div className="path-line">
                  {row.stations.map((station, stage) => (
                    <div key={stage} className="path-cell">
                      {station ? (
                        <button
                          type="button"
                          className={`station tone-${station.severity}${onRoute(r, stage) ? "" : " station-aside"}`}
                          data-size={Math.min(4, station.findings.length)}
                          aria-label={`${STAGES[stage]!.name}, in ${fileName(row)}: ${plural(station.findings.length, "finding")}, ${SEVERITY_LABEL[station.severity].toLowerCase()} at worst. Show them.`}
                          onClick={() => onShowFile(station.findings[0]!.path)}
                          onPointerEnter={() => setAt({ row: r, stage })}
                          onPointerLeave={() => setAt(null)}
                          onFocus={() => setAt({ row: r, stage })}
                          onBlur={() => setAt(null)}
                        >
                          <span />
                        </button>
                      ) : (
                        route?.start?.row === r && route.start.stage === stage && <span className="station-start" title="Tells the agent to run the script below" />
                      )}
                    </div>
                  ))}
                </div>
              </li>
            ))}
          </ol>
          {route && (
            <svg key={chosen} className="path-stroke" viewBox={`0 0 ${STAGES.length * COLUMN} ${map.rows.length * ROW}`} preserveAspectRatio="none" aria-hidden="true">
              <path d={strokeOf(route)} vectorEffect="non-scaling-stroke" />
            </svg>
          )}
        </div>
      </div>

      <figcaption className="reading">
        <Reading map={map} at={at} route={route} />
      </figcaption>
      {map.moreFiles > 0 && <p className="hint">{plural(map.moreFiles, "more file")} with findings: see Files below.</p>}
    </figure>
  );
}
