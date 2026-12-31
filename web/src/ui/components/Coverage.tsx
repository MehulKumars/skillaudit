import type { Report } from "../../engine/types";
import { BROWSER_LIMITS, findingGaps, gaps, scannerNotedGaps, type Gap } from "../coverage";
import { plural } from "../format";
import { Name, Passage } from "./Text";
import { ShowMore } from "./ShowMore";
import { useLimit } from "./useLimit";

const STEP = 20;

function GapList({ gap }: { gap: Gap }) {
  const { limit, more } = useLimit(STEP);
  const shown = gap.items.slice(0, limit);
  return (
    <div className="gap">
      <h3>
        {gap.title}: {gap.items.length.toLocaleString("en")}
      </h3>
      <p>{gap.meaning}</p>
      <ul>
        {shown.map((item, i) => (
          <li key={i}>
            <Name text={item} />
          </li>
        ))}
      </ul>
      <ShowMore shown={shown.length} total={gap.items.length} step={STEP} noun="item" onMore={more} />
    </div>
  );
}

export function Coverage({ report, missed }: { report: Report; missed: readonly string[] }) {
  const missing = [...gaps(report), ...findingGaps(report)];
  return (
    <>
      {missing.length + missed.length === 0 ? (
        <p className="prose">
          Everything the browser handed over was read: {plural(report.coverage.files, "file")}, counting those inside archives.
        </p>
      ) : (
        <div className="gaps">
          {missed.length > 0 && (
            <div className="gap">
              <h3>Passed over</h3>
              <p>
                These were handed over, but the scanner did not check them.
                {scannerNotedGaps(report) ? "" : " Its own report does not say so."}
              </p>
              <ul>
                {missed.map((message, i) => (
                  <li key={i}>
                    <Passage text={message} />
                  </li>
                ))}
              </ul>
            </div>
          )}
          {missing.map((gap) => (
            <GapList key={gap.kind} gap={gap} />
          ))}
        </div>
      )}
      <details className="more limits">
        <summary>What no scan here can see: {report.coverage.limitations.length + BROWSER_LIMITS.length} limits</summary>
        <ul className="statements">
        {report.coverage.limitations.map((limitation, i) => (
          <li key={i}>
            <Passage text={limitation} />
          </li>
        ))}
        {BROWSER_LIMITS.map((limit) => (
          <li key={limit.title}>
            {limit.title}: {limit.text.charAt(0).toLowerCase() + limit.text.slice(1)}
          </li>
        ))}
      </ul>
      </details>
    </>
  );
}
