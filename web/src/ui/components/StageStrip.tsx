import type { Finding } from "../../engine/types";
import { STAGES, stageSeverities } from "../attackPath";
import { useMemo } from "react";

/** The six stages of an attack in one line of small squares: a skill's outline, to compare in a table. */
export function StageStrip({ findings }: { findings: readonly Finding[] }) {
  const worst = useMemo(() => stageSeverities(findings), [findings]);
  const found = STAGES.filter((_, stage) => worst[stage]).map(({ name }) => name.toLowerCase());
  return (
    <span className="strip">
      {worst.map((severity, stage) => (
        <span key={stage} className={severity ? `strip-stage tone-${severity}` : "strip-stage strip-empty"} title={STAGES[stage]!.name} aria-hidden="true" />
      ))}
      <span className="visually-hidden">{found.length > 0 ? found.join(", ") : "none"}</span>
    </span>
  );
}
