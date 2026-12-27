import { memo } from "react";
import type { Finding } from "../../engine/types";
import { plural } from "../format";
import { capabilityLabel, categoryLabel, isWholeSkill, originLabel } from "../labels";
import { SeverityMark } from "./Marks";
import { References } from "./References";
import { Name, Passage } from "./Text";

/** One finding. Advice, kind and references open on request; everything else is in plain view. */
export const FindingItem = memo(function FindingItem({ finding }: { finding: Finding }) {
  const origin = originLabel(finding.origin);
  return (
    <li className="finding">
      <SeverityMark severity={finding.severity} />
      <div className="finding-body">
        <h4 className="finding-title">
          <Name text={finding.title} />
        </h4>
        <p className="where">
          {isWholeSkill(finding.path) ? "The whole skill" : <Name text={finding.path} />}
          {finding.line > 0 && <span>:{finding.line}</span>}
          {origin !== "" && (
            <>
              , <Name text={origin} />
            </>
          )}
        </p>
        {finding.message !== "" && (
          <p className="message">
            <Passage text={finding.message} />
          </p>
        )}
        {finding.snippet !== "" && (
          <div className="snippet">
            {finding.line > 0 && (
              <span className="snippet-line" aria-hidden="true">
                {finding.line}
              </span>
            )}
            <code>
              <Passage text={finding.snippet} />
            </code>
          </div>
        )}
        {finding.evidence.length > 0 && (
          <ul className="evidence" aria-label="Evidence">
            {finding.evidence.map((line, i) => (
              <li key={i}>
                <Passage text={line} />
              </li>
            ))}
          </ul>
        )}
        <p className="finding-meta">
          <span>
            <Name text={finding.rule_id} />
          </span>
          <span>{finding.confidence} confidence</span>
          {finding.occurrences > 1 && <span>found {plural(finding.occurrences, "time")}</span>}
        </p>
        <details className="more">
          <summary>
            More about this finding
          </summary>
          <dl>
            {finding.remediation !== "" && (
              <div>
                <dt>What to do</dt>
                <dd>
                  <Passage text={finding.remediation} />
                </dd>
              </div>
            )}
            <div>
              <dt>Kind</dt>
              <dd>
                <Name text={categoryLabel(finding.category)} />
              </dd>
            </div>
            {finding.capabilities.length > 0 && (
              <div>
                <dt>Lets the skill</dt>
                <dd className="run-on">
                  {finding.capabilities.map((capability) => (
                    <span key={capability}>
                      <Name text={capabilityLabel(capability)} />
                    </span>
                  ))}
                </dd>
              </div>
            )}
            {finding.references.length > 0 && (
              <div>
                <dt>References</dt>
                <dd className="run-on">
                  <References references={finding.references} />
                </dd>
              </div>
            )}
          </dl>
        </details>
      </div>
    </li>
  );
});
