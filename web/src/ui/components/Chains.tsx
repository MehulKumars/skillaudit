// Attack chains: findings that skillaudit joined into one story. They carry the most signal, so
// they come before everything else.
import { useMemo } from "react";
import type { Finding } from "../../engine/types";
import { parseEvidence } from "../findings";
import { isWholeSkill } from "../labels";
import { SeverityMark, Swatch } from "./Marks";
import { References } from "./References";
import { Name, Passage } from "./Text";
import { ShowMore } from "./ShowMore";
import { useLimit } from "./useLimit";

const STEP = 20;

/** What each rule found, in words, for evidence lines that give only a rule and a line number. */
type RuleTitles = ReadonlyMap<string, string>;

function Chain({ chain, titles }: { chain: Finding; titles: RuleTitles }) {
  return (
    <li className="chain">
      <div className="chain-head">
        <SeverityMark severity={chain.severity} />
        <h3 className="chain-title">
          <Name text={chain.title} />
        </h3>
        <p className="where">{isWholeSkill(chain.path) ? "The whole skill" : <Name text={chain.path} />}</p>
      </div>
      {chain.message !== "" && (
        <p className="message">
          <Passage text={chain.message} />
        </p>
      )}
      {chain.evidence.length > 0 && (
        <ol className="chain-steps" aria-label="The findings in this chain">
          {chain.evidence.map((line, i) => {
            const step = parseEvidence(line);
            const title = step && !step.text.includes(" - ") ? titles.get(step.ruleId) : undefined;
            return (
              <li key={i}>
                {step ? (
                  <>
                    <Swatch tone={step.severity} />
                    <span>
                      <Passage text={title === undefined ? step.text : `${step.text} - ${title}`} />
                      <span className="rule-id">
                        {step.severity}, <Name text={step.ruleId} />
                      </span>
                    </span>
                  </>
                ) : (
                  <>
                    <span className="swatch swatch-none" aria-hidden="true" />
                    <span>
                      <Passage text={line} />
                    </span>
                  </>
                )}
              </li>
            );
          })}
        </ol>
      )}
      <p className="finding-meta">
        <span>
          <Name text={chain.rule_id} />
        </span>
        <References references={chain.references} />
      </p>
    </li>
  );
}

export function Chains({ chains, findings }: { chains: readonly Finding[]; findings: readonly Finding[] }) {
  const titles = useMemo(() => new Map(findings.map((finding) => [finding.rule_id, finding.title])), [findings]);
  const { limit, more } = useLimit(STEP);
  const shown = chains.slice(0, limit);
  return (
    <>
      <p className="prose">
        One finding alone can be innocent. Each chain joins several findings that together match a known way of
        attacking.
      </p>
      <ol className="chains">
        {shown.map((chain, i) => (
          <Chain key={`${chain.fingerprint}-${i}`} chain={chain} titles={titles} />
        ))}
      </ol>
      <ShowMore shown={shown.length} total={chains.length} step={STEP} noun="attack chain" onMore={more} />
    </>
  );
}
