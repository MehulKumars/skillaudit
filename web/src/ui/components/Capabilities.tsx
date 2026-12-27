import type { Report } from "../../engine/types";
import { capabilityLabel, isWholeSkill } from "../labels";
import { plural } from "../format";
import { Name, Passage } from "./Text";

const FILES_SHOWN = 4;

/** What the skill says it does, next to what its files let it do. */
export function Capabilities({ report }: { report: Report }) {
  const described = report.skill.manifests.filter((manifest) => (manifest.description ?? "") !== "");
  const capabilities = Object.entries(report.capabilities);
  return (
    <>
      {described.slice(0, 5).map((manifest, i) => (
        <figure key={i} className="claim">
          <figcaption>
            It describes itself in <Name text={manifest.path} /> as
          </figcaption>
          <blockquote>
            <Passage text={manifest.description ?? ""} />
          </blockquote>
        </figure>
      ))}
      {capabilities.length === 0 ? (
        <p className="prose">The scan found no sign of commands, network use, secrets or other risky abilities.</p>
      ) : (
        <>
          <p className="prose">The scan found signs that it can do the following. Does that fit the description?</p>
          <dl className="pairs pairs-wide">
            {capabilities.map(([capability, paths]) => (
              <div key={capability}>
                <dt>
                  <Name text={capabilityLabel(capability)} />
                </dt>
                <dd className="paths">
                  {paths.slice(0, FILES_SHOWN).map((path, i) => (
                    <span key={i}>{isWholeSkill(path) ? "the whole skill" : <Name text={path} max={120} />}</span>
                  ))}
                  {paths.length > FILES_SHOWN && <span>and {plural(paths.length - FILES_SHOWN, "more file", "more files")}</span>}
                </dd>
              </div>
            ))}
          </dl>
        </>
      )}
    </>
  );
}
