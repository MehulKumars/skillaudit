// What an agent loads of a skill, and when. Drawn from the text in the editor.
import { visibleLine } from "../visible";
import { LIMITS, lineCount, type Skill, tokens } from "./skill";

/** Two neighbours for the reader's skill, so the list looks the way an agent gets it. */
const NEIGHBOURS = [
  ["pdf-forms", "Fills in PDF forms. Use when the user has a form to complete."],
  ["release-notes", "Writes release notes from commits. Use before a release."],
] as const;

function Load({ name, when, size, limit, unit = "tokens", children }: { name: string; when: string; size: number; limit: number; unit?: string; children?: string }) {
  const over = size > limit;
  return (
    <li className={over ? "load is-over" : "load"}>
      <p className="load-name">
        <strong>{name}</strong> <span>{when}</span>
      </p>
      <div className="load-bar" aria-hidden="true">
        <span style={{ width: `${Math.min(100, (size / limit) * 100)}%` }} />
      </div>
      <p className="load-size">
        {children ?? `about ${size.toLocaleString("en")} of ${limit.toLocaleString("en")} ${unit}`}
      </p>
    </li>
  );
}

export function Agent({ skill }: { skill: Skill }) {
  const name = skill.header?.get("name")?.value || "(no name)";
  const description = skill.header?.get("description")?.value || "(no description)";
  return (
    <section aria-labelledby="agent-title">
      <h2 className="intake-title" id="agent-title">
        What an agent sees
      </h2>
      <p className="intake-help">When it chooses a skill, only this list:</p>
      <ul className="shelf">
        <li>
          <b>{NEIGHBOURS[0][0]}</b> {NEIGHBOURS[0][1]}
        </li>
        <li className="is-yours">
          <b className="name">{visibleLine(name).slice(0, 80)}</b>{" "}
          <span className="name">
            {visibleLine(description).slice(0, 280)}
            {description.length > 280 && "…"}
          </span>
        </li>
        <li>
          <b>{NEIGHBOURS[1][0]}</b> {NEIGHBOURS[1][1]}
        </li>
      </ul>
      <ol className="loads">
        <Load name="The line above" when="always" size={tokens(`${name} ${description}`)} limit={LIMITS.headerTokens} />
        <Load name="The page below the header" when="once it is chosen" size={tokens(skill.body)} limit={LIMITS.bodyTokens} />
        <li className="load">
          <p className="load-name">
            <strong>Other files</strong> <span>only when a step needs them</span>
          </p>
          <p className="load-files">
            {skill.files.length === 0 ? "None named." : skill.files.slice(0, 5).map((path) => <code key={path} className="name">{visibleLine(path).slice(0, 60)}</code>)}
            {skill.files.length > 5 && ` and ${skill.files.length - 5} more`}
          </p>
        </li>
      </ol>
      <p className="hint">{lineCount(skill.body)} lines. A token is about four letters. The limits are advice from the Agent Skills specification.</p>
    </section>
  );
}
