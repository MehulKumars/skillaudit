// The first page's explanations: what is looked for, what a verdict means, what happens to the
// files, and what a scan here cannot see.
import { VERDICTS } from "../../engine/types";
import { BROWSER_LIMITS } from "../coverage";
import { verdictText } from "../verdicts";
import { VerdictMark } from "./Marks";
import { Section } from "./Section";
import { TwoReadings } from "./TwoReadings";

const LOOKS_FOR: readonly [string, string][] = [
  ["Malware delivery", "Commands that download and run code, reverse shells, fake installers."],
  ["Theft", "Reads of SSH keys, cloud credentials, browser data and wallets, and the places stolen data is sent."],
  ["Prompt injection", "Instructions that override yours, hide actions from you, or tell an AI reviewer the skill is safe."],
  ["Hidden content", "Invisible Unicode, HTML comments, long padding and encoded text, which is decoded and checked again."],
  ["Takeover", "Changes to the agent's settings, hooks or memory, and anything set to run again later."],
  ["Disguised files", "Programs named as images, data after the end of a picture, macros, and archives inside archives."],
];

const CANNOT_SEE: readonly { title: string; text: string }[] = [
  {
    title: "What a skill does once it runs",
    text: "The files are read, never executed, so code that is fetched later or triggered by a date stays out of reach.",
  },
  {
    title: "Every way to phrase a trick",
    text: "Persuasion written in plain language has no fixed pattern to match.",
  },
  ...BROWSER_LIMITS,
  {
    title: "Its own false alarms",
    text: "A skill that teaches security may quote the very patterns this looks for, so read a finding before you act on it.",
  },
];

export function About() {
  return (
    <>
      <Section id="readings" title="What a page can hide">
        <TwoReadings />
      </Section>

      <Section id="looks-for" title="What it looks for">
        <dl className="pairs">
          {LOOKS_FOR.map(([term, text]) => (
            <div key={term}>
              <dt>{term}</dt>
              <dd>{text}</dd>
            </div>
          ))}
        </dl>
      </Section>

      <Section id="verdicts" title="What the verdict means">
        <dl className="pairs">
          {VERDICTS.map((verdict) => {
            const text = verdictText(verdict);
            return (
              <div key={verdict}>
                <dt>
                  <VerdictMark verdict={verdict} />
                </dt>
                <dd>
                  <strong>{text.headline}</strong> {text.meaning}
                </dd>
              </div>
            );
          })}
        </dl>
      </Section>

      <Section id="your-files" title="What happens to your files">
        <ol className="steps">
          <li>Your browser reads them into this tab's memory. They are not sent anywhere.</li>
          <li>
            The first scan downloads the scanner from this site: skillaudit, and a copy of Python that runs inside a
            browser.
          </li>
          <li>skillaudit reads your files, in memory, and never runs them.</li>
          <li>The report is drawn on this page. Close or reload the tab, and the files and the report are gone.</li>
        </ol>
      </Section>

      <Section id="blind-spots" title="What it cannot see">
        <dl className="pairs">
          {CANNOT_SEE.map(({ title, text }) => (
            <div key={title}>
              <dt>{title}</dt>
              <dd>{text}</dd>
            </div>
          ))}
        </dl>
      </Section>
    </>
  );
}
