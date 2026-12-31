// Below the form: how attacks work, how often the scanner is right, what happens to the files, and what a scan here cannot see.
import { BROWSER_LIMITS } from "../coverage";
import { Attacks } from "./Attacks";
import { Journey } from "./Journey";
import { Numbers } from "./Numbers";
import { Section } from "./Section";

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
      <Section id="reach" title="What one skill can reach">
        <Attacks />
      </Section>

      <Section id="numbers" title="How often it is right">
        <Numbers />
      </Section>

      <Section id="your-files" title="Your files stay here">
        <Journey />
      </Section>

      <Section id="limits" title="What it cannot see">
        <div className="folds">
          {CANNOT_SEE.map(({ title, text }) => (
            <details key={title}>
              <summary>{title}</summary>
              <p>{text}</p>
            </details>
          ))}
        </div>
      </Section>
    </>
  );
}
