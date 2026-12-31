// The page for people who write skills: an editor, and beside it what an agent sees, what the specification asks for, and
// what the scanner says. Everything happens in this tab.
import { useMemo, useRef, useState } from "react";
import type { Engine, Severity } from "../engine/types";
import { Masthead } from "../ui/components/Masthead";
import { OutsideLink, Swatch } from "../ui/components/Marks";
import { Section } from "../ui/components/Section";
import { copyText } from "../ui/download";
import { visible, visibleLine } from "../visible";
import { Agent } from "./Agent";
import { Habits } from "./Habits";
import { insteadOf } from "./habits";
import { type Check, checkSkill, readSkill, type State } from "./skill";
import { STARTS } from "./starts";
import { type Scanner, useScanner } from "./useScanner";

const KEPT = "skillaudit-write";
const MOST = 200_000;
const remembered = (): string => {
  try {
    return localStorage.getItem(KEPT) || STARTS[0]!.text;
  } catch {
    return STARTS[0]!.text;
  }
};

const ORDER: Record<State, number> = { must: 0, better: 1, good: 2 };
const TONE: Record<State, Severity | "clean"> = { must: "critical", better: "medium", good: "clean" };
const WORD: Record<State, string> = { must: "Has to change", better: "Could be better", good: "Good" };

type ShowLine = (line: number) => void;
const LineLink = ({ line, onShow }: { line: number | undefined; onShow: ShowLine }) =>
  line ? (
    <button type="button" className="text-button line-link" onClick={() => onShow(line)}>
      Line {line}
    </button>
  ) : null;

function Checks({ checks, onShow }: { checks: readonly Check[]; onShow: ShowLine }) {
  const open = checks.filter(({ state }) => state !== "good").length;
  return (
    <section aria-labelledby="checks-title">
      <h2 className="intake-title" id="checks-title">
        Will it work well?
      </h2>
      <p className="intake-help" role="status">
        {open === 0 ? "Nothing to improve here." : `${open} of ${checks.length} can be better.`}
      </p>
      <ul className="checks">
        {checks.toSorted((a, b) => ORDER[a.state] - ORDER[b.state]).map(({ id, state, title, text, line }) => (
          <li key={id} data-state={state}>
            <Swatch tone={TONE[state]} />
            <div>
              <p className="check-title">
                <span className="visually-hidden">{WORD[state]}: </span>
                {title} {state !== "good" && <LineLink line={line} onShow={onShow} />}
              </p>
              <p className="check-text">{text}</p>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** The checks above say these already. And only this one page is here, so files it names are always "missing". */
const SAID_ABOVE = /^META-(?:MISSING-.*|NAME-(?:INVALID|MISSING|DIR-MISMATCH)|DESCRIPTION-(?:MISSING|TOO-LONG|VAGUE))$/;

const megabytes = (bytes: number) => Math.round(bytes / 1_000_000);

function Safety({ scanner, onStart, bytes, onShow }: { scanner: Scanner; onStart: () => void; bytes: number; onShow: ShowLine }) {
  const flagged = scanner.phase === "on" ? scanner.report.findings.filter(({ rule_id, severity }) => severity !== "info" && !SAID_ABOVE.test(rule_id)) : [];
  return (
    <section aria-labelledby="safety-title" className="safety">
      <h2 className="intake-title" id="safety-title">
        Will it be flagged?
      </h2>
      <div aria-live="polite">
        {scanner.phase === "off" && <p className="intake-help">The real scanner reads your page here, and again whenever you change it.</p>}
        {scanner.phase === "loading" && (
          <p className="intake-help">
            {scanner.progress?.stage === "loading"
              ? `Loading the scanner: ${megabytes(scanner.progress.loadedBytes)} of ${megabytes(scanner.progress.totalBytes || bytes)} MB`
              : "Starting the scanner. The first time takes a moment."}
          </p>
        )}
        {scanner.phase === "failed" && <p className="intake-help">It did not work: {visible(scanner.message)}</p>}
        {scanner.phase === "on" && (
          <p className="intake-help">
            {flagged.length === 0 ? "Nothing on this page gets flagged." : `${flagged.length} ${flagged.length === 1 ? "thing gets" : "things get"} flagged.`}
            {!scanner.fresh && " Checking your change…"}
          </p>
        )}
      </div>
      {(scanner.phase === "off" || scanner.phase === "failed") && (
        <>
          <div className="actions">
            <button type="button" className="button" onClick={onStart}>
              {scanner.phase === "off" ? "Start the scanner" : "Try again"}
            </button>
          </div>
          <p className="hint">Downloads {megabytes(bytes)} MB once. Your text stays in this tab.</p>
        </>
      )}
      {scanner.phase === "on" && (
        <>
          <ul className="checks">
            {flagged.slice(0, 12).map((finding) => (
              <li key={finding.fingerprint + finding.line}>
                <Swatch tone={finding.severity} />
                <div>
                  <p className="check-title">
                    <span className="visually-hidden">{finding.severity}: </span>
                    {visibleLine(finding.title)} <LineLink line={finding.line} onShow={onShow} />
                  </p>
                  <p className="check-text">{insteadOf(finding.rule_id) ?? visible(finding.remediation || finding.message)}</p>
                </div>
              </li>
            ))}
          </ul>
          <p className="hint">
            {flagged.length > 12 && `And ${flagged.length - 12} more. `}
            Scripts and other files are not here. <a href="./">Check the whole folder</a> before you publish.
          </p>
        </>
      )}
    </section>
  );
}

export function App({ engine, scannerBytes }: { engine: Engine; scannerBytes: number }) {
  const [text, setText] = useState(remembered);
  const [said, setSaid] = useState("");
  const editor = useRef<HTMLTextAreaElement>(null);
  const skill = useMemo(() => readSkill(text), [text]);
  const checks = useMemo(() => checkSkill(skill), [skill]);
  const { scanner, start } = useScanner(engine, text);

  const change = (next: string) => {
    setText(next);
    setSaid("");
    try {
      localStorage.setItem(KEPT, next);
    } catch {
      // A private window may refuse. The text is still on the page.
    }
  };
  const showLine = (line: number) => {
    const area = editor.current;
    if (!area) return;
    const lines = text.split("\n");
    const from = lines.slice(0, line - 1).reduce((sum, each) => sum + each.length + 1, 0);
    area.focus({ preventScroll: true });
    area.setSelectionRange(from, from + (lines[line - 1]?.length ?? 0));
    area.scrollIntoView({ block: "nearest" });
    area.scrollTop = Math.max(0, ((line - 3) / lines.length) * area.scrollHeight);
  };
  const save = () => {
    const url = URL.createObjectURL(new Blob([text], { type: "text/markdown;charset=utf-8" }));
    const link = Object.assign(document.createElement("a"), { href: url, download: "SKILL.md" });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  };

  return (
    <div className="page">
      <a className="skip-link" href="#main">
        Skip to the content
      </a>
      <Masthead here="write" />
      <main className="frame" id="main" tabIndex={-1}>
        <div className="intro">
          <h1>Write a skill that works and gets&nbsp;trusted.</h1>
          <p className="lead">
            Write or paste a <code>SKILL.md</code>. Beside it you see what an agent makes of it, and what would make a scanner stop
            it. <strong>Your text stays in this tab.</strong>
          </p>
        </div>

        <div className="sheet desk">
          <div className="desk-editor">
            <div className="desk-starts" role="group" aria-label="Start with">
              <span aria-hidden="true">Start with</span>
              {STARTS.map(({ id, title, text: page }) => (
                <button key={id} type="button" className="text-button" onClick={() => change(page)}>
                  {title}
                </button>
              ))}
            </div>
            <label className="visually-hidden" htmlFor="editor">
              Your SKILL.md
            </label>
            <textarea id="editor" ref={editor} value={text} maxLength={MOST} spellCheck={false} autoCapitalize="off" onChange={(event) => change(event.target.value)} />
            <div className="actions">
              <button type="button" className="button" onClick={save}>
                Save as SKILL.md
              </button>
              <button
                type="button"
                className="button button-quiet"
                onClick={() =>
                  copyText(Promise.resolve(text)).then(
                    () => setSaid("Copied."),
                    () => setSaid("Your browser refused. Select the text and copy it."),
                  )
                }
              >
                Copy
              </button>
              <span className="hint" role="status">
                {said}
              </span>
            </div>
          </div>
          <div className="desk-side">
            <Agent skill={skill} />
            <Checks checks={checks} onShow={showLine} />
            <Safety scanner={scanner} onStart={start} bytes={scannerBytes} onShow={showLine} />
          </div>
        </div>

        <Section id="habits" title="What gets honest skills flagged">
          <Habits />
        </Section>
        <Section id="next" title="Before you publish">
          <ol className="steps">
            <li>Try three real tasks with the skill and without it. Otherwise you do not know that it helps.</li>
            <li>
              <span>
                <a href="./">Check the whole folder</a>, with its scripts. You should be able to explain each finding in one sentence.
              </span>
            </li>
            <li>Name everything the skill reads, sends and installs in its description.</li>
            <li>Fix the versions and tag the release, so that users can compare what they get with what was reviewed.</li>
          </ol>
          <p className="prose desk-more">
            More in the <OutsideLink href="https://github.com/MehulKumars/skillaudit/blob/main/docs/WRITING-SKILLS.md">guide for authors</OutsideLink>{" "}
            and the <OutsideLink href="https://agentskills.io/specification">Agent Skills specification</OutsideLink>.
          </p>
        </Section>
      </main>
      <footer className="frame">
        <div className="colophon">
          <p>No analytics, no cookies, no uploads.</p>
          <p>
            Built on <OutsideLink href="https://github.com/MehulKumars/skillaudit">skillaudit</OutsideLink>. <a href="licences.txt">Licences</a>.
          </p>
        </div>
      </footer>
    </div>
  );
}
