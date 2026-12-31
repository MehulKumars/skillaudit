import { useEffect, useRef, useState } from "react";
import type { ScanInput } from "../engine/types";
import { About } from "./components/About";
import { Examples } from "./components/Examples";
import { Intake } from "./components/Intake";
import { OutsideLink } from "./components/Marks";
import { Masthead } from "./components/Masthead";
import { Overview } from "./components/Overview";
import { ReportView } from "./components/ReportView";
import { FailedSheet, RunningSheet } from "./components/ScanSheet";
import type { Ports } from "./ports";
import { STEPS, type RunState, type Source, type StepId } from "./run";
import { XRay } from "./components/XRay";
import { useFileDrop } from "./useFileDrop";
import { useScan } from "./useScan";
import { useView } from "./useView";
import { DEFAULT_VIEW } from "./view";

const SOURCE_URL = "https://github.com/MehulKumars/skillaudit";

const SPOKEN: Record<StepId, string> = {
  read: "Reading the files.",
  load: "Loading the scanner.",
  start: "Starting Python.",
  prepare: "Unpacking in memory.",
  scan: "Scanning.",
};

/** What a screen reader hears. It changes once per stage, not with every megabyte. */
function announcement(state: RunState): string {
  if (state.phase === "running") {
    const active = STEPS.find((id) => state.steps[id].state === "active");
    return active ? SPOKEN[active] : "";
  }
  if (state.phase === "done") return "Scan finished.";
  if (state.phase === "idle" && state.notice === "cancelled") return "Scan cancelled.";
  return "";
}

// No file or skill names here: the browser's history keeps page titles.
const PAGE_TITLE: Record<RunState["phase"], string> = {
  idle: "skillaudit: check an agent skill before you install it",
  running: "Scanning | skillaudit",
  failed: "No result | skillaudit",
  done: "Report | skillaudit",
};

/**
 * Focus something on the form's sheet, and show the sheet from its top if that part is out of view:
 * on a phone the button that started a scan can be far below the log that replaces it.
 */
function focusSheet(element: HTMLElement | null): void {
  if (!element) return;
  element.focus({ preventScroll: true });
  const { top, bottom } = element.getBoundingClientRect();
  if (top < 0 || bottom > window.innerHeight) element.closest(".sheet")?.scrollIntoView({ block: "start" });
}

export function App({ engine, inputs, scannerBytes }: Ports) {
  const scan = useScan({ engine });
  const { state } = scan;
  const [view, setView] = useView();
  const [draft, setDraft] = useState("");
  const [link, setLink] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  const problem = useRef<HTMLDivElement>(null);

  const start = (source: Source, read: () => ScanInput | Promise<ScanInput>) => {
    if (state.phase === "running") return;
    // An open report's filter must not carry over to other files. After a reload there is no
    // report yet, and the filter from the address bar is what the visitor asked for.
    setView(state.phase === "done" ? DEFAULT_VIEW : { ...view, skill: null }, "replace");
    scan.start(source, read);
  };
  const over = useFileDrop((data) => start("files", () => inputs.fromDrop(data)));
  // A file being dragged in, or the form being touched, means a scan is likely: start the download now.
  useEffect(() => {
    if (over) engine.preload();
  }, [over, engine]);

  const reports = state.phase === "done" ? state.outcome.reports : [];
  const openIndex = reports.length === 1 ? 0 : view.skill !== null && view.skill < reports.length ? view.skill : null;
  const openReport = openIndex === null ? undefined : reports[openIndex];

  useEffect(() => {
    document.title = PAGE_TITLE[state.phase];
  }, [state.phase]);

  // Follow the page's change of subject with the focus, so a keyboard or a screen reader is not
  // left on a button that no longer exists. Not on the first draw.
  const subject = state.phase === "done" ? `report-${openIndex ?? "all"}` : state.phase;
  const previous = useRef(subject);
  useEffect(() => {
    const from = previous.current;
    previous.current = subject;
    if (from === subject) return;
    if (subject === "failed") {
      focusSheet(problem.current);
      return;
    }
    if (subject === "idle") {
      // A refused input focuses its own message.
      if (state.phase === "idle" && state.inputProblem) return;
      focusSheet(document.getElementById("intake-title"));
      return;
    }
    if (subject === "report-all" && from.startsWith("report-")) {
      const row = document.querySelector<HTMLElement>(`[data-report="${from.slice("report-".length)}"]`);
      if (row) {
        row.focus({ preventScroll: true });
        row.scrollIntoView({ block: "center" });
        return;
      }
    }
    if (subject === "running") {
      focusSheet(heading.current);
      return;
    }
    heading.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [subject, state]);

  const newScan = () => {
    setView(DEFAULT_VIEW, "push");
    scan.reset();
    window.scrollTo(0, 0);
  };

  return (
    <div className={over ? "page is-dragging" : "page"}>
      <a
        className="skip-link"
        href="#main"
        onClick={(event) => {
          event.preventDefault(); // the address bar holds the view
          document.getElementById("main")?.focus();
        }}
      >
        Skip to the content
      </a>
      <Masthead here="check" beside={state.phase !== "idle"}>
        {state.phase === "done" && (
          <button type="button" className="text-button" onClick={newScan}>
            Scan another
          </button>
        )}
      </Masthead>

      <main className="frame" id="main" tabIndex={-1}>
        {state.phase === "done" ? (
          openReport && openIndex !== null ? (
            <>
              {reports.length > 1 && (
                <p className="crumb">
                  <button
                    type="button"
                    className="text-button"
                    onClick={() => setView({ ...DEFAULT_VIEW }, "push")}
                  >
                    All {reports.length} reports
                  </button>
                </p>
              )}
              <ReportView
                key={openIndex}
                report={openReport}
                outcome={state.outcome}
                finishedAt={state.finishedAt}
                view={view}
                onView={setView}
                headingRef={heading}
                exportReport={(format) => engine.exportReport(openIndex, format)}
              />
            </>
          ) : (
            <Overview
              outcome={state.outcome}
              headingRef={heading}
              onOpen={(index) => setView({ ...DEFAULT_VIEW, skill: index }, "push")}
            />
          )
        ) : (
          <>
            <div className="hero">
              <div className="hero-main">
                <h1>Check an agent skill before you install&nbsp;it.</h1>
                <p className="lead">
                  Finds malware, prompt injection and hidden orders, in your browser. <strong>Nothing is uploaded.</strong>
                </p>
                {state.phase !== "running" && state.kept && (
                  <p className="kept">
                    <button type="button" className="text-button" onClick={scan.reopen}>
                      Go back to the last report
                    </button>
                  </p>
                )}
                {state.phase === "idle" && (
                  <Intake
                    scannerBytes={scannerBytes}
                    draft={draft}
                    onDraft={setDraft}
                    onFiles={(files) => start("files", () => inputs.fromFileList(files))}
                    link={link}
                    onLinkText={setLink}
                    onLink={() => start("link", () => inputs.fromLink(link))}
                    onPaste={() => start("paste", () => inputs.fromPastedText(draft))}
                    onIntent={engine.preload}
                    notice={state.notice}
                    problem={state.inputProblem}
                  />
                )}
                {state.phase === "running" && (
                  <RunningSheet
                    name={state.name}
                    steps={state.steps}
                    progress={state.progress}
                    headingRef={heading}
                    onCancel={scan.cancel}
                  />
                )}
                {state.phase === "failed" && (
                  <FailedSheet
                    name={state.name}
                    steps={state.steps}
                    headingRef={heading}
                    problem={state.problem}
                    problemRef={problem}
                    onRetry={() => {
                      const { retry } = state;
                      start(state.problem.source, () => retry);
                    }}
                    onReset={scan.reset}
                  />
                )}
              </div>
              <XRay />
            </div>
            {state.phase === "idle" && (
              <Examples
                examples={inputs.listExamples()}
                onExample={(id) => start("example", () => inputs.loadExample(id))}
                onIntent={engine.preload}
                problem={state.inputProblem}
              />
            )}
            <About />
          </>
        )}
      </main>

      <footer className="frame">
        <div className="colophon">
          <p>
            {state.phase === "done" &&
              `Scanned with skillaudit ${state.outcome.environment.skillaudit} on Python ${state.outcome.environment.python} (Pyodide ${state.outcome.environment.pyodide}). `}
            No analytics, no cookies, no uploads.
          </p>
          <p>
            Built on <OutsideLink href={SOURCE_URL}>skillaudit</OutsideLink> and{" "}
            <OutsideLink href="https://pyodide.org">Pyodide</OutsideLink>. <a href="licences.txt">Licences</a>.
          </p>
        </div>
      </footer>

      <p className="visually-hidden" aria-live="polite">
        {announcement(state)}
      </p>
      {over && (
        <div className="drop-veil" aria-hidden="true">
          <p>{state.phase === "running" ? "A scan is running. Cancel it first." : "Let go to scan"}</p>
        </div>
      )}
    </div>
  );
}
