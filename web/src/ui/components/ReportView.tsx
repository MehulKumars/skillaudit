import { useMemo, useState, type RefObject } from "react";
import type { ExportFormat, Report, ScanOutcome } from "../../engine/types";
import { stageOf } from "../attackPath";
import { isComplete } from "../coverage";
import { isChain, NO_FILTER, type Filter } from "../findings";
import { plural, seconds } from "../format";
import { unitTitle } from "../labels";
import { markedPages } from "../pages";
import type { SetView } from "../useView";
import { isReassuring, reportText } from "../verdicts";
import type { View } from "../view";
import { AttackPath } from "./AttackPath";
import { Capabilities } from "./Capabilities";
import { Chains } from "./Chains";
import { Coverage } from "./Coverage";
import { Downloads } from "./Downloads";
import { LostUnits, PartlyChecked } from "./Warnings";
import { Files } from "./Files";
import { Findings } from "./Findings";
import { VerdictMark } from "./Marks";
import { HowSure } from "./HowSure";
import { MarkedPages } from "./MarkedPages";
import { RiskRule } from "./RiskRule";
import { goTo, Section } from "./Section";
import { Name } from "./Text";

const dateText = new Intl.DateTimeFormat("en-GB", { dateStyle: "long", timeStyle: "short" });

/** A report whose whole skill is one SKILL.md: a pasted manifest or a lone file. Its scripts were never seen. */
const onlyManifest = (report: Report): boolean =>
  report.files.length === 1 && report.files[0]!.path.toLowerCase() === "skill.md";

interface ReportViewProps {
  report: Report;
  outcome: ScanOutcome;
  finishedAt: Date;
  view: View;
  onView: SetView;
  headingRef: RefObject<HTMLHeadingElement | null>;
  exportReport: (format: ExportFormat) => Promise<string>;
}

export function ReportView({ report, outcome, finishedAt, view, onView, headingRef, exportReport }: ReportViewProps) {
  // The search and the file are the visitor's own content, so they stay out of the address bar.
  const [local, setLocal] = useState<Pick<Filter, "query" | "path">>({ query: "", path: null });
  const filter: Filter = useMemo(() => ({ ...local, severities: view.severities }), [local, view.severities]);

  const chains = useMemo(() => report.findings.filter(isChain), [report]);
  const findings = useMemo(() => report.findings.filter((finding) => !isChain(finding)), [report]);
  const filterable = useMemo(() => new Set(findings.map((finding) => finding.path)), [findings]);
  const hasPath = useMemo(() => findings.some((finding) => stageOf(finding) >= 0 && finding.severity !== "info"), [findings]);
  const marked = useMemo(() => markedPages(report.pages ?? [], findings).length, [report, findings]);
  const missed = report.missed ?? [];
  const complete = isComplete(report);
  const text = reportText(report, chains.length > 0, complete);

  const setFilter = (next: Filter) => {
    setLocal({ query: next.query, path: next.path });
    if (next.severities !== view.severities) onView({ ...view, severities: [...next.severities] }, "replace");
  };
  const showFile = (path: string) => {
    setFilter({ ...NO_FILTER, path });
    goTo("findings");
  };

  const contents: [string, string, string][] = [
    ...(hasPath ? [["path", "Attack path", "map"] as [string, string, string]] : []),
    ...(marked ? [["pages", "Marked pages", marked.toLocaleString("en")] as [string, string, string]] : []),
    ...(chains.length > 0 ? [["chains", "Attack chains", chains.length.toLocaleString("en")] as [string, string, string]] : []),
    ["findings", "Findings", findings.length.toLocaleString("en")],
    ["sure", "How sure is this?", "measured"],
    ["files", "Files", report.files.length.toLocaleString("en")],
    ["capabilities", "What it can do", Object.keys(report.capabilities).length.toLocaleString("en")],
    ["coverage", "What was not checked", complete ? "see limits" : "read this"],
    ["downloads", "Take it with you", "4 formats"],
  ];

  return (
    <article className="report">
      <header className="report-head">
        <h1 ref={headingRef} tabIndex={-1}>
          <span className="report-name">
            <Name text={unitTitle(report)} max={160} />
            <span className="visually-hidden">: </span>
          </span>
          <span className="report-headline">{text.headline}</span>
        </h1>
        <RiskRule score={report.risk_score} verdict={report.verdict} complete={complete} />
        <PartlyChecked report={report} />
        {onlyManifest(report) && complete && (
          <div className="warning">
            <p className="warning-title">Only the SKILL.md was checked, not the whole skill.</p>
            <p>A skill is its scripts and other files as well, and those can be harmful however this one reads. Hand over the skill's folder or its archive to check all of it.</p>
          </div>
        )}
        <LostUnits units={outcome.failures} />
        <div className="report-summary">
          <div className="report-advice">
            <p>{text.meaning}</p>
            <p>
              <strong>{text.action}</strong>
            </p>
          </div>
          <dl className="facts">
            <div>
              <dt>Verdict</dt>
              <dd>
                <VerdictMark verdict={report.verdict} complete={complete} />
                {!complete && isReassuring(report.verdict) && " for the part that was read"}
              </dd>
            </div>
            <div>
              <dt>Risk</dt>
              <dd>{report.risk_score} of 100</dd>
            </div>
            <div>
              <dt>Scanned</dt>
              <dd>
                {plural(report.coverage.files, "file")} in {seconds(report.duration_s * 1000)}
              </dd>
            </div>
            <div>
              <dt>By</dt>
              <dd>
                skillaudit {outcome.environment.skillaudit}, {dateText.format(finishedAt)}
              </dd>
            </div>
          </dl>
        </div>

        <nav className="contents" aria-label="In this report">
          <ol>
            {contents.map(([id, title, count]) => (
              <li key={id}>
                <button type="button" onClick={() => goTo(id)}>
                  <span className="contents-title">{title}</span>{" "}
                  <span className="log-leader" aria-hidden="true" />
                  <span className="contents-count">{count}</span>
                </button>
              </li>
            ))}
          </ol>
        </nav>
      </header>

      {hasPath && (
        <Section id="path" title="Attack path">
          <AttackPath findings={report.findings} onShowFile={showFile} />
        </Section>
      )}
      {marked && (
        <Section id="pages" title="Marked pages">
          <MarkedPages pages={report.pages ?? []} findings={findings} onShowFile={showFile} />
        </Section>
      )}
      {chains.length > 0 && (
        <Section id="chains" title="Attack chains">
          <Chains chains={chains} findings={findings} />
        </Section>
      )}
      <Section id="findings" title="Findings">
        <Findings
          findings={findings}
          severityCounts={report.stats.by_severity}
          omitted={report.stats.omitted_findings ?? 0}
          filter={filter}
          grouping={view.grouping}
          onFilter={setFilter}
          onGrouping={(grouping) => onView({ ...view, grouping }, "replace")}
        />
      </Section>
      <Section id="sure" title="How sure is this?">
        <HowSure findings={findings} verdict={report.verdict} />
      </Section>
      <Section id="files" title="Files">
        <Files files={report.files} filterable={filterable} onShowFindings={showFile} />
      </Section>
      <Section id="capabilities" title="What it can do">
        <Capabilities report={report} />
      </Section>
      <Section id="coverage" title="What was not checked">
        <Coverage report={report} missed={missed} />
      </Section>
      <Section id="downloads" title="Take it with you">
        <Downloads unitName={report.unit_name} missed={missed.length > 0} exportReport={exportReport} />
      </Section>
    </article>
  );
}
