import { useDeferredValue, useId, useMemo } from "react";
import { SEVERITIES, type Finding, type Severity } from "../../engine/types";
import { visibleLine } from "../../visible";
import {
  applyFilter,
  countBySeverity,
  groupFindings,
  isFiltering,
  NO_FILTER,
  takeFindings,
  type Filter,
  type Grouping,
} from "../findings";
import { plural } from "../format";
import { isWholeSkill, SEVERITY_LABEL } from "../labels";
import { FindingItem } from "./FindingItem";
import { SeverityMark, Swatch } from "./Marks";
import { ShowMore } from "./ShowMore";
import { Name } from "./Text";
import { useLimit } from "./useLimit";

const STEP = 50;

interface FindingsProps {
  /** Every finding except the attack chains. A very large report lists only the most severe of them. */
  findings: readonly Finding[];
  /** The true count of every severity, from the report's stats, for when the list above is cut short. */
  severityCounts: Record<Severity, number>;
  /** How many findings skillaudit left out of the report because there were too many (the least severe). */
  omitted: number;
  filter: Filter;
  grouping: Grouping;
  onFilter: (filter: Filter) => void;
  onGrouping: (grouping: Grouping) => void;
}

const optionText = (path: string): string => {
  const text = isWholeSkill(path) ? "The whole skill" : visibleLine(path);
  return text.length > 80 ? `…${text.slice(-79)}` : text;
};

export function Findings({ findings, severityCounts, omitted, filter, grouping, onFilter, onGrouping }: FindingsProps) {
  const ids = useId();
  const { limit, more } = useLimit(STEP);
  const listedCounts = useMemo(() => countBySeverity(findings), [findings]);
  // Some findings are left out of a huge report, so the list undercounts; the stats count them all.
  const counts = omitted > 0 ? severityCounts : listedCounts;
  const total = findings.length + omitted;
  const paths = useMemo(() => [...new Set(findings.map((f) => f.path))].sort(), [findings]);

  // Typing stays instant in a large report: the list catches up a moment later.
  const applied = useDeferredValue(filter);
  const matching = useMemo(() => applyFilter(findings, applied), [findings, applied]);
  const groups = useMemo(() => groupFindings(matching, grouping), [matching, grouping]);
  const shown = takeFindings(groups, limit);

  // Kept against the list that is actually shown, so it tells the truth about what the filter hides.
  const hiddenCritical = listedCounts.critical - countBySeverity(matching).critical;
  const toggle = (severity: Severity) => {
    const next = filter.severities.includes(severity)
      ? filter.severities.filter((s) => s !== severity)
      : [...filter.severities, severity];
    onFilter({ ...filter, severities: next });
  };

  if (findings.length === 0) return <p className="empty">No findings.</p>;

  return (
    <>
      <div className="filters" role="group" aria-label="Filter the findings">
        <div className="severity-filter" role="group" aria-label="Severity">
          {SEVERITIES.map((severity) => (
            <button
              key={severity}
              type="button"
              className="severity-button"
              aria-pressed={filter.severities.includes(severity)}
              disabled={counts[severity] === 0}
              onClick={() => toggle(severity)}
            >
              <span className="severity-count">{counts[severity].toLocaleString("en")}</span>
              <span className="severity-name">
                <Swatch tone={severity} />
                {SEVERITY_LABEL[severity]}
              </span>
            </button>
          ))}
        </div>
        <div className="fields">
          <div className="field">
            <label htmlFor={`${ids}-search`}>Search</label>
            <input
              id={`${ids}-search`}
              type="search"
              value={filter.query}
              onChange={(event) => onFilter({ ...filter, query: event.target.value })}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor={`${ids}-file`}>File</label>
            <select
              id={`${ids}-file`}
              value={filter.path === null ? "all" : String(paths.indexOf(filter.path))}
              onChange={(event) => {
                const { value } = event.target;
                onFilter({ ...filter, path: value === "all" ? null : (paths[Number(value)] ?? null) });
              }}
            >
              <option value="all">All files</option>
              {paths.map((path, i) => (
                <option key={path} value={i}>
                  {optionText(path)}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor={`${ids}-group`}>Group by</label>
            <select
              id={`${ids}-group`}
              value={grouping}
              onChange={(event) => onGrouping(event.target.value === "file" ? "file" : "severity")}
            >
              <option value="severity">Severity</option>
              <option value="file">File</option>
            </select>
          </div>
        </div>
      </div>

      <div className="filter-result">
        <p role="status">
          {isFiltering(applied)
            ? `${matching.length.toLocaleString("en")} of ${plural(total, "finding")} shown.`
            : `${plural(total, "finding")}.`}
          {hiddenCritical > 0 && ` The filter hides ${plural(hiddenCritical, "critical finding")}.`}
          {omitted > 0 && ` The ${omitted.toLocaleString("en")} least severe are not listed; the counts above still include them.`}
        </p>
        {isFiltering(filter) && (
          <button type="button" className="text-button" onClick={() => onFilter(NO_FILTER)}>
            Clear the filter
          </button>
        )}
      </div>

      {matching.length === 0 && <p className="empty">No finding matches the filter.</p>}

      {shown.map((group) => (
        <section key={group.key} className={`group group-by-${grouping}`} aria-labelledby={`${ids}-${group.key}`}>
          <h3 className="group-title" id={`${ids}-${group.key}`}>
            {group.severity !== null && <SeverityMark severity={group.severity} />}
            {group.path !== null && (group.path === "" ? "The whole skill" : <Name text={group.path} />)}
            <span className="group-count">{plural(group.total, "finding")}</span>
          </h3>
          <ol className="findings">
            {group.findings.map((finding, i) => (
              <FindingItem key={`${finding.fingerprint}-${i}`} finding={finding} />
            ))}
          </ol>
        </section>
      ))}

      <ShowMore
        shown={Math.min(limit, matching.length)}
        total={matching.length}
        step={STEP}
        noun="finding"
        onMore={more}
      />
    </>
  );
}
