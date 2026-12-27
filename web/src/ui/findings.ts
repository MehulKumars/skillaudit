// Which findings a report shows, and in what order. Plain functions, so they can be tested alone.
import { SEVERITIES, type Finding, type Severity } from "../engine/types";
import { visible } from "../visible";
import { categoryLabel, isWholeSkill, location } from "./labels";

export type Grouping = "severity" | "file";

export interface Filter {
  /** Empty means every severity. */
  severities: readonly Severity[];
  /** What the visitor typed. Every word has to appear somewhere in the finding. */
  query: string;
  /** One file's path, or null for every file. */
  path: string | null;
}

export const NO_FILTER: Filter = { severities: [], query: "", path: null };

export const isFiltering = (filter: Filter): boolean =>
  filter.severities.length > 0 || filter.query.trim() !== "" || filter.path !== null;

export const severityRank = (severity: Severity): number => SEVERITIES.indexOf(severity);
const CONFIDENCE_RANK: Record<Finding["confidence"], number> = { high: 0, medium: 1, low: 2 };

/** Attack chains join several findings into one story, so they are shown on their own, first. */
export const isChain = (finding: Finding): boolean => finding.category === "correlation";

/** Most severe first, then most certain. Findings that tie keep skillaudit's order. */
export const bySeverity = (findings: readonly Finding[]): Finding[] =>
  [...findings].sort(
    (a, b) =>
      severityRank(a.severity) - severityRank(b.severity) ||
      CONFIDENCE_RANK[a.confidence] - CONFIDENCE_RANK[b.confidence],
  );

// Built once per finding: a large report is searched again on every key press.
const searchTexts = new WeakMap<Finding, string>();

function searchText(finding: Finding): string {
  let text = searchTexts.get(finding);
  if (text === undefined) {
    // Searched as displayed, so "U+202E" finds the marker the visitor can see.
    text = visible(
      [
        finding.title,
        finding.message,
        location(finding),
        finding.rule_id,
        finding.category,
        categoryLabel(finding.category),
        finding.snippet,
        ...finding.evidence,
        ...finding.references,
      ].join("\n"),
    ).toLowerCase();
    searchTexts.set(finding, text);
  }
  return text;
}

export function applyFilter(findings: readonly Finding[], filter: Filter): Finding[] {
  const words = filter.query.toLowerCase().split(/\s+/).filter(Boolean);
  return findings.filter(
    (finding) =>
      (filter.severities.length === 0 || filter.severities.includes(finding.severity)) &&
      (filter.path === null || finding.path === filter.path) &&
      words.every((word) => searchText(finding).includes(word)),
  );
}

export function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) counts[finding.severity] += 1;
  return counts;
}

export interface Group {
  key: string;
  /** Set when grouped by severity. */
  severity: Severity | null;
  /** Set when grouped by file. Not yet made safe to show. */
  path: string | null;
  findings: Finding[];
  /** How many the group holds in all; findings can be cut to fit the page. */
  total: number;
}

export function groupFindings(findings: readonly Finding[], grouping: Grouping): Group[] {
  const groups = new Map<string, Group>();
  for (const finding of bySeverity(findings)) {
    const path = isWholeSkill(finding.path) ? "" : finding.path;
    const key = grouping === "severity" ? finding.severity : `file:${path}`;
    let group = groups.get(key);
    if (!group) {
      group = {
        key,
        severity: grouping === "severity" ? finding.severity : null,
        path: grouping === "file" ? path : null,
        findings: [],
        total: 0,
      };
      groups.set(key, group);
    }
    group.findings.push(finding);
    group.total += 1;
  }
  // Findings arrive most severe first, so the groups already start with the worst file.
  return [...groups.values()];
}

/** The first `limit` findings, with groups cut or dropped to fit. */
export function takeFindings(groups: readonly Group[], limit: number): Group[] {
  const taken: Group[] = [];
  let left = limit;
  for (const group of groups) {
    if (left <= 0) break;
    taken.push(group.findings.length <= left ? group : { ...group, findings: group.findings.slice(0, left) });
    left -= group.findings.length;
  }
  return taken;
}

export interface EvidenceStep {
  ruleId: string;
  severity: Severity;
  text: string;
}

/**
 * An attack chain lists its parts as "RULE-ID [severity] file:line - title". Read that back so the
 * page can show the parts as steps; null when a line has another shape and is shown as it is.
 */
export function parseEvidence(line: string): EvidenceStep | null {
  const match = /^([A-Z][A-Z0-9-]+) \[(critical|high|medium|low|info)\] (.+)$/s.exec(line);
  if (!match?.[1] || !match[2] || !match[3]) return null;
  return { ruleId: match[1], severity: match[2] as Severity, text: match[3] };
}
