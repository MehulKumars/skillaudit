// A file drawn as a small page: one stroke per line of text, and a bar where a finding is.
import type { Finding, Page, Severity } from "../engine/types";
import { severityRank } from "./findings";

/** How many strokes fit on a page. A longer file has several lines behind each stroke. */
export const STROKES = 72;
/** A line of this many characters fills the page's width. */
const FULL = 100;

export interface DrawnPage {
  path: string;
  total: number;
  /** Lines of text behind one stroke. */
  each: number;
  /** Width of each stroke, 0 to 1, or null when the scanner did not keep that part of the text. */
  strokes: (number | null)[];
  marks: { stroke: number; severity: Severity; lines: number[] }[];
  /** How many different lines are marked. */
  marked: number;
}

export function drawPage(page: Page, findings: readonly Finding[]): DrawnPage {
  const total = Math.max(page.total, page.lines.length, 1);
  const each = Math.ceil(total / STROKES);
  const strokes = Array.from({ length: Math.ceil(total / each) }, (_, i) => {
    const part = page.lines.slice(i * each, (i + 1) * each);
    return part.length === 0 ? null : Math.min(1, Math.max(...part) / FULL);
  });
  const marks = new Map<number, { stroke: number; severity: Severity; lines: Set<number> }>();
  const lines = new Set<number>();
  for (const { path, line, severity } of findings) {
    if (path !== page.path || line < 1 || line > total) continue;
    lines.add(line);
    const stroke = Math.floor((line - 1) / each);
    const mark = marks.get(stroke);
    if (!mark) marks.set(stroke, { stroke, severity, lines: new Set([line]) });
    else {
      mark.lines.add(line);
      if (severityRank(severity) < severityRank(mark.severity)) mark.severity = severity;
    }
  }
  return {
    path: page.path, total, each, strokes, marked: lines.size,
    marks: [...marks.values()].sort((a, b) => a.stroke - b.stroke).map((mark) => ({ ...mark, lines: [...mark.lines].sort((a, b) => a - b) })),
  };
}

/** The pages worth looking at: those with a mark, worst first. */
export function markedPages(pages: readonly Page[], findings: readonly Finding[]): DrawnPage[] {
  const worst = (page: DrawnPage) => Math.min(...page.marks.map(({ severity }) => severityRank(severity)));
  return pages
    .map((page) => drawPage(page, findings))
    .filter(({ marks }) => marks.length > 0)
    .sort((a, b) => worst(a) - worst(b) || b.marked - a.marked);
}
