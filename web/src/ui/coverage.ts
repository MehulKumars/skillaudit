// What a scan did not read. A clean verdict next to an unread file is misleading, so every view of
// a report asks this module first.
import type { Report, ScanOutcome } from "../engine/types";

export interface Gap {
  kind: "partial" | "unreadable" | "encrypted" | "errors" | "limited" | "unscannable";
  title: string;
  meaning: string;
  items: string[];
}

export function gaps(report: Report): Gap[] {
  const { partial, unreadable, encrypted, errors } = report.coverage;
  const all: Gap[] = [
    { kind: "encrypted", title: "Encrypted", meaning: "Needs a password, so its content was not checked.", items: encrypted },
    { kind: "unreadable", title: "Could not be read", meaning: "Nothing in it was checked.", items: unreadable },
    { kind: "partial", title: "Read in part", meaning: "Too large to read whole. Only the beginning was checked.", items: partial },
    { kind: "errors", title: "Problems while reading", meaning: "Reported by the scanner.", items: errors },
  ];
  return all.filter((gap) => gap.items.length > 0);
}

// skillaudit's own LIMIT_IDS (scanner.py): content it left out but could read with other settings or
// permissions. Together with every COVERAGE-* id they make up `coverage.incomplete`.
const LIMIT_IDS = new Set([
  "ARC-NESTING-LIMIT", "ARC-TOO-LARGE", "ARC-TOO-MANY-MEMBERS", "ARC-BUDGET-EXHAUSTED", "ARC-COMPRESSION-BOMB", "META-OVERSIZED",
]);
const isLimitId = (id: string): boolean => id.startsWith("COVERAGE") || LIMIT_IDS.has(id);
// Content no offline setting can open, which is an ordinary finding, not a limit the page could raise.
// The encrypted-member case is left to the "Encrypted" list above, which names the members per file.
const UNSCANNABLE_IDS = new Set(["ARC-UNSCANNABLE", "ARC-MEMBER-UNREADABLE", "ARC-PARSE-ERROR", "ARC-MEMBER-DAMAGED"]);

/**
 * What the scanner's own findings say was not fully checked, in the two kinds skillaudit 1.1.0
 * distinguishes: content it could open with other settings (a limit it reached), and content no
 * offline setting can open. These are missed by the per-file lists in `gaps()`, so an archive that
 * hit a nesting limit or a `.7z` is no longer shown as fully read.
 */
export function findingGaps(report: Report): Gap[] {
  const incomplete = new Set(report.coverage.incomplete ?? []);
  const places = (keep: (id: string) => boolean): string[] =>
    [...new Set(report.findings.filter((f) => keep(f.rule_id)).map((f) => f.path || f.title))];
  // The per-file lists already name some of these files. Which ones is read from the lists, not guessed from the rule.
  const listed = new Set(gaps(report).flatMap((gap) => gap.items));
  const limited = places((id) => isLimitId(id) || incomplete.has(id)).filter((place) => !listed.has(place));
  const unscannable = places((id) => UNSCANNABLE_IDS.has(id));
  const out: Gap[] = [];
  if (unscannable.length > 0) {
    out.push({ kind: "unscannable", title: "Could not be opened at all", meaning: "No offline setting can open this, so its content was not checked.", items: unscannable });
  }
  if (limited.length > 0) {
    out.push({ kind: "limited", title: "Only part was read", meaning: "The scanner reached a limit here; more could be read on the command line.", items: limited });
  }
  return out;
}

/** Whether skillaudit itself noted that some content was left out, for S4: the page's own catch is
 *  then not the only word on it. */
export const scannerNotedGaps = (report: Report): boolean =>
  (report.coverage.incomplete?.length ?? 0) > 0 || findingGaps(report).length > 0;

/** A unit that ended without a report, and so without a verdict. */
export type Failure = ScanOutcome["failures"][number];

/** Whether a verdict speaks for everything that was handed over. */
export const isComplete = (report: Report): boolean =>
  gaps(report).length === 0 && findingGaps(report).length === 0 && (report.missed ?? []).length === 0;

/** Blind spots that come from running in a browser. skillaudit does not know about these. */
export const BROWSER_LIMITS: readonly { title: string; text: string }[] = [
  {
    title: "Links in a folder",
    text:
      "A browser leaves symbolic links out of a folder without a word, so they never reach the scanner. A link can point at " +
      "a private file, such as an SSH key. To have links checked, pack the folder as a .tar.gz, which keeps them (a .zip " +
      "usually does not), or scan it with the command line.",
  },
  {
    title: "Files the browser may not read",
    text:
      "When you choose a folder, a browser can leave out subfolders it may not open, and names it cannot read, without a word. " +
      "Compare the number of files in the report with your folder. When a folder is dropped instead, the page notices and says so.",
  },
  {
    title: "File permissions",
    text: "A browser is never told the permissions of a dropped folder or a picked file, so nothing about them is checked.",
  },
  {
    title: "Windows-only hiding places",
    text: "The hidden attribute and alternate data streams stay on the disk and never reach a browser.",
  },
];
