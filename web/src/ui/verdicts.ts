// What each verdict means and what to do about it: skillaudit's own table, in the page's words.
import { VERDICTS, type Report, type Severity, type Verdict } from "../engine/types";

export interface VerdictText {
  /** The answer, as the report's headline. */
  headline: string;
  meaning: string;
  action: string;
}

const TEXT: Record<Verdict, VerdictText> = {
  CRITICAL: {
    headline: "Do not install.",
    meaning: "Strong indicators of malicious or highly dangerous behaviour.",
    action: "Read the attack chains first: they show how the separate findings work together.",
  },
  HIGH: {
    headline: "Review before use.",
    meaning: "Behaviour that needs a human decision, such as remote code, credential access or a permission bypass.",
    action: "Read every flagged line before you let an agent use this skill.",
  },
  MEDIUM: {
    headline: "Check what it asks for.",
    meaning: "Risky but often legitimate, such as pre-approved shell commands, hooks or dependency installs.",
    action: "Check that each item below fits what the skill says it does.",
  },
  LOW: {
    headline: "Nothing significant found.",
    meaning: "Only minor findings. This is not a guarantee of safety.",
    action: "Read the SKILL.md yourself before using it for anything sensitive.",
  },
  CLEAN: {
    headline: "No known malicious pattern was found.",
    meaning: "That is not the same as safe: a new trick, or one that only shows when the skill runs, would not be seen here.",
    action: "Read the SKILL.md yourself before using it for anything sensitive.",
  },
};

export const verdictText = (verdict: Verdict): VerdictText => TEXT[verdict];

/** A verdict that a reader could take as a yes. It must never be shown without what it leaves out. */
export const isReassuring = (verdict: Verdict): boolean => verdict === "LOW" || verdict === "CLEAN";

/** The verdict text for one report, corrected for what this scan actually had to go on. */
export function reportText(report: Report, hasChains: boolean, complete: boolean): VerdictText {
  const text = { ...TEXT[report.verdict] };
  if (report.verdict === "CRITICAL" && !hasChains) {
    text.action = "Start with the critical findings below: each shows the file and the line.";
  }
  // The scanner says why when it weighs a serious finding less because ordinary skills show it too.
  const [, ...why] = report.verdict_detail.split(/(?= Some findings are more serious by themselves)/);
  if (why.length) text.meaning += why.join("");
  if (!complete && isReassuring(report.verdict)) {
    text.action = "Look at what was not checked before you rely on this.";
  }
  if (!complete && report.verdict === "CLEAN") {
    text.headline = "Nothing found in the part that could be read.";
    text.meaning = "Some of this skill was not checked, so this is not a clean result for all of it.";
  }
  if (!complete && report.verdict === "LOW") {
    text.headline = "Nothing significant in the part that could be read.";
    text.meaning = "Some of this skill was not checked, so this verdict does not cover all of it.";
  }
  return text;
}

export const verdictRank = (verdict: Verdict): number => VERDICTS.indexOf(verdict);

/** The severity whose colour a verdict carries. CLEAN has a colour of its own. */
export const verdictSeverity = (verdict: Verdict): Severity | "clean" =>
  verdict === "CLEAN" ? "clean" : (verdict.toLowerCase() as Severity);
