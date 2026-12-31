// How telling a finding is, measured: in how many ordinary and in how many malicious skills its rule
// fired. rule-evidence.json is made by benchmark/evidence.py in the skillaudit repository, on skills
// that nobody read to write a rule. docs/ASSURANCE.md says what that leaves open.
import { VERDICTS, type Finding, type Verdict } from "../engine/types";
import { bySeverity, isChain } from "./findings";
import data from "./rule-evidence.json";

export interface Side {
  skills: number;
  verdicts: Record<Verdict, number>;
}
export interface Evidence {
  ordinary: Side;
  malicious: Side;
  /**
   * "RULE-ID severity": ordinary skills with it, malicious skills with it. The severity belongs to the key, because the
   * same rule is milder where the scanner knows more: piping an official installer into a shell is not the same finding
   * as piping an unknown address.
   */
  rules: Record<string, number[]>;
}
export const EVIDENCE: Evidence = data;

export type Weight = "strong" | "some" | "weak" | "unknown";

export interface Weighed {
  ruleId: string;
  finding: Finding;
  /** Share of the skills on each side, 0 to 1. */
  ordinary: number;
  malicious: number;
  /** Counts, for the words beside the drawing. */
  seen: [ordinary: number, malicious: number];
  weight: Weight;
}

/** With fewer sightings than this, nobody can say anything about a rule. */
const ENOUGH = 8;

/**
 * How much more often a rule fires on malicious skills. Half a sighting is added to both sides, the usual way to keep a
 * rule that was never seen on one side from counting as certain.
 */
export function weigh(finding: Finding, evidence: Evidence = EVIDENCE): Weighed {
  const { ordinary, malicious, rules } = evidence;
  const key = `${finding.rule_id} ${finding.severity}`;
  const [a = 0, b = 0] = Object.hasOwn(rules, key) ? rules[key]! : [];
  const ratio = ((b + 0.5) / (malicious.skills + 1)) / ((a + 0.5) / (ordinary.skills + 1));
  const weight = a + b < ENOUGH ? "unknown" : ratio >= 8 ? "strong" : ratio >= 2 ? "some" : "weak";
  return { ruleId: finding.rule_id, finding, ordinary: a / ordinary.skills, malicious: b / malicious.skills, seen: [a, b], weight };
}

/** Each rule of a report once, at its worst, most severe first. */
export function weighAll(findings: readonly Finding[], evidence: Evidence = EVIDENCE): Weighed[] {
  const rules = new Map<string, Finding>();
  for (const finding of bySeverity(findings)) {
    if (!isChain(finding) && finding.severity !== "info" && !rules.has(finding.rule_id)) rules.set(finding.rule_id, finding);
  }
  return [...rules.values()].map((finding) => weigh(finding, evidence));
}

/** A hundred squares: how many of a hundred skills got each verdict. Rounded so that they add up to exactly 100. */
export function inHundred({ skills, verdicts }: Side): Record<Verdict, number> {
  const exact = VERDICTS.map((verdict) => (100 * verdicts[verdict]) / skills);
  const whole = exact.map(Math.floor);
  const order = exact.map((_, i) => i).sort((a, b) => exact[b]! - whole[b]! - (exact[a]! - whole[a]!));
  for (let left = 100 - whole.reduce((sum, n) => sum + n, 0), i = 0; left > 0; left -= 1, i += 1) whole[order[i]!]! += 1;
  return Object.fromEntries(VERDICTS.map((verdict, i) => [verdict, whole[i]!])) as Record<Verdict, number>;
}

/** Where a share stands on the scale: 0.1 % at the left end, 100 % at the right, each step ten times the one before. */
export const onScale = (share: number): number => (share <= 0 ? 0 : Math.min(1, Math.max(0.02, (Math.log10(share) + 3) / 3)));
