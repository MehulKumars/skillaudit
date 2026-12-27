// Where each finding stands in an attack, and the way a chain takes through the files. Everything in
// the drawing comes from here, so what it shows can be tested without looking at it.
import type { Finding, Severity } from "../engine/types";
import { bySeverity, isChain, severityRank } from "./findings";
import { isWholeSkill } from "./labels";

/** The stages of an attack, in the order in which they happen. */
export const STAGES = [
  { name: "Lure", meaning: "Wins your trust, or the agent's", categories: ["social-engineering", "prompt-injection", "manifest", "known-ioc", "supply-chain"] },
  { name: "Hide", meaning: "Keeps itself out of sight", categories: ["hidden-content", "unicode", "obfuscation", "concealment", "defense-evasion", "sandbox-evasion", "binary", "archive", "filesystem"] },
  { name: "Run", meaning: "Starts a command or a program", categories: ["remote-exec", "dynamic-exec", "autorun", "reverse-shell", "excessive-agency", "privilege-escalation"] },
  { name: "Reach", meaning: "Gets at keys, secrets or your machine", categories: ["credential-access", "secrets", "recon", "crypto-theft"] },
  { name: "Send", meaning: "Takes data out, or does damage", categories: ["exfiltration", "network", "destructive", "cryptomining", "financial"] },
  { name: "Stay", meaning: "Comes back later", categories: ["persistence", "agent-tampering"] },
] as const;

const STAGE_OF = new Map<string, number>(STAGES.flatMap(({ categories }, stage) => categories.map((name) => [name, stage] as const)));

/** The stage of a finding, or -1: a chain is made of findings that have stages, and has none itself. */
export const stageOf = (finding: Finding): number => STAGE_OF.get(finding.category) ?? -1;

/** The findings of one file that belong to one stage. */
export interface Station {
  severity: Severity;
  /** Most severe first. */
  findings: Finding[];
}

export interface Row {
  /** "" for the skill as a whole. */
  path: string;
  /** One place per stage. */
  stations: (Station | null)[];
}

export interface Stop {
  row: number;
  stage: number;
}

export interface Route {
  title: string;
  severity: Severity;
  /** From left to right. */
  stops: Stop[];
  /** The SKILL.md that tells the agent to run the first stop's file, when that is how the chain begins. */
  start: Stop | null;
}

export interface AttackMap {
  rows: Row[];
  routes: Route[];
  /** Files with findings that did not fit. */
  moreFiles: number;
}

const MAX_ROWS = 8;
const pathOf = (finding: Finding): string => (isWholeSkill(finding.path) ? "" : finding.path);
const isManifest = (path: string): boolean => /(^|\/)skill\.md$/i.test(path);

/**
 * A chain names its parts as "RULE-ID [severity] file:line - title", as "RULE-ID [severity] line 11 - title" when the
 * file is clear, and sometimes without the severity. Returns the finding that is meant, or null.
 */
export function findEvidence(line: string, findings: readonly Finding[]): Finding | null {
  const match = /^([A-Z][A-Z0-9-]+)(?: \[[a-z]+\])? (?:line (\d+)|(.+?):(\d+))(?= - | via |$)/s.exec(line);
  if (!match) return null;
  const [, rule, bareLine, path, pathLine] = match;
  const at = Number(bareLine ?? pathLine);
  return findings.find((f) => f.rule_id === rule && f.line === at && (path === undefined || f.path === path)) ?? null;
}

export function attackMap(all: readonly Finding[]): AttackMap {
  const staged = bySeverity(all.filter((finding) => stageOf(finding) >= 0));
  const files = new Map<string, Finding[]>();
  for (const finding of staged) {
    const path = pathOf(finding);
    const list = files.get(path);
    if (list) list.push(finding);
    else files.set(path, [finding]);
  }

  const chains = all.filter(isChain).map((chain) => {
    const parts = chain.evidence.map((line) => findEvidence(line, staged)).filter((part) => part !== null);
    // This chain begins with a SKILL.md that has the agent run a script. The page itself can look harmless.
    const start = chain.rule_id === "CHAIN-SKILLJECT" && parts.every((part) => pathOf(part) !== chain.path) ? chain.path : null;
    if (start !== null && parts.length > 0 && !files.has(start)) files.set(start, []);
    return { chain, parts, start };
  });

  const inChain = new Set(chains.flatMap(({ parts, start }) => [...parts.map(pathOf), ...(start === null ? [] : [start])]));
  const paths = [...files.keys()].sort(
    (a, b) =>
      Number(isManifest(b)) - Number(isManifest(a)) ||
      Number(inChain.has(b)) - Number(inChain.has(a)) ||
      severityRank(files.get(a)![0]?.severity ?? "info") - severityRank(files.get(b)![0]?.severity ?? "info") ||
      files.get(b)!.length - files.get(a)!.length ||
      a.localeCompare(b),
  );
  const shown = paths.slice(0, MAX_ROWS);
  const rows = shown.map((path) => ({
    path,
    stations: STAGES.map((_, stage) => {
      const findings = files.get(path)!.filter((finding) => stageOf(finding) === stage);
      return findings[0] ? { severity: findings[0].severity, findings } : null;
    }),
  }));

  const routes: Route[] = [];
  for (const { chain, parts, start } of chains) {
    const stops = new Map<string, Stop>();
    for (const part of parts) {
      const stop = { row: shown.indexOf(pathOf(part)), stage: stageOf(part) };
      if (stop.row >= 0) stops.set(`${stop.stage}:${stop.row}`, stop);
    }
    const sorted = [...stops.values()].sort((a, b) => a.stage - b.stage || a.row - b.row);
    const startRow = start === null ? -1 : shown.indexOf(start);
    if (sorted.length + Number(startRow >= 0) < 2) continue; // a line needs two ends
    routes.push({ title: chain.title, severity: chain.severity, stops: sorted, start: startRow >= 0 ? { row: startRow, stage: 0 } : null });
  }
  return { rows, routes, moreFiles: paths.length - shown.length };
}

/** The worst severity of each stage in a whole report, for the small strip in a table of skills. */
export const stageSeverities = (findings: readonly Finding[]): (Severity | null)[] =>
  STAGES.map((_, stage) => bySeverity(findings.filter((finding) => stageOf(finding) === stage))[0]?.severity ?? null);
