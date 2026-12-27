// Small, typed stand-ins for what the scanner returns. The strings are invented for the tests.
import { SEVERITIES, type Finding, type Report, type ScanOutcome, type Severity } from "../../../src/engine/types";

let made = 0;

export function makeFinding(part: Partial<Finding> = {}): Finding {
  made += 1;
  return {
    rule_id: "TEST-RULE",
    title: `Finding ${made}`,
    severity: "medium",
    category: "network",
    path: "SKILL.md",
    line: 1,
    column: 1,
    confidence: "high",
    snippet: "",
    message: "",
    evidence: [],
    origin: "file",
    remediation: "",
    references: [],
    capabilities: [],
    tags: [],
    occurrences: 1,
    fingerprint: `fp${made}`,
    ...part,
  };
}

const NOTHING_MISSING: Report["coverage"] = {
  files: 1,
  partial: [],
  unreadable: [],
  encrypted: [],
  errors: [],
  limitations: ["Static analysis only: nothing was executed."],
};

export function makeReport(part: Partial<Omit<Report, "coverage">> & { coverage?: Partial<Report["coverage"]> } = {}): Report {
  const findings = part.findings ?? [];
  const by_severity = Object.fromEntries(
    SEVERITIES.map((severity) => [severity, findings.filter((f) => f.severity === severity).length]),
  ) as Record<Severity, number>;
  return {
    schema: "skillaudit-report/1",
    tool: "skillaudit",
    version: "0.0.0-test",
    unit_name: "test-skill",
    is_skill: true,
    verdict: "CLEAN",
    verdict_detail: "",
    risk_score: 0,
    duration_s: 0.1,
    stats: { by_severity, total_findings: findings.length },
    skill: { manifests: [] },
    files: [],
    capabilities: {},
    ...part,
    findings,
    coverage: { ...NOTHING_MISSING, ...part.coverage },
  };
}

export const makeOutcome = (reports: Report[], failures: ScanOutcome["failures"] = []): ScanOutcome => ({
  reports,
  failures,
  scanMs: 120,
  environment: { python: "3.0-test", pyodide: "0-test", skillaudit: "0.0.0-test" },
});

/** Characters that lie about text, written as escapes so that this file does not contain them. */
export const RTL_OVERRIDE = "\u202e";
export const ZERO_WIDTH = "\u200b";
export const HOSTILE = `<img src=x onerror="document.title='owned'">${RTL_OVERRIDE}fdp.exe`;
