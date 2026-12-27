// The contract between the page and the scanner. The page knows nothing about Python, Pyodide or
// the worker; the engine knows nothing about React. Both sides import only from this file.

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const VERDICTS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"] as const;
export type Verdict = (typeof VERDICTS)[number];

/**
 * One finding of a skillaudit report (schema skillaudit-report/1), field names unchanged.
 * Every string can hold text written by the author of a malicious skill: show it as text, never as
 * HTML, and pass names and paths through visible() first.
 */
export interface Finding {
  rule_id: string;
  title: string;
  severity: Severity;
  category: string;
  /** Relative to the scanned folder. "" or "(skill)" for findings about the whole skill. */
  path: string;
  /** 0 when the finding is about a whole file. */
  line: number;
  column: number;
  confidence: "low" | "medium" | "high";
  snippet: string;
  message: string;
  evidence: string[];
  origin: string;
  remediation: string;
  references: string[];
  capabilities: string[];
  tags: string[];
  occurrences: number;
  fingerprint: string;
}

export interface FileRecord {
  path: string;
  kind: string;
  size: number;
  sha256: string;
  is_text: boolean;
  surface: string;
  flags: string[];
  max_severity: Severity | "";
  finding_count: number;
}

/** The outline of a text file. */
export interface Page {
  path: string;
  /** Lines in the file. `lines` can be shorter, because skillaudit keeps the first 800. */
  total: number;
  /** Characters in each line, from the first. */
  lines: number[];
}

export interface Manifest {
  name?: string;
  description?: string;
  path: string;
}

/** The parts of a report the page reads. The full JSON is available through Engine.exportReport. */
export interface Report {
  schema: string;
  tool: string;
  version: string;
  unit_name: string;
  is_skill: boolean;
  verdict: Verdict;
  verdict_detail: string;
  /** Set by the page from the scan, not by skillaudit: the unit skillaudit made for files that
   *  belong to no skill folder. Decided by data (it excludes the skill folders), never by the name,
   *  so a real skill called "x (files outside skills)" is not mistaken for it. */
  outside?: boolean;
  /** Set by the page, not by skillaudit: what was not checked although this report does not say so. */
  missed?: string[];
  /** Set by the page from the text that skillaudit keeps: how long each line of a file is, to draw it small. */
  pages?: Page[];
  risk_score: number;
  duration_s: number;
  stats: { by_severity: Record<Severity, number>; total_findings: number; omitted_findings?: number };
  skill: { manifests: Manifest[] };
  files: FileRecord[];
  findings: Finding[];
  capabilities: Record<string, string[]>;
  coverage: {
    files: number;
    partial: string[];
    unreadable: string[];
    encrypted: string[];
    errors: string[];
    limitations: string[];
    /** skillaudit 1.1.0: the sorted rule ids that made the result incomplete (content it could open
     *  with other settings or permissions). Older reports do not have it. */
    incomplete?: string[];
  };
}

/** What a visitor hands over, already read into memory. */
export type ScanInput =
  /** A dropped or picked folder, loose files, or pasted SKILL.md text (one file named SKILL.md). */
  | { kind: "files"; name: string; files: { path: string; bytes: Uint8Array }[] }
  /** A .zip / .skill / .tar.gz, handed to skillaudit unopened so its archive checks still run. */
  | { kind: "archive"; name: string; bytes: Uint8Array };

export type Progress =
  /** total is 0 while the size is not known yet. */
  | { stage: "loading"; loadedBytes: number; totalBytes: number }
  | { stage: "starting" }
  | { stage: "preparing" }
  | { stage: "scanning"; done: number; total: number; unit: string };

export type ExportFormat = "json" | "sarif" | "md" | "html";

export interface ScanOutcome {
  /** One per skill found, in skillaudit's order. A scan always yields at least one. */
  reports: Report[];
  /** Units that ended without a report. The page must show these. Names are not unique: an author chooses them. */
  failures: { unit: string; message: string }[];
  scanMs: number;
  environment: { python: string; pyodide: string; skillaudit: string };
}

export type EngineErrorCode =
  | "load-failed" // the scanner could not be downloaded or started
  | "nothing-to-scan" // no files
  | "scan-failed" // Python raised, or the worker died (for example out of memory)
  | "cancelled";

export class EngineError extends Error {
  readonly code: EngineErrorCode;
  constructor(code: EngineErrorCode, message: string) {
    super(message);
    this.name = "EngineError";
    this.code = code;
  }
}

export interface Engine {
  /** Start downloading before the visitor scans (for example when they pick a file). Optional. */
  preload(): void;
  /** Rejects with EngineError. Only one scan at a time; a second call while one runs rejects. */
  scan(input: ScanInput, onProgress?: (p: Progress) => void): Promise<ScanOutcome>;
  /** Text of a report from the last finished scan, produced by skillaudit itself. */
  exportReport(reportIndex: number, format: ExportFormat): Promise<string>;
  /** Stop the running scan. The next scan starts a fresh worker. */
  cancel(): void;
}
