import { describe, expect, test } from "vitest";
import {
  applyFilter,
  bySeverity,
  countBySeverity,
  groupFindings,
  NO_FILTER,
  parseEvidence,
  takeFindings,
} from "../../../src/ui/findings";
import { makeFinding } from "./make";

const findings = [
  makeFinding({ title: "Low one", severity: "low", path: "b.py" }),
  makeFinding({ title: "Critical, unsure", severity: "critical", confidence: "low", path: "a.py" }),
  makeFinding({ title: "Critical, sure", severity: "critical", path: "b.py", snippet: "curl | bash" }),
  makeFinding({ title: "High one", severity: "high", path: "(skill)", line: 0 }),
];
const titles = (list: { title: string }[]) => list.map((f) => f.title);

describe("order", () => {
  test("most severe first, then most certain", () => {
    expect(titles(bySeverity(findings))).toEqual(["Critical, sure", "Critical, unsure", "High one", "Low one"]);
  });

  test("findings that tie keep the scanner's order", () => {
    const tied = [makeFinding({ title: "first" }), makeFinding({ title: "second" }), makeFinding({ title: "third" })];
    expect(titles(bySeverity(tied))).toEqual(["first", "second", "third"]);
  });
});

describe("filter", () => {
  test("no filter shows everything", () => {
    expect(applyFilter(findings, NO_FILTER)).toHaveLength(4);
  });

  test("by severity, by file, and both together", () => {
    expect(titles(applyFilter(findings, { ...NO_FILTER, severities: ["critical", "low"] }))).toHaveLength(3);
    expect(titles(applyFilter(findings, { ...NO_FILTER, path: "b.py" }))).toEqual(["Low one", "Critical, sure"]);
    expect(titles(applyFilter(findings, { ...NO_FILTER, severities: ["critical"], path: "b.py" }))).toEqual(["Critical, sure"]);
  });

  test("search needs every word, in any order and any letter case, and looks inside snippets", () => {
    expect(titles(applyFilter(findings, { ...NO_FILTER, query: "BASH  critical" }))).toEqual(["Critical, sure"]);
    expect(applyFilter(findings, { ...NO_FILTER, query: "bash unsure" })).toEqual([]);
  });

  test("search treats what is typed as text, not as a pattern", () => {
    expect(applyFilter(findings, { ...NO_FILTER, query: ".*" })).toEqual([]);
    expect(() => applyFilter(findings, { ...NO_FILTER, query: "([" })).not.toThrow();
  });

  test("search finds a hidden character by the marker shown for it", () => {
    const hidden = makeFinding({ title: "Trick", path: "report\u202efdp.exe" });
    expect(applyFilter([hidden], { ...NO_FILTER, query: "u+202e" })).toEqual([hidden]);
  });
});

describe("groups", () => {
  test("by severity, worst first", () => {
    expect(groupFindings(findings, "severity").map((g) => [g.severity, g.total])).toEqual([
      ["critical", 2],
      ["high", 1],
      ["low", 1],
    ]);
  });

  test("by file, the file with the worst finding first, and the whole skill as a group of its own", () => {
    expect(groupFindings(findings, "file").map((g) => [g.path, g.total])).toEqual([
      ["b.py", 2],
      ["a.py", 1],
      ["", 1],
    ]);
  });

  test("cutting a long list keeps the full count of a group", () => {
    const cut = takeFindings(groupFindings(findings, "severity"), 1);
    expect(cut).toHaveLength(1);
    expect(cut[0]?.findings).toHaveLength(1);
    expect(cut[0]?.total).toBe(2);
  });
});

test("counts every severity, also those that do not occur", () => {
  expect(countBySeverity(findings)).toEqual({ critical: 2, high: 1, medium: 0, low: 1, info: 0 });
});

describe("evidence of an attack chain", () => {
  test("is read back into its parts", () => {
    expect(parseEvidence("CRED-SSH [high] tools.json:1 - Access to SSH keys")).toEqual({
      ruleId: "CRED-SSH",
      severity: "high",
      text: "tools.json:1 - Access to SSH keys",
    });
  });

  test("anything else is left as it is", () => {
    expect(parseEvidence("at line 8 col 30 (98 chars)")).toBeNull();
    expect(parseEvidence("CRED-SSH [deadly] x")).toBeNull();
  });
});
