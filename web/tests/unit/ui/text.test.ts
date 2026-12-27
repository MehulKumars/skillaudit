import { describe, expect, test } from "vitest";
import { VERDICTS } from "../../../src/engine/types";
import { findingGaps, gaps, isComplete, scannerNotedGaps } from "../../../src/ui/coverage";
import { downloadName, fileSize, plural, seconds } from "../../../src/ui/format";
import { location, originLabel, unitTitle } from "../../../src/ui/labels";
import { countVerdicts, headline, rankReports } from "../../../src/ui/overview";
import { referenceUrl } from "../../../src/ui/references";
import { reportText, verdictText } from "../../../src/ui/verdicts";
import { makeFinding, makeReport } from "./make";

describe("verdict text", () => {
  test("a critical verdict says not to install", () => {
    expect(reportText(makeReport({ verdict: "CRITICAL" }), true, true)).toMatchObject({
      headline: "Do not install.",
      action: expect.stringContaining("attack chains"),
    });
  });

  test("a critical verdict without chains does not point at chains", () => {
    expect(reportText(makeReport({ verdict: "CRITICAL" }), false, true).action).not.toContain("chain");
  });

  test("no verdict ever calls a skill safe", () => {
    for (const verdict of VERDICTS) {
      for (const complete of [true, false]) {
        const { headline, action } = reportText(makeReport({ verdict }), false, complete);
        expect(`${headline} ${action}`).not.toMatch(/\bsafe\b/i);
      }
    }
    expect(verdictText("CLEAN").meaning).toContain("not the same as safe");
  });

  test("a clean verdict changes when something was not read", () => {
    const text = reportText(makeReport({ verdict: "CLEAN" }), false, false);
    expect(text.headline).toBe("Nothing found in the part that could be read.");
    expect(text.meaning).toContain("not a clean result for all of it");
  });

  test("reading problems do not soften a critical verdict", () => {
    expect(reportText(makeReport({ verdict: "CRITICAL" }), true, false).headline).toBe("Do not install.");
  });
});

describe("coverage", () => {
  test("nothing missing, no gaps", () => {
    expect(gaps(makeReport())).toEqual([]);
  });

  test("every kind of gap is counted", () => {
    const report = makeReport({
      coverage: { partial: ["a"], unreadable: ["b", "c"], encrypted: ["d"], errors: ["cannot read b"] },
    });
    expect(isComplete(report)).toBe(false);
    expect(gaps(report).map((gap) => gap.kind)).toEqual(["encrypted", "unreadable", "partial", "errors"]);
  });

  test("an archive the scanner could not open at all is not shown as fully read (S2)", () => {
    const report = makeReport({ findings: [makeFinding({ rule_id: "ARC-UNSCANNABLE", path: "tool.7z", category: "archive" })] });
    expect(gaps(report)).toEqual([]); // the per-file lists are empty
    expect(findingGaps(report).map((gap) => [gap.kind, gap.items])).toEqual([["unscannable", ["tool.7z"]]]);
    expect(isComplete(report)).toBe(false);
  });

  test("a limit the scanner reached is listed as only-part-read, and the per-file ones are not repeated (S2)", () => {
    const report = makeReport({
      findings: [
        makeFinding({ rule_id: "ARC-NESTING-LIMIT", path: "deep.zip" }),
        makeFinding({ rule_id: "COVERAGE-PARTIAL", path: "big.txt" }), // already in the partial list
      ],
      coverage: { partial: ["big.txt"], incomplete: ["ARC-NESTING-LIMIT", "COVERAGE-PARTIAL"] },
    });
    const kinds = findingGaps(report).map((gap) => [gap.kind, gap.items]);
    expect(kinds).toEqual([["limited", ["deep.zip"]]]); // deep.zip only; big.txt stays in the "Read in part" list
    expect(scannerNotedGaps(report)).toBe(true);
  });

  test("a file that a finding calls partly scanned is named once, whether or not a list names it too", () => {
    const finding = makeFinding({ rule_id: "COVERAGE-PARTIAL", title: "File only partially scanned", path: "a.ipynb" });
    const named = (partial: string[]) => {
      const report = makeReport({ findings: [finding], coverage: { partial, incomplete: ["COVERAGE-PARTIAL"] } });
      expect(isComplete(report)).toBe(false);
      return [...gaps(report), ...findingGaps(report)].flatMap((gap) => gap.items);
    };
    expect(named([])).toEqual(["a.ipynb"]);
    expect(named(["a.ipynb"])).toEqual(["a.ipynb"]);
  });

  test("when the scanner itself noted the gap, the page does not claim its report is silent (S4)", () => {
    expect(scannerNotedGaps(makeReport())).toBe(false);
    expect(scannerNotedGaps(makeReport({ coverage: { incomplete: ["COVERAGE-TREE-INCOMPLETE"] } }))).toBe(true);
  });

  test("a report that the page found a gap in is not complete, and another one of the same name is", () => {
    const part = makeReport({ missed: ["1 file was not checked: a/b.sh."] });
    expect([makeReport({ missed: [] }), part].map(isComplete)).toEqual([true, false]);
  });
});

describe("overview", () => {
  const reports = [
    makeReport({ unit_name: "clean" }),
    makeReport({ unit_name: "scan (files outside skills)", verdict: "CRITICAL", risk_score: 100 }),
    makeReport({ unit_name: "bad", verdict: "CRITICAL", risk_score: 90 }),
    makeReport({ unit_name: "worse", verdict: "CRITICAL", risk_score: 95 }),
    makeReport({ unit_name: "noisy", verdict: "MEDIUM", risk_score: 97 }),
  ];

  const ranked = rankReports(reports);

  test("ranks by verdict, then risk, with files outside skills last, and keeps each report's own position", () => {
    expect(ranked.map(({ report, index }) => [report.unit_name, index])).toEqual([
      ["worse", 3],
      ["bad", 2],
      ["noisy", 4],
      ["clean", 0],
      ["scan (files outside skills)", 1],
    ]);
  });

  test("the headline counts the worst verdict", () => {
    expect(countVerdicts(ranked).map(({ verdict, count }) => [verdict, count])).toEqual([["CRITICAL", 3], ["MEDIUM", 1], ["CLEAN", 1]]);
    expect(headline(ranked)).toEqual({ count: 3, text: "should not be installed." });
  });

  test("a clean verdict for part of a skill is not counted, ranked or described as a clean one", () => {
    const clean = [makeReport({ unit_name: "a" }), makeReport({ unit_name: "b" })];
    expect(headline(rankReports(clean)).text).toContain("not a proof of safety");

    const partly = rankReports([clean[0]!, makeReport({ unit_name: "b", missed: ["1 file was not checked: x."] })]);
    expect(partly.map(({ report }) => report.unit_name)).toEqual(["b", "a"]);
    expect(countVerdicts(partly)).toEqual([
      { verdict: "CLEAN", complete: false, count: 1 },
      { verdict: "CLEAN", complete: true, count: 1 },
    ]);
    expect(headline(partly).text).toBe("show nothing significant in the part that could be read.");
  });
});

describe("references", () => {
  test.each([
    ["ATT&CK T1105", "https://attack.mitre.org/techniques/T1105/"],
    ["ATT&CK T1056.002", "https://attack.mitre.org/techniques/T1056/002/"],
    ["ATLAS AML.T0051", "https://atlas.mitre.org/techniques/AML.T0051"],
    ["OWASP LLM06", "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"],
    ["OWASP ASI05", "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"],
    ["OWASP AST10", "https://owasp.org/www-project-agentic-skills-top-10/ast10.html"],
    ["CVE-2021-42574", "https://www.cve.org/CVERecord?id=CVE-2021-42574"],
  ])("%s has a page", (reference, url) => {
    expect(referenceUrl(reference)).toBe(url);
  });

  test.each([
    "javascript:alert(1)",
    "https://evil.example/ATT&CK T1105",
    "ATT&CK T1105/../../evil",
    "ATT&CK T1105\nhttps://evil.example",
    "OWASP LLM11",
    "CVE-2021-42574?x=1",
    "",
  ])("%j does not become a link", (reference) => {
    expect(referenceUrl(reference)).toBeNull();
  });
});

describe("names of downloaded files", () => {
  test.each([
    ["notes-organizer", "skillaudit-notes-organizer.json"],
    ["../../etc/passwd", "skillaudit-etc-passwd.json"],
    ["report\u202efdp.exe", "skillaudit-report-fdp.exe.json"],
    ["  .hidden  ", "skillaudit-hidden.json"],
    ["שלום", "skillaudit-report.json"],
    ["a".repeat(500), `skillaudit-${"a".repeat(60)}.json`],
  ])("%j", (name, expected) => {
    expect(downloadName(name, "json")).toBe(expected);
  });
});

test("small helpers", () => {
  expect(plural(1, "file")).toBe("1 file");
  expect(plural(1200, "file")).toBe("1,200 files");
  expect(fileSize(1)).toBe("1 byte");
  expect(fileSize(2048)).toBe("2.0 KB");
  expect(seconds(0)).toBe("under 0.01 s");
  expect(seconds(1234)).toBe("1.23 s");
  expect(location({ path: "(skill)", line: 0 })).toBe("The whole skill");
  expect(location({ path: "a.py", line: 3 })).toBe("a.py:3");
  expect(originLabel("decoded:base64")).toBe("inside text decoded from base64");
  expect(originLabel("file")).toBe("");
  expect(unitTitle({ unit_name: "scan (files outside skills)" })).toBe("Files outside any skill");
  expect(unitTitle({ unit_name: "scan (files outside skills)", outside: false })).toBe("scan (files outside skills)");
  expect(unitTitle({ unit_name: "a real skill", outside: true })).toBe("Files outside any skill");
});
