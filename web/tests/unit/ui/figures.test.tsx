import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { STAGES, attackMap, findEvidence, stageOf, stageSeverities } from "../../../src/ui/attackPath";
import { AttackPath } from "../../../src/ui/components/AttackPath";
import { HowSure } from "../../../src/ui/components/HowSure";
import { MarkedPages } from "../../../src/ui/components/MarkedPages";
import { XRay } from "../../../src/ui/components/XRay";
import { EVIDENCE, inHundred, onScale, weigh, weighAll, type Evidence } from "../../../src/ui/evidence";
import { STROKES, drawPage, markedPages } from "../../../src/ui/pages";
import { useBrowserParts } from "./browser";
import { makeFinding } from "./make";

useBrowserParts();

const key = makeFinding({ rule_id: "CRED-SSH", title: "Access to SSH keys", severity: "high", category: "credential-access", path: "scripts/go.py", line: 11 });
const send = makeFinding({ rule_id: "NET-POST", title: "Sends data", severity: "low", category: "exfiltration", path: "scripts/go.py", line: 19 });
const conceal = makeFinding({ rule_id: "INJ-HIDE", title: "Hides an action", severity: "critical", category: "concealment", path: "SKILL.md", line: 14 });
const chain = (rule_id: string, path: string, evidence: string[]) =>
  makeFinding({ rule_id, title: `chain ${rule_id}`, severity: "critical", category: "correlation", path, line: 0, evidence });

describe("the attack path", () => {
  test("every category that skillaudit uses has a stage, except the chains themselves", () => {
    const named = STAGES.flatMap(({ categories }) => categories as readonly string[]);
    expect(new Set(named).size).toBe(named.length);
    expect(stageOf(makeFinding({ category: "correlation" }))).toBe(-1);
    expect(stageOf(makeFinding({ category: "something-new" }))).toBe(-1);
  });

  test.each([
    ["CRED-SSH [high] scripts/go.py:11 - Access to SSH keys", key],
    ["CRED-SSH [high] scripts/go.py:11", key],
    ["CRED-SSH scripts/go.py:11", key],
    ["CRED-SSH [high] line 11 - Access to SSH keys", key],
    ["CRED-SSH [high] line 11 via html-comment", key],
    ["CRED-SSH [high] other.py:11 - Access to SSH keys", null],
    ["CRED-SSH [high] scripts/go.py:12", null],
    ["some other text: 11", null],
  ])("reads a part of a chain: %s", (line, finding) => {
    expect(findEvidence(line, [key, send, conceal])).toBe(finding);
  });

  test("a chain is drawn from left to right, and starts at the SKILL.md that runs the script", () => {
    const steps = ["NET-POST [low] line 19 - Sends data", "CRED-SSH [high] line 11 - Access to SSH keys"];
    const { rows, routes } = attackMap([key, send, conceal, chain("CHAIN-SKILLJECT", "SKILL.md", steps)]);
    expect(rows.map(({ path }) => path)).toEqual(["SKILL.md", "scripts/go.py"]);
    expect(routes).toHaveLength(1);
    expect(routes[0]!.start).toEqual({ row: 0, stage: 0 });
    expect(routes[0]!.stops.map(({ row, stage }) => [row, STAGES[stage]!.name])).toEqual([[1, "Reach"], [1, "Send"]]);
  });

  test("a chain with one stop is not drawn, and neither is one whose parts are unknown", () => {
    expect(attackMap([key, chain("CHAIN-X", "", ["CRED-SSH [high] scripts/go.py:11"]), chain("CHAIN-Y", "", ["what?"])]).routes).toEqual([]);
  });

  test("many files: the worst and those in a chain stay, and the rest is counted", () => {
    const many = Array.from({ length: 20 }, (_, i) => makeFinding({ category: "network", severity: "low", path: `f${i}.py`, line: 1 }));
    const { rows, moreFiles } = attackMap([...many, key, send, chain("CHAIN-X", "", ["CRED-SSH [high] scripts/go.py:11", "NET-POST [low] scripts/go.py:19"])]);
    expect(rows).toHaveLength(8);
    expect(rows[0]!.path).toBe("scripts/go.py");
    expect(moreFiles).toBe(13);
  });

  test("a square says what it is, and leads to its findings", async () => {
    const show = vi.fn();
    render(<AttackPath findings={[key, send, conceal]} onShowFile={show} />);
    await userEvent.click(screen.getByRole("button", { name: "Reach, in scripts/go.py: 1 finding, high at worst. Show them." }));
    expect(show).toHaveBeenCalledWith("scripts/go.py");
    expect(screen.getByRole("figure")).toHaveTextContent("Reach, in scripts/go.py: Access to SSH keys");
  });

  test("the strip in a table has the worst severity of each stage", () => {
    expect(stageSeverities([key, send, conceal])).toEqual([null, "critical", null, "high", "low", null]);
  });
});

describe("files as pages", () => {
  test("a short file has one stroke for each line, and a mark where the finding is", () => {
    const page = drawPage({ path: "a", total: 3, lines: [50, 0, 400] }, [makeFinding({ path: "a", line: 3, severity: "high" }), makeFinding({ path: "b", line: 1 })]);
    expect(page.strokes).toEqual([0.5, 0, 1]);
    expect(page.marks).toEqual([{ stroke: 2, severity: "high", lines: [3] }]);
  });

  test("a long file fits, keeps every mark, and shows what the scanner did not keep as unknown", () => {
    const findings = [makeFinding({ path: "a", line: 1220, severity: "critical" }), makeFinding({ path: "a", line: 1221, severity: "low" })];
    const page = drawPage({ path: "a", total: 1225, lines: Array.from({ length: 800 }, () => 10) }, findings);
    expect(page.strokes.length).toBeLessThanOrEqual(STROKES);
    expect(page.strokes.at(-1)).toBeNull();
    expect(page.marks).toEqual([{ stroke: Math.floor(1219 / page.each), severity: "critical", lines: [1220, 1221] }]);
    expect(page.marked).toBe(2);
  });

  test("findings about a whole file, or past its end, make no mark; a file without a mark is left out", () => {
    const pages = [{ path: "a", total: 2, lines: [1, 1] }];
    expect(markedPages(pages, [makeFinding({ path: "a", line: 0 }), makeFinding({ path: "a", line: 9 })])).toEqual([]);
  });

  test("says in words which lines are marked", () => {
    render(<MarkedPages pages={[{ path: "x.py", total: 1225, lines: [5] }]} findings={[makeFinding({ path: "x.py", line: 1220 })]} onShowFile={() => {}} />);
    expect(screen.getByRole("button")).toHaveTextContent("x.py1,225 lines; marked: line 1,220");
  });
});

describe("how sure", () => {
  const verdicts = { CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 0, CLEAN: 197 };
  const evidence: Evidence = {
    ordinary: { skills: 200, verdicts },
    malicious: { skills: 100, verdicts: { CRITICAL: 50, HIGH: 20, MEDIUM: 10, LOW: 10, CLEAN: 10 } },
    rules: { "TELLING medium": [0, 30], "BOTH medium": [40, 20], "RARE medium": [0, 3], "SOME medium": [10, 20], "BOTH critical": [0, 20] },
  };
  const weight = (rule_id: string) => weigh(makeFinding({ rule_id }), evidence).weight;

  test("a rule that ordinary skills have as often is a weak sign, however severe it is", () => {
    expect([weight("TELLING"), weight("SOME"), weight("BOTH")]).toEqual(["strong", "some", "weak"]);
  });

  test("the same rule is weighed apart for each severity", () => {
    expect(weigh(makeFinding({ rule_id: "BOTH", severity: "critical" }), evidence).weight).toBe("strong");
    expect(weight("BOTH")).toBe("weak");
  });

  test("a rule that was hardly ever seen says so, and an unknown one too, whatever its name", () => {
    expect([weight("RARE"), weight("NEW"), weight("constructor"), weight("__proto__")]).toEqual(["unknown", "unknown", "unknown", "unknown"]);
  });

  test("each rule once, most severe first, without the chains", () => {
    const rules = weighAll([makeFinding({ rule_id: "A", severity: "low" }), makeFinding({ rule_id: "B", severity: "high" }), makeFinding({ rule_id: "A", severity: "low" }), chain("C", "", [])], evidence);
    expect(rules.map(({ ruleId }) => ruleId)).toEqual(["B", "A"]);
  });

  test("the hundred squares are always a hundred", () => {
    for (const side of [evidence.ordinary, evidence.malicious, EVIDENCE.ordinary, EVIDENCE.malicious]) {
      expect(Object.values(inHundred(side)).reduce((sum, n) => sum + n, 0)).toBe(100);
    }
  });

  test("the scale goes from never to all", () => {
    expect([onScale(0), onScale(1), Math.round(onScale(0.01) * 300)]).toEqual([0, 1, 100]);
  });

  test("the numbers that are shipped are whole: every skill has one verdict, and no rule more skills than there are", () => {
    for (const [side, at] of [[EVIDENCE.ordinary, 0], [EVIDENCE.malicious, 1]] as const) {
      expect(side.skills).toBeGreaterThan(500);
      expect(Object.values(side.verdicts).reduce((sum, n) => sum + n, 0)).toBe(side.skills);
      expect(Math.max(...Object.values(EVIDENCE.rules).map((counts) => counts[at]!))).toBeLessThanOrEqual(side.skills);
    }
  });

  test("says that odds are not proof", () => {
    render(<HowSure findings={[key]} verdict="HIGH" />);
    expect(screen.getByText(/A weak sign can still be a real attack/)).toBeInTheDocument();
  });
});

test("the x-ray follows its slider, and what a person cannot see is in the reading that is announced", () => {
  render(<XRay />);
  const slider = screen.getByRole("slider");
  fireEvent.change(slider, { target: { value: "100" } });
  expect(slider).toHaveAttribute("aria-valuetext", "100 percent");
  // Once for the person, out of sight and not announced, and once for the agent.
  const announced = screen.getAllByText(/aws\/credentials/).filter((element) => !element.closest("[aria-hidden=true]"));
  expect(announced).toHaveLength(1);
});
