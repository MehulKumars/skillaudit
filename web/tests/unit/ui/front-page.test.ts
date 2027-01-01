// The front page's drawings rest on data. This keeps them true to it.
import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { ATTACKS, PLACES } from "../../../src/ui/components/Attacks";
import { rightAlarms } from "../../../src/ui/components/Numbers";
import { range, SCOREBOARD, SCOREBOARD_SKILLS } from "../../../src/ui/scoreboard";

test("the scoreboard shows what the benchmark measured", () => {
  const page = readFileSync("../benchmark/results/scoreboard-2027-01.md", "utf8");
  const rows: Record<string, string> = {
    skillaudit: "skillaudit",
    Cisco: "cisco-ai-skill-scanner, without the optional rule packs",
    "Cisco, all rules on": "cisco-ai-skill-scanner, with both optional rule packs",
    SkillSpector: "skillspector, by its risk score",
    SkillFortify: "skillfortify",
  };
  for (const { name, at } of SCOREBOARD) {
    const cells = page.split("\n").find((line) => line.startsWith(`| ${rows[name]} |`))?.split("|").map((cell) => parseFloat(cell));
    expect([cells?.[2], cells?.[3], cells?.[4], cells?.[5]], name).toEqual([at.HIGH.caught, at.MEDIUM.caught, at.HIGH.alarms, at.MEDIUM.alarms]);
  }
  for (const kind of ["Malicious", "Ordinary"]) expect(page).toContain(`- ${kind} samples: ${SCOREBOARD_SKILLS} of `);
});

test("every step of an attack goes from one place on the map to another", () => {
  for (const { title, steps } of ATTACKS) {
    for (const [from, to] of steps) {
      expect(Object.keys(PLACES), title).toEqual(expect.arrayContaining([from, to]));
      expect(from).not.toBe(to);
    }
  }
});

test("the ranges are those of the published table, and an alarm is worth what it says", () => {
  // The table: 75.2% (67.0 to 81.9), 7.2% (3.8 to 13.1).
  expect(range(75.2).map((value) => value.toFixed(1))).toEqual(["67.0", "81.9"]);
  expect(range(7.2).map((value) => value.toFixed(1))).toEqual(["3.8", "13.1"]);
  // 100 malicious among 10,000: 72.1 alarms are right, and 5.7% of the 9,900 others, 564.3, are not.
  expect(rightAlarms(0.721, 0.057)).toBeCloseTo((100 * 72.1) / (72.1 + 564.3), 5);
});
