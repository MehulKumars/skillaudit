// The front page's drawings rest on data. This keeps them true to it.
import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { ATTACKS, PLACES } from "../../../src/ui/components/Attacks";
import { SCOREBOARD, SCOREBOARD_SKILLS } from "../../../src/ui/scoreboard";

test("the scoreboard shows what the benchmark measured", () => {
  const page = readFileSync("../benchmark/results/scoreboard-2026-12.md", "utf8");
  const rows: Record<string, string> = {
    skillaudit: "skillaudit",
    Cisco: "cisco-ai-skill-scanner, without the optional rule packs",
    "Cisco, all rules on": "cisco-ai-skill-scanner, with both optional rule packs",
    SkillSpector: "skillspector, by its risk score",
    SkillFortify: "skillfortify",
  };
  for (const { name, caught, alarms } of SCOREBOARD) {
    const cells = page.split("\n").find((line) => line.startsWith(`| ${rows[name]} |`))?.split("|").map((cell) => parseFloat(cell));
    expect([cells?.[2], cells?.[4]], name).toEqual([caught, alarms]);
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
