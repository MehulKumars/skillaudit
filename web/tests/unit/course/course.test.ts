// The teaching copy of the scanner has to say what the real one says, or the course teaches something false.
// real-results.json holds the results of skillaudit 1.0.0 and 1.1.0 for the same texts.
import { describe, expect, it } from "vitest";
import { CHAPTERS, PARTS } from "../../../src/course/chapters";
import samples from "../../../src/course/samples.json";
import { scan, score, type Version } from "../../../src/course/small-scanner";
import real from "./real-results.json";

const names = Object.keys(samples) as (keyof typeof samples)[];

describe.each<Version>(["1.0.0", "1.1.0"])("the teaching scanner, version %s", (version) => {
  it.each(names)("agrees with the real one on %s", (name) => {
    const { verdict, score: number, findings } = scan(samples[name], version);
    const ids = [...new Set(findings.map((f) => `${f.id}:${f.s}:${f.c}`))].sort();
    expect({ verdict, score: number, findings: ids }).toEqual(real[name][version]);
  });
});

describe("the score", () => {
  const finding = (id: string, path = "") => ({ id, s: "critical", c: "high", path }) as const;
  it("counts a rule once in 1.1.0, and for every file in 1.0.0", () => {
    const twice = [finding("A", "one.md"), finding("A", "two.md")];
    expect(score(twice, "1.0.0")[0]).toBe(84);
    expect(score(twice, "1.1.0")[0]).toBe(68);
  });
});

describe("the chapters", () => {
  it("have a title, questions with one right answer, and a part that exists", () => {
    expect(CHAPTERS).toHaveLength(24);
    for (const { title, quiz, part, points } of CHAPTERS) {
      expect(PARTS[part], title).toBeTruthy();
      expect(points.length, title).toBeGreaterThan(0);
      expect(quiz.length, title).toBeGreaterThan(0);
      for (const { answers, right } of quiz) expect(answers[right], title).toBeTruthy();
    }
  });
  it("are in the order of the parts", () => {
    const parts = CHAPTERS.map(({ part }) => part);
    expect(parts).toEqual([...parts].sort());
  });
});
