import { describe, expect, test } from "vitest";
import { DEFAULT_VIEW, formatView, parseView, type View } from "../../../src/ui/view";

describe("the view in the address bar", () => {
  test.each<[string, View]>([
    ["", DEFAULT_VIEW],
    ["#skill=3", { ...DEFAULT_VIEW, skill: 2 }],
    ["#severity=critical,low", { ...DEFAULT_VIEW, severities: ["critical", "low"] }],
    ["#skill=1&severity=high&group=file", { skill: 0, severities: ["high"], grouping: "file" }],
  ])("%s survives a round trip", (hash, view) => {
    expect(parseView(hash)).toEqual(view);
    expect(formatView(view)).toBe(hash);
  });

  test.each(["#skill=0", "#skill=-1", "#skill=1e3", "#skill=<img>", "#severity=deadly,,", "#group=toString", "#%%%", "#findings"])(
    "nonsense such as %s is ignored",
    (hash) => {
      expect(parseView(hash)).toEqual(DEFAULT_VIEW);
    },
  );

  test("severities are written in one fixed order, once each", () => {
    expect(parseView("#severity=low,critical,low").severities).toEqual(["critical", "low"]);
    expect(formatView({ ...DEFAULT_VIEW, severities: ["low", "critical"] })).toBe("#severity=critical,low");
  });
});
