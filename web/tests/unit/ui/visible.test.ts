import { describe, expect, test } from "vitest";
import { visible, visibleLine } from "../../../src/visible";

describe("visible", () => {
  test("shows characters that change the direction of text", () => {
    expect(visible("report\u202efdp.exe")).toBe("report[U+202E]fdp.exe");
  });

  test.each([
    ["zero-width space", "\u200b", "[U+200B]"],
    ["byte order mark", "\ufeff", "[U+FEFF]"],
    ["soft hyphen", "\u00ad", "[U+00AD]"],
    ["blank Hangul letter", "\u3164", "[U+3164]"],
    ["Unicode tag character", "\u{e0041}", "[U+E0041]"],
    ["variation selector", "\ufe0f", "[U+FE0F]"],
    ["supplementary variation selector", "\u{e0100}", "[U+E0100]"],
    ["musical format control", "\u{1d173}", "[U+1D173]"],
    ["shorthand format control", "\u{1bca0}", "[U+1BCA0]"],
    ["an ignorable code point past the tag block", "\u{e01f0}", "[U+E01F0]"],
    ["escape", "\u001b", "[U+001B]"],
    ["line separator", "\u2028", "[U+2028]"],
  ])("shows a %s", (_, character, marker) => {
    expect(visible(`a${character}b`)).toBe(`a${marker}b`);
  });

  test("leaves ordinary writing alone, in any script", () => {
    const text = "naïve café, Привет, مرحبا, שלום, 日本語, हिन्दी, 🙂\n\tindented";
    expect(visible(text)).toBe(text);
  });

  test("cuts accents stacked into a tower", () => {
    expect(visible(`z${"\u0301".repeat(30)}`)).toBe(`z${"\u0301".repeat(4)}[+26 marks]`);
  });

  test("a name cannot hide a line break or a tab", () => {
    expect(visibleLine("a\nb\tc")).toBe("a[U+000A]b[U+0009]c");
  });
});
