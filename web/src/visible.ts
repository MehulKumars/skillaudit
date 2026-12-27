// Characters that change how text displays without being seen: direction overrides (which can make
// "report<U+202E>fdp.exe" display as "reportexe.pdf"), zero-width characters, Unicode tag
// characters, blank letters and control codes. visible() shows each one as a marker such as
// [U+202E], the convention skillaudit's own reports use. The ranges are written as \u escapes so
// that this file contains none of the characters it looks for.
const INVISIBLE = new RegExp(
  "[" +
    "\\u0000-\\u0008\\u000b-\\u001f\\u007f-\\u009f" + // control codes, except tab and newline
    "\\u00ad\\u034f\\u061c\\u180b-\\u180f" + // soft hyphen, joiners and marks
    "\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u206f\\ufeff\\ufff9-\\ufffb" + // zero-width, line separators, direction
    "\\u115f\\u1160\\u17b4\\u17b5\\u2800\\u3164\\uffa0" + // letters that draw nothing
    "\\u{1bca0}-\\u{1bca3}\\u{1d173}-\\u{1d17a}" + // shorthand and musical format controls
    "\\ufe00-\\ufe0f\\u{e0000}-\\u{e0fff}" + // variation selectors, tag characters, and the ignorable rest of that block
    "]",
  "gu",
);

// Accents stacked by the dozen climb over the lines above and below. Real writing needs a few.
const STACKED_MARKS = /(\p{M}{4})(\p{M}+)/gu;

const marker = (ch: string): string =>
  `[U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}]`;

/** For text that may span lines, such as a snippet: tabs and newlines stay as they are. */
export const visible = (text: string): string =>
  text
    .replace(INVISIBLE, marker)
    .replace(STACKED_MARKS, (_, kept: string, rest: string) => `${kept}[+${[...rest].length} marks]`);

/** For names, paths and titles, where a tab or a line break is itself a trick. */
export const visibleLine = (text: string): string => visible(text).replace(/[\t\n]/g, marker);
