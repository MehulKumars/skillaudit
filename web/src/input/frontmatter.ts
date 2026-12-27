import { isFolderName } from "../engine/paths.ts";

/**
 * The `name` in a SKILL.md's frontmatter, if there is one and a folder can have it.
 *
 * skillaudit compares this name with the folder the file sits in. A SKILL.md that arrives alone has
 * no folder, so it gets one with the name it declares: any other would produce a finding about
 * something the visitor never did. It reads the line the way skillaudit's own small YAML parser
 * does (skillaudit/skillmd.py); if the two ever disagree, the cost is that one low finding.
 */
export function nameInFrontmatter(text: string): string | null {
  const frontmatter = /^\ufeff?(?:[ \t]*\r?\n)*---[ \t]*\r?\n([\s\S]*?)\r?\n(?:---|\.\.\.)[ \t]*(?:\r?\n|$)/.exec(text)?.[1];
  const lines = frontmatter?.split(/\r?\n/).map((line) => /^(?:name|"name"|'name')\s*:[ \t]+(.*)$/.exec(line)?.[1]?.trim());
  const name = lines?.filter((value) => value).at(-1)?.replace(/^(["'])(.*)\1$/, "$2"); // of two names, the last counts
  return name !== undefined && isFolderName(name) ? name : null;
}
