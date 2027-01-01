// Writes the course as one Markdown document, for readers on GitHub: node tools/course-markdown.ts
//
// The document is docs/COURSE.md of this repository. It has the same texts as the
// page, without the live parts: sentences that point to one are replaced here, and a missing one is an error.
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { type Chapter, CHAPTERS, MISTAKES, PARTS, PIPELINE } from "../src/course/chapters.ts";

const WITHOUT_LIVE_PARTS: [sentence: string, instead: string][] = [
  ["Tap through the seven steps. The main idea", "The main idea"],
  ["<p>Below is a small copy of the engine with 10 rules. Change the text and watch.</p>", ""],
  ["Step through it below. Nothing is executed. It only keeps notes.", "Nothing is executed. It only keeps notes."],
  [" Try twelve mediums below.", " Twelve medium findings make 72 of 100, so HIGH."],
  [" Try it below.", ""],
  ["<p>Press the button and watch it happen.</p>", ""],
  [" Tap the squares below: that is the real path of a demo skill.", ""],
  [
    "Now the surprise. Set how many skills in the world are bad and see what an alarm is worth. This is the <b>base rate</b>.",
    "Now the surprise. If 1 of 100 skills in the world is bad, then of 10,000 skills 636 are flagged, and only 72 of those are really bad: an alarm is right about 11 times in 100. This is the <b>base rate</b>. Nobody knows the true number, so no report ever shows “the chance that this skill is bad”.",
  ],
  ["Open one to see what happened, and which rule it left behind.", "Each left a rule behind."],
];

const plain = (html: string) => html.replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&");
const inline = (html: string) =>
  html
    .replace(/<code>(.*?)<\/code>/gs, (_, text: string) => `\`${plain(text)}\``)
    .replace(/<\/?b>/g, "**")
    .replace(/<\/?em>/g, "*")
    .trim();

function table(html: string): string {
  const rows = [...html.matchAll(/<tr>(.*?)<\/tr>/gs)].map(([, row = ""]) =>
    [...row.matchAll(/<t[hd]>(.*?)<\/t[hd]>/gs)].map(([, cell = ""]) => inline(cell)),
  );
  const line = (cells: string[]) => `| ${cells.join(" | ")} |`;
  const [head = [], ...body] = rows;
  return [line(head), line(head.map(() => "---")), ...body.map(line)].join("\n");
}

/** The few tags that chapters.ts uses, as Markdown. */
export function toMarkdown(html: string): string {
  const text = html
    .replace(/<\/?div[^>]*>/g, "")
    .replace(/<pre>(.*?)<\/pre>/gs, (_, code: string) => `\n\n\`\`\`text\n${plain(code)}\n\`\`\`\n\n`)
    .replace(/<table[^>]*>.*?<\/table>/gs, (all) => `\n\n${table(all)}\n\n`)
    .replace(
      /<(ul|ol)[^>]*>(.*?)<\/\1>/gs,
      (_, kind: string, items: string) =>
        `\n\n${[...items.matchAll(/<li>(.*?)<\/li>/gs)].map(([, item = ""], n) => `${kind === "ol" ? `${n + 1}.` : "-"} ${inline(item)}`).join("\n")}\n\n`,
    )
    .replace(/<p>(.*?)<\/p>/gs, (_, paragraph: string) => `\n\n${inline(paragraph)}\n\n`)
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  const left = /<\/?(?:p|b|em|code|ul|ol|li|table|t[rhd]|thead|tbody|pre|div)\b[^>]*>/.exec(text.replace(/`[^`]*`/g, ""));
  if (left) throw new Error(`Still HTML in the text: ${left[0]}`);
  return text;
}

/** The part of the address that GitHub makes from a heading. */
export const anchor = (heading: string) =>
  heading
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .replace(/\s/g, "-");

const heading = ({ title }: Chapter, index: number) => `${index + 1}. ${title}`;

function chapter(each: Chapter, index: number, hasFile: (path: string) => boolean): string {
  const files = each.files.filter(([path]) => hasFile(path));
  const extra =
    each.demo === "pipeline"
      ? PIPELINE.map(([step, what, example], n) => `${n + 1}. **${step}.** ${what} *${example}*`).join("\n")
      : each.demo === "bugs"
        ? MISTAKES.map(([title, what, rule]) => `- **${title}.** ${what} What stayed: *${rule}*`).join("\n")
        : "";
  const questions = each.quiz.map(({ question, answers, right, why }, number) => {
    const order = answers
      .map((text, n) => ({ text, n, place: (n * 7 + (index + number * 5) * 3) % 11 }))
      .sort((a, b) => a.place - b.place);
    return `**${question}**\n\n${order.map(({ text }, n) => `${"abc"[n]}) ${text}`).join("<br>\n")}\n\n<details><summary>Answer</summary>\n\n${"abc"[order.findIndex(({ n }) => n === right)]}) ${why}\n\n</details>`;
  });
  return [
    `## ${heading(each, index)}`,
    `*${each.lead}*`,
    toMarkdown(each.body),
    extra,
    each.price && `**The price.** ${each.price}`,
    files.length > 0 &&
      `**In the code:** ${files.map(([path, what]) => `[\`${path}\`](../${path}) (${what.replace(/^scanner: /, "")})`).join(" · ")}`,
    "### Check yourself",
    ...questions,
  ]
    .filter(Boolean)
    .join("\n\n");
}

export function courseMarkdown(hasFile: (path: string) => boolean): string {
  const used = new Set<string>();
  const chapters = CHAPTERS.map((each) => {
    let { body } = each;
    for (const [sentence, instead] of WITHOUT_LIVE_PARTS)
      if (body.includes(sentence)) {
        body = body.replace(sentence, instead);
        used.add(sentence);
      }
    return { ...each, body };
  });
  for (const [sentence] of WITHOUT_LIVE_PARTS) if (!used.has(sentence)) throw new Error(`No chapter says: ${sentence}`);
  const contents = PARTS.map(
    (part, number) =>
      `**${part}**\n\n${chapters
        .map((each, index) => ({ each, index }))
        .filter(({ each }) => each.part === number)
        .map(({ each, index }) => `${index + 1}. [${each.title}](#${anchor(heading(each, index))})`)
        .join("\n")}`,
  );
  return `${[
    "# How skillaudit works: a course",
    "How malicious skills attack, how skillaudit finds them, and how the same scanner runs inside a web page. 24 short chapters in plain English, each with questions to check yourself. No knowledge of security is needed.",
    "The browser version of skillaudit has [this course with live demos](https://mehulkumars.github.io/skillaudit/course.html).",
    ...contents,
    ...chapters.map((each, index) => chapter(each, index, hasFile)),
  ].join("\n\n")}\n`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const repository = fileURLToPath(new URL("../..", import.meta.url));
  const target = join(repository, "docs", "COURSE.md");
  writeFileSync(
    target,
    courseMarkdown((path) => existsSync(join(repository, path))),
  );
  console.log(`written: ${target}`);
}
