// The course: one chapter at a time, its number in the address (#chapter-3). What a reader has done, answered and
// written stays in this browser.
import "../ui/styles/base.css";
import "./course.css";
import { CHAPTERS, PARTS, type Question } from "./chapters";
import { DEMOS } from "./demos";
import { button, h, hint, row } from "./dom";

const KEY = "skillaudit-course";
type Saved = { done: number[]; notes: Record<number, string> };

const saved: Saved = { done: [], notes: {} };
try {
  Object.assign(saved, JSON.parse(localStorage.getItem(KEY) ?? "{}"));
} catch {
  // A private window, or no storage: the course works without it.
}
const save = () => {
  try {
    localStorage.setItem(KEY, JSON.stringify(saved));
  } catch {
    // As above.
  }
};

const find = <E extends Element>(selector: string): E => {
  const element = document.querySelector<E>(selector);
  if (!element) throw new Error(`The page has no ${selector}`);
  return element;
};
const main = find<HTMLElement>("#main"),
  list = find<HTMLElement>("#chapters"),
  menu = find<HTMLDetailsElement>("#menu");
const wide = matchMedia("(width >= 62rem)");
const address = (index: number) => `#chapter-${index + 1}`;

const links = CHAPTERS.map(({ title }, index) => h("a", { href: address(index) }, title));
PARTS.forEach((part, number) => {
  const first = CHAPTERS.findIndex((chapter) => chapter.part === number);
  list.append(
    h("h2", {}, part),
    h(
      "ol",
      { start: first + 1 },
      links.filter((_, index) => CHAPTERS[index]?.part === number).map((link) => h("li", {}, link)),
    ),
  );
});

function showProgress(current: number): void {
  find("#count").textContent = `${saved.done.length} of ${CHAPTERS.length} done`;
  find<HTMLElement>("#progress > i").style.width = `${(100 * saved.done.length) / CHAPTERS.length}%`;
  links.forEach((link, index) => {
    link.classList.toggle("done", saved.done.includes(index));
    if (index === current) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}

/** The right answer is written first in the texts. Here it moves, always to the same place for the same question. */
const shuffled = (answers: string[], seed: number) =>
  answers.map((text, index) => ({ text, index, place: (index * 7 + seed * 3) % 11 })).sort((a, b) => a.place - b.place);

function quiz({ question, answers, right, why }: Question, seed: number): HTMLElement {
  const say = hint();
  const order = shuffled(answers, seed);
  const buttons = order.map(({ text, index }) =>
    button(
      text,
      (self) => {
        buttons.forEach((each, place) => {
          each.classList.toggle("right", order[place]?.index === right);
          each.classList.toggle("wrong", each === self && index !== right);
        });
        say.textContent = `${index === right ? "Right." : "Not quite."} ${why}`;
      },
      "answer",
    ),
  );
  return h("div", { class: "question" }, h("p", {}, h("b", {}, question)), buttons, say);
}

function explain(index: number, points: string[]): HTMLElement {
  const note = h("textarea", { id: "note", rows: 5, placeholder: "In your own words, as if to a friend…" });
  note.value = saved.notes[index] ?? "";
  note.addEventListener("input", () => {
    saved.notes[index] = note.value;
    save();
  });
  const list = h(
    "ul",
    { class: "points", hidden: true },
    points.map((point) => h("li", {}, point)),
  );
  return h(
    "section",
    { class: "explain" },
    h("h2", {}, "Explain it back"),
    h("label", { for: "note" }, "Write it without looking up. It stays in this browser."),
    note,
    row(
      button("Compare with the main points", () => {
        list.hidden = !list.hidden;
      }),
    ),
    list,
  );
}

function open(index: number, focus: boolean): void {
  const chapter = CHAPTERS[index];
  if (!chapter) return;
  const { title, lead, body, demo, price, files, quiz: questions, points, part } = chapter;
  const text = h("div", { class: "body" });
  text.innerHTML = body; // our own text, from chapters.ts
  const heading = h("h1", { tabindex: "-1" }, title);
  const box = h("div", { class: "demo" });
  const last = index === CHAPTERS.length - 1,
    done = saved.done.includes(index);
  const finish = button(
    done ? "Done. Undo?" : last ? "Done" : "Done, next chapter",
    () => {
      saved.done = done ? saved.done.filter((each) => each !== index) : [...saved.done, index];
      save();
      if (done || last) open(index, false);
      else location.hash = address(index + 1);
    },
    "main",
  );

  main.replaceChildren(
    h("p", { class: "part" }, `${PARTS[part]}, chapter ${index + 1} of ${CHAPTERS.length}`),
    heading,
    h("p", { class: "lead" }, lead),
    text,
    ...(demo ? [h("section", { class: "try" }, h("h2", {}, demo === "bugs" ? "Eight real mistakes" : "Try it"), box)] : []),
    ...(price ? [h("section", { class: "price" }, h("h2", {}, "The price"), h("p", {}, price))] : []),
    h(
      "details",
      { class: "code-pointers" },
      h("summary", {}, "Where it is in the code"),
      h(
        "ul",
        { class: "files" },
        files.map(([path, what]) => h("li", {}, h("code", {}, path), h("span", {}, what))),
      ),
    ),
    h(
      "section",
      {},
      h("h2", {}, "Check yourself"),
      questions.map((question, number) => quiz(question, index + number * 5)),
    ),
    explain(index, points),
    h(
      "div",
      { class: "row end" },
      index > 0 && h("a", { href: address(index - 1) }, "Back"),
      done && !last && h("a", { href: address(index + 1) }, "Next chapter"),
      finish,
    ),
  );
  if (demo) DEMOS[demo](box);
  // On a phone a wide table becomes a list, and every cell needs its column's name.
  for (const table of main.querySelectorAll("table")) {
    const columns = [...(table.rows[0]?.cells ?? [])].map((cell) => cell.textContent);
    for (const cell of table.querySelectorAll("td")) cell.dataset.column = columns[cell.cellIndex];
  }
  document.title = `${index + 1}. ${title} | How skillaudit works`;
  showProgress(index);
  if (focus) {
    menu.open = wide.matches;
    scrollTo(0, 0);
    heading.focus({ preventScroll: true });
  }
}

/** The chapter in the address, or the first one that is not done. */
function wanted(): number {
  const number = Number(/^#chapter-(\d+)$/.exec(location.hash)?.[1]);
  if (number >= 1 && number <= CHAPTERS.length) return number - 1;
  return Math.max(
    0,
    CHAPTERS.findIndex((_, index) => !saved.done.includes(index)),
  );
}

const placeMenu = () => {
  menu.open = wide.matches;
};
wide.addEventListener("change", placeMenu);
addEventListener("hashchange", () => open(wanted(), true));
placeMenu();
open(wanted(), false);
