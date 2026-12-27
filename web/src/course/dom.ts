// Small helpers to build elements. Text always goes in as text. The styles are set through the element, because the
// page's security policy refuses style attributes.
import type { Severity, Verdict } from "../engine/types";
import type { SmallFinding } from "./small-scanner";

type Child = Node | string | number | null | undefined | false;
type Value = string | number | boolean | null | undefined;
type Props = Record<string, Value>;

export function h<Tag extends keyof HTMLElementTagNameMap>(
  tag: Tag,
  props: Props = {},
  ...children: (Child | Child[])[]
): HTMLElementTagNameMap[Tag] {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) continue;
    element.setAttribute(name, value === true ? "" : String(value));
  }
  for (const child of children.flat())
    if (child !== null && child !== undefined && child !== false)
      element.append(String(child) === child ? child : child instanceof Node ? child : String(child));
  return element;
}

export function button(text: string, onClick: (self: HTMLButtonElement) => void, className = ""): HTMLButtonElement {
  const element = h("button", { type: "button", class: className || null }, text);
  element.addEventListener("click", () => onClick(element));
  return element;
}

/** A coloured bar, `percent` wide. */
export function bar(percent: number, className = ""): HTMLElement {
  const element = h("i", { class: className || null });
  element.style.width = `${percent}%`;
  return element;
}

export const square = (tone: Severity | "clean") => h("i", { class: `square ${tone}`, "aria-hidden": "true" });
export const hint = (text = "") => h("p", { class: "note", "aria-live": "polite" }, text);
export const label = (text: string) => h("p", { class: "caption" }, text);
export const code = (text = "") => h("p", { class: "code-line" }, text);
export const row = (...children: Child[]) => h("div", { class: "row" }, children);

/** Buttons of which one is pressed. */
export function choice<Key>(name: string, options: [Key, string][], onChoose: (key: Key) => void): HTMLElement {
  const buttons = options.map(([key, text]) =>
    button(text, (self) => {
      for (const each of buttons) each.setAttribute("aria-pressed", String(each === self));
      onChoose(key);
    }),
  );
  buttons.forEach((each, index) => each.setAttribute("aria-pressed", String(index === 0)));
  return h("div", { class: "choice", role: "group", "aria-label": name }, buttons);
}

export function verdictRow(verdict: Verdict, score: number): HTMLElement {
  const tone = verdict.toLowerCase() as Severity | "clean";
  return h(
    "div",
    { class: "result" },
    square(tone),
    h("b", {}, verdict),
    h("span", { class: "risk" }, bar(score, tone)),
    h("span", { class: "number" }, `${score} of 100`),
  );
}

export function findingList(findings: SmallFinding[]): HTMLElement {
  if (!findings.length) return h("ul", { class: "finds" }, h("li", {}, h("div", {}, "No finding.")));
  return h(
    "ul",
    { class: "finds" },
    findings.map((f) =>
      h(
        "li",
        {},
        square(f.s),
        h(
          "div",
          {},
          h("b", {}, f.t),
          h("small", {}, `${f.id}${f.line ? `, line ${f.line}` : ""}, confidence ${f.c}`),
          f.why ? h("small", {}, f.why) : null,
        ),
      ),
    ),
  );
}
