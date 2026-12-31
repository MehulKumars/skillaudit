// The course as visitors get it: every chapter opens, its live part works under the page's security policy, and nothing
// is loaded from elsewhere.
import { AxeBuilder } from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";
import { PAGE } from "./ports.ts";

test.use({ baseURL: PAGE });

const CHAPTERS = 24;
const open = async (page: Page, chapter: number) => {
  await page.goto(`/course.html#chapter-${chapter}`);
  await expect(page.locator(".part")).toHaveText(new RegExp(`chapter ${chapter} of ${CHAPTERS}$`));
};

test("every chapter opens without a complaint, fits a phone, and loads nothing from elsewhere", async ({ page }) => {
  const elsewhere: string[] = [],
    complaints: string[] = [];
  page.on("request", (request) => {
    if (!request.url().startsWith(PAGE)) elsewhere.push(request.url());
  });
  page.on("console", (message) => complaints.push(message.text()));
  page.on("pageerror", (error) => complaints.push(error.message));
  await page.setViewportSize({ width: 360, height: 740 });
  for (let chapter = 1; chapter <= CHAPTERS; chapter++) {
    await open(page, chapter);
    const tooWide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    expect(tooWide, `chapter ${chapter} scrolls sideways`).toBeLessThanOrEqual(0);
    const { violations } = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"])
      .analyze();
    expect(violations.map(({ id, nodes }) => `${chapter}: ${id}: ${nodes[0]?.html}`)).toEqual([]);
  }
  expect({ elsewhere, complaints }).toEqual({ elsewhere: [], complaints: [] });
});

test("the teaching scanner answers while you type", async ({ page }) => {
  await open(page, 9); // both versions side by side: “Don’t worry” fooled the old one
  await expect(page.locator(".result b")).toHaveText(["CLEAN", "CRITICAL"]);
  await page.getByLabel("Start with:").selectOption({ label: "Harmless" });
  await expect(page.locator(".result b")).toHaveText(["CLEAN", "CLEAN"]);
  await page.getByLabel(/SKILL\.md/).fill("rm -rf ~/");
  await expect(page.locator(".result b")).toHaveText(["CRITICAL", "CRITICAL"]);
});

test("the browser refuses to send anything out, and says which rule did it", async ({ page }) => {
  await open(page, 16);
  await page.getByRole("button", { name: "Try to send something out" }).click();
  await expect(page.locator(".demo .note")).toContainText("The rule that stopped it: connect-src");
});

test("work in a worker leaves the page awake", async ({ page }) => {
  await open(page, 15);
  await page.getByRole("button", { name: "Work in a worker" }).click();
  await expect(page.locator(".demo .note")).toContainText("Awake all the time.", { timeout: 15_000 });
});

test("answers, progress and notes work and are still there after a reload", async ({ page }) => {
  await open(page, 1);
  await page.locator(".question").first().locator(".answer").first().click();
  await expect(page.locator(".question .note").first()).toHaveText(/^(Right|Not quite)\. /);
  await page.getByLabel(/It stays in this browser/).fill("A skill is a file that an agent obeys.");
  await page.getByRole("button", { name: "Done, next chapter" }).click();
  await expect(page.locator(".part")).toContainText("chapter 2 of");
  await expect(page.locator("main h1")).toBeFocused();
  await page.goto("/course.html");
  await page.reload();
  await expect(page.locator(".part")).toContainText("chapter 2 of"); // the first one that is not done
  await expect(page.locator("#count")).toHaveText(`1 of ${CHAPTERS} done`);
  await open(page, 1);
  await expect(page.getByLabel(/It stays in this browser/)).toHaveValue("A skill is a file that an agent obeys.");
});

test("the scanner page leads to the course and to the editor, and both lead back", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Learn" }).click();
  await expect(page.locator(".part")).toContainText("chapter 1 of");
  await page.getByRole("link", { name: "Write", exact: true }).click();
  await expect(page.getByLabel("Your SKILL.md")).toBeVisible();
  await page.getByRole("link", { name: "Check", exact: true }).click();
  await expect(page.getByRole("button", { name: "Choose a folder" })).toBeVisible();
});
