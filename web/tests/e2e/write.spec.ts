// The editor as a writer uses it: repair a page until nothing is flagged, with the real scanner reading along.
import { readFileSync } from "node:fs";
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { STARTS } from "../../src/write/starts.ts";
import { PAGE } from "./ports.ts";

test.use({ baseURL: PAGE });

test("a flagged page is repaired, saved, and still there after a reload; nothing leaves the page", async ({ page }) => {
  const elsewhere: string[] = [];
  const complaints: string[] = [];
  page.on("request", (request) => {
    if (!request.url().startsWith(PAGE) && !request.url().startsWith("blob:")) elsewhere.push(request.url());
  });
  page.on("console", (message) => message.type() === "error" && complaints.push(message.text()));
  page.on("pageerror", (error) => complaints.push(error.message));
  const editor = page.getByLabel("Your SKILL.md");
  const safety = page.getByRole("region", { name: "Will it be flagged?" });

  await page.goto("/write.html");
  await page.getByRole("button", { name: "One to repair" }).click();
  await safety.getByRole("button", { name: "Start the scanner" }).click();
  await expect(safety).toContainText("Download piped straight into a shell", { timeout: 100_000 });

  // A line number leads to its line.
  await safety.getByRole("listitem").filter({ hasText: "Download piped" }).getByRole("button", { name: /^Line / }).click();
  expect(await editor.evaluate((area: HTMLTextAreaElement) => area.value.slice(area.selectionStart, area.selectionEnd))).toContain("| bash");

  const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(violations.map(({ id, nodes }) => `${id}: ${nodes[0]?.html}`)).toEqual([]);

  await editor.fill(STARTS[0]!.text);
  await expect(safety).toContainText("Nothing on this page gets flagged.", { timeout: 30_000 });
  await expect(safety).not.toContainText("Checking your change");
  await expect(page.getByRole("region", { name: "Will it work well?" })).toContainText("Nothing to improve here.");

  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Save as SKILL.md" }).click()]);
  expect(file.suggestedFilename()).toBe("SKILL.md");
  expect(readFileSync(await file.path(), "utf8")).toBe(STARTS[0]!.text);

  await editor.fill("---\nname: mine\n---\n");
  await page.reload();
  await expect(editor).toHaveValue("---\nname: mine\n---\n");
  expect({ elsewhere, complaints }).toEqual({ elsewhere: [], complaints: [] });
});
