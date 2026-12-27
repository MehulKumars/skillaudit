// Opens the published site in Chrome and checks one demo skill, as a visitor would.
// Usage: node tools/check-live.mjs https://mehulkumars.github.io/skillaudit/
import { chromium } from "@playwright/test";

const site = new URL(process.argv[2]);
const browser = await chromium.launch({ channel: "chrome" });
const problems = [];
try {
  const page = await browser.newPage();
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("response", (response) => {
    if (response.status() >= 400) problems.push(`${response.status()} ${response.url()}`);
  });
  page.on("request", (request) => {
    const { protocol, origin } = new URL(request.url());
    if (protocol.startsWith("http") && origin !== site.origin) problems.push(`a request to ${origin}`);
  });
  await page.goto(site.href);
  await page.getByRole("button", { name: /A stealer behind a clean page/ }).click();
  await page.locator(".report").waitFor({ timeout: 120_000 });
  const facts = (await page.locator(".facts").innerText()).replaceAll("\n", " ");
  console.log(facts);
  if (!facts.includes("CRITICAL")) problems.push("the demo skill is not rated CRITICAL");
  await page.goto(new URL("course.html", site).href);
  console.log(await page.locator("h1").first().innerText());
} finally {
  await browser.close();
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
