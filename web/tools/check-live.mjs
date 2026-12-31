// Opens the published site in Chrome and checks one demo skill, as a visitor would.
// Usage: node tools/check-live.mjs https://mehulkumars.github.io/skillaudit/
import { chromium } from "@playwright/test";

const site = new URL(process.argv[2]);
const browser = await chromium.launch({ channel: "chrome" });
const problems = [];
const GITHUB = ["https://api.github.com", "https://raw.githubusercontent.com"];
let byLink = false;
try {
  const page = await browser.newPage();
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("response", (response) => {
    if (response.status() >= 400) problems.push(`${response.status()} ${response.url()}`);
  });
  page.on("request", (request) => {
    const { protocol, origin } = new URL(request.url());
    if (protocol.startsWith("http") && origin !== site.origin && !(byLink && GITHUB.includes(origin))) problems.push(`a request to ${origin}`);
  });
  await page.goto(site.href);
  await page.getByRole("button", { name: /A stealer behind a clean page/ }).click();
  await page.locator(".report").waitFor({ timeout: 120_000 });
  const facts = (await page.locator(".facts").innerText()).replaceAll("\n", " ");
  console.log(facts);
  if (!facts.includes("CRITICAL")) problems.push("the demo skill is not rated CRITICAL");
  // A skill by its address. GitHub refuses when a machine has asked too often, which says nothing about the site.
  byLink = true;
  await page.goto(site.href);
  await page.getByLabel("Or give its address").fill("https://github.com/anthropics/skills/tree/main/skills/pdf");
  await page.getByRole("button", { name: "Fetch and scan" }).click();
  await page.locator(".report, .problem").first().waitFor({ timeout: 120_000 });
  const refusal = page.locator(".problem");
  if (await refusal.count()) {
    const why = await refusal.innerText();
    // The same question from outside the browser: when GitHub does not answer this machine either, the site is not at fault.
    const answers = await fetch("https://api.github.com/repos/anthropics/skills").then(({ ok }) => ok, () => false);
    if (why.includes("60 of these questions") || !answers) console.log("By address: not tried, GitHub does not answer this machine.");
    else problems.push(`by address: ${why}`);
  } else console.log("By address:", (await page.locator("h1").first().innerText()).replaceAll("\n", " "));
  byLink = false;
  await page.goto(new URL("course.html", site).href);
  console.log(await page.locator("h1").first().innerText());
} finally {
  await browser.close();
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
