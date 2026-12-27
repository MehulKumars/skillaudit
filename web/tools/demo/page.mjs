// Photographs the site's front page for the start of the film. Usage: node tools/demo/page.mjs [address of the built page]
import { chromium } from "@playwright/test";
const browser = await chromium.launch({ channel: "chrome", args: ["--hide-scrollbars", "--font-render-hinting=none"] });
try {
  const page = await browser.newPage({ viewport: { width: 1472, height: 828 }, deviceScaleFactor: 2, colorScheme: "light", bypassCSP: true, reducedMotion: "reduce" });
  await page.goto(process.argv[2] ?? "http://localhost:4173/");
  await page.addStyleTag({ content: ':root{--serif:"TeX Gyre Pagella",serif;--sans:"Inter",sans-serif;--mono:"Cascadia Mono",monospace}' });
  await page.evaluate(() => document.fonts.ready);
  // The first screen whole: what begins below it is left out, so that nothing is cut in half.
  await page.evaluate(() => document.querySelectorAll("main *, footer").forEach((e) => { if (e.getBoundingClientRect().top >= innerHeight - 30) e.style.visibility = "hidden"; }));
  await page.screenshot({ path: new URL("../../build/demo/page.png", import.meta.url).pathname });
} finally {
  await browser.close();
}
