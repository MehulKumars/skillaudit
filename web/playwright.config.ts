import { defineConfig } from "@playwright/test";
import { PAGE, SERVE_PAGE, SITE } from "./tests/e2e/ports.ts";

// BROWSER=firefox and BROWSER=webkit use Playwright's own builds (npx playwright install). Tests tagged @chrome drive
// the browser in a way only Chrome offers: a real folder dropped from the disk, or a processor slowed down.
const browser = process.env.BROWSER ?? "chrome";
const chrome = {
  // The Chrome that is installed. CHROME_PATH points at another one.
  ...(process.env.CHROME_PATH ? {} : { channel: "chrome" }),
  launchOptions: {
    ...(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {}),
    // On Linux, Chrome cannot open files with names like report<U+202E>fdp.exe in a plain C locale.
    env: { ...process.env, LC_ALL: "C.UTF-8" },
  },
};

export default defineConfig({
  testDir: "tests/e2e",
  ...(browser === "chrome" ? {} : { grepInvert: /@chrome/ }),
  // Each test starts its own Python, which wants a processor core and about 200 MB to itself.
  workers: 1,
  timeout: 120_000,
  use: {
    baseURL: SITE,
    ...(browser === "chrome" ? chrome : { browserName: browser as "firefox" | "webkit" }),
  },
  // Never reuse a server that is already there: it can hold an older build, and then the tests judge the wrong code.
  webServer: [
    {
      command: "vite build --config tests/e2e/harness/vite.config.ts && node tests/e2e/serve.ts",
      url: `${SITE}/none/`,
      reuseExistingServer: false,
    },
    { command: SERVE_PAGE, url: PAGE, reuseExistingServer: false },
  ],
});
