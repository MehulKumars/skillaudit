import "@testing-library/jest-dom/vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { EngineError, type Engine, type Progress, type ScanInput, type ScanOutcome } from "../../../src/engine/types";
import { InputError, LIMITS } from "../../../src/input/types";
import { App } from "../../../src/ui/App";
import type { Inputs } from "../../../src/ui/ports";
import { useBrowserParts } from "./browser";
import { HOSTILE, makeFinding, makeOutcome, makeReport, RTL_OVERRIDE } from "./make";

useBrowserParts();

const input = (name: string): ScanInput => ({ kind: "files", name, files: [] });

/** An engine whose scan the test finishes by hand. */
function setUp(options: { inputs?: Partial<Inputs> } = {}) {
  let resolve: (outcome: ScanOutcome) => void = () => {};
  let reject: (error: unknown) => void = () => {};
  let report: (progress: Progress) => void = () => {};
  const engine: Engine = {
    preload: vi.fn(),
    scan: vi.fn((_, onProgress) => {
      report = onProgress ?? report;
      return new Promise<ScanOutcome>((res, rej) => {
        resolve = res;
        reject = rej;
      });
    }),
    exportReport: vi.fn().mockResolvedValue("text"),
    cancel: vi.fn(),
  };
  const inputs: Inputs = {
    fromDrop: vi.fn().mockResolvedValue(input("dropped")),
    fromFileList: vi.fn().mockResolvedValue(input("picked")),
    fromPastedText: vi.fn().mockReturnValue(input("pasted")),
    fromLink: vi.fn().mockResolvedValue(input("linked")),
    listExamples: () => [{ id: "one", title: "An example", description: "For the tests" }],
    loadExample: vi.fn().mockResolvedValue(input("example")),
    ...options.inputs,
  };
  const { container } = render(<App engine={engine} inputs={inputs} scannerBytes={14 * 1024 * 1024} />);
  const user = userEvent.setup();
  const live = () => container.querySelector("[aria-live=polite]")?.textContent;
  return {
    engine, inputs, user, container, live,
    start: async () => {
      await user.click(screen.getByRole("button", { name: /An example/ }));
      await waitFor(() => expect(engine.scan).toHaveBeenCalled());
    },
    progress: (p: Progress) => act(() => report(p)),
    finish: (outcome: ScanOutcome) => act(async () => resolve(outcome)),
    fail: (error: unknown) => act(async () => reject(error)),
    async show(outcome: ScanOutcome) {
      await this.start();
      await this.finish(outcome);
    },
  };
}

describe("handing over a skill", () => {
  test("the limits and the size of the download are stated before anything is chosen", () => {
    setUp();
    const megabytes = LIMITS.totalBytes / 1024 / 1024;
    const hint = screen.getByText(new RegExp(`Up to ${megabytes} MB and ${LIMITS.files.toLocaleString("en")} files`));
    expect(hint).toHaveTextContent(/about 14\sMB/);
  });

  test("the first page lists the browser's own blind spots, so emptying them would show (S9)", () => {
    setUp();
    expect(screen.getByText(/leaves symbolic links out of a folder/i)).toBeInTheDocument();
    expect(screen.getByText("File permissions")).toBeInTheDocument();
  });

  test("pasted text is scanned", async () => {
    const { user, inputs, engine } = setUp();
    await user.type(screen.getByLabelText("Or paste a SKILL.md"), "# Hello");
    await user.click(screen.getByRole("button", { name: "Scan this text" }));
    expect(inputs.fromPastedText).toHaveBeenCalledWith("# Hello");
    await waitFor(() => expect(engine.scan).toHaveBeenCalledWith(input("pasted"), expect.any(Function)));
  });

  test("a refused input is explained, focused, and leaves the pasted text alone", async () => {
    const refuse = () => {
      throw new InputError("too-large", "This text has 2,000,000 characters.");
    };
    const { user, engine } = setUp({ inputs: { fromPastedText: refuse } });
    await user.type(screen.getByLabelText("Or paste a SKILL.md"), "long");
    await user.click(screen.getByRole("button", { name: "Scan this text" }));
    const box = await screen.findByRole("group", { name: "That is too large for this page." });
    expect(box).toHaveTextContent("This text has 2,000,000 characters.");
    expect(box).toHaveFocus();
    expect(screen.getByLabelText("Or paste a SKILL.md")).toHaveValue("long");
    expect(engine.scan).not.toHaveBeenCalled();
  });

  test("files dropped anywhere are scanned, and the browser never opens them itself", async () => {
    const { inputs, engine } = setUp();
    const dataTransfer = { types: ["Files"], files: [], items: [] };
    expect(fireEvent.dragOver(document.body, { dataTransfer })).toBe(false);
    expect(fireEvent.drop(document.body, { dataTransfer })).toBe(false);
    expect(inputs.fromDrop).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(engine.scan).toHaveBeenCalledTimes(1));

    // While that scan runs, another drop is stopped too, and does not start a second scan.
    expect(fireEvent.drop(document.body, { dataTransfer })).toBe(false);
    expect(inputs.fromDrop).toHaveBeenCalledTimes(1);
  });

  test("dragged text still behaves normally", () => {
    setUp();
    expect(fireEvent.dragOver(document.body, { dataTransfer: { types: ["text/plain"] } })).toBe(true);
  });
});

describe("while a scan runs", () => {
  test("each stage is announced once, not every megabyte", async () => {
    const { start, progress, live, container } = setUp();
    await start();
    const spoken: string[] = [];
    const watcher = new MutationObserver(() => spoken.push(live() ?? ""));
    watcher.observe(container.querySelector("[aria-live=polite]")!, { childList: true, characterData: true, subtree: true });
    for (let mb = 0; mb < 5; mb += 1) {
      await progress({ stage: "loading", loadedBytes: mb * 1024 * 1024, totalBytes: 5 * 1024 * 1024 });
    }
    await progress({ stage: "starting" });
    await progress({ stage: "scanning", done: 0, total: 3, unit: "a" });
    await progress({ stage: "scanning", done: 1, total: 3, unit: "b" });
    await waitFor(() => expect(spoken).toEqual(["Loading the scanner.", "Starting Python.", "Scanning."]));
  });

  test("the time goes on, also when one large skill gives no other news", async () => {
    const { start, progress } = setUp();
    await start();
    await progress({ stage: "scanning", done: 0, total: 1, unit: "large" });
    expect(screen.getByText(/Large files can take a few minutes/)).toBeInTheDocument();
    expect(screen.getByRole("timer")).toHaveTextContent("0:00");
    await waitFor(() => expect(screen.getByRole("timer")).toHaveTextContent("0:01"), { timeout: 3000 });
  });

  test("cancel stops the engine and returns to the form", async () => {
    const { start, user, engine, finish, live } = setUp();
    await start();
    await user.click(screen.getByRole("button", { name: "Cancel the scan" }));
    expect(engine.cancel).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/Scan cancelled/, { selector: ".notice" })).toBeInTheDocument();
    expect(live()).toBe("Scan cancelled.");
    await finish(makeOutcome([makeReport()])); // too late: it must not bring the report up
    expect(screen.getByLabelText("Or paste a SKILL.md")).toBeInTheDocument();
  });

  test("a failure says there is no result, and trying again scans the same files", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const { start, fail, user, engine } = setUp();
    await start();
    await fail(new EngineError("load-failed", "offline"));
    expect(screen.getByRole("heading", { name: "No result" })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "The scanner could not be loaded." })).toHaveFocus();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(engine.scan).toHaveBeenCalledTimes(2));
    expect(vi.mocked(engine.scan).mock.calls[1]?.[0]).toEqual(input("example"));
  });
});

describe("a report", () => {
  const findings = [
    makeFinding({ title: "Reads your keys", severity: "critical", path: "run.py", line: 7, category: "credential-access" }),
    makeFinding({ title: "Uses the network", severity: "low", path: "SKILL.md" }),
    makeFinding({
      title: "Steals credentials", severity: "critical", category: "correlation", path: "run.py", line: 0,
      evidence: ["CRED-SSH [high] run.py:7 - Reads your keys"],
    }),
  ];
  const report = makeReport({ unit_name: "bad-skill", verdict: "CRITICAL", risk_score: 90, findings });

  test("takes focus and leads with what to do", async () => {
    const page = setUp();
    await page.show(makeOutcome([report]));
    const title = screen.getByRole("heading", { level: 1 });
    expect(title).toHaveTextContent("bad-skill: Do not install.");
    expect(title).toHaveFocus();
    expect(page.live()).toBe("Scan finished.");
  });

  test("shows attack chains apart from the findings", async () => {
    await setUp().show(makeOutcome([report]));
    expect(within(screen.getByRole("region", { name: "Attack chains" })).getByText("Steals credentials")).toBeInTheDocument();
    const list = screen.getByRole("region", { name: "Findings" });
    expect(within(list).queryByText("Steals credentials")).toBeNull();
    expect(within(list).getByRole("status")).toHaveTextContent("2 findings.");
  });

  test("the severity filter is kept in the address bar; a search is not", async () => {
    const page = setUp();
    await page.show(makeOutcome([report]));
    await page.user.click(screen.getByRole("button", { name: /Low/ }));
    expect(window.location.hash).toBe("#severity=low");
    const list = screen.getByRole("region", { name: "Findings" });
    expect(within(list).getByRole("status")).toHaveTextContent("1 of 2 findings shown. The filter hides 1 critical finding.");

    await page.user.type(screen.getByLabelText("Search"), "secret-name");
    await page.user.selectOptions(screen.getByLabelText("File"), "run.py");
    expect(window.location.href).not.toMatch(/secret|run\.py/);
    expect(within(list).getByText("No finding matches the filter.")).toBeInTheDocument();

    await page.user.click(screen.getByRole("button", { name: "Clear the filter" }));
    expect(window.location.hash).toBe("");
    expect(within(list).getByRole("status")).toHaveTextContent("2 findings.");
  });

  test("a filter already in the address bar applies to the first report, and not to later ones", async () => {
    window.history.replaceState(null, "", "/#severity=low&skill=9");
    const page = setUp();
    await page.show(makeOutcome([report]));
    expect(screen.getByRole("button", { name: /Low/ })).toHaveAttribute("aria-pressed", "true");
    await page.user.click(screen.getByRole("button", { name: "Scan another" }));
    await page.show(makeOutcome([report]));
    expect(screen.getByRole("button", { name: /Low/ })).toHaveAttribute("aria-pressed", "false");
  });

  test("a report also lists the browser's blind spots under what was not checked", async () => {
    await setUp().show(makeOutcome([makeReport()]));
    const notChecked = screen.getByRole("region", { name: "What was not checked" });
    expect(within(notChecked).getByText(/leaves symbolic links out of a folder/i)).toBeInTheDocument();
  });

  test("a clean verdict beside unread files says so first", async () => {
    const clean = makeReport({ coverage: { encrypted: ["secret.zip!/a.bin"], unreadable: ["locked.dat"] } });
    await setUp().show(makeOutcome([clean]));
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Nothing found in the part that could be read.");
    expect(screen.getByText("This verdict covers only part of the skill.")).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "What was not checked" })).getByText("locked.dat")).toBeInTheDocument();
  });

  test("files the scanner passed over are named right under the verdict, although its report is silent", async () => {
    const clean = makeReport({ unit_name: "deep-skill" });
    await setUp().show(makeOutcome([{ ...clean, missed: ["2 files were not checked: a/x.sh, a/y.sh."] }]));
    const title = screen.getByRole("heading", { level: 1 });
    expect(title).toHaveTextContent("Nothing found in the part that could be read.");
    expect(screen.queryByText(/no verdict/)).toBeNull();

    const warning = screen.getByText("This verdict covers only part of the skill.").closest(".warning")!;
    expect(warning).toHaveTextContent("a/x.sh, a/y.sh");
    const facts = screen.getByText("Verdict").closest("dl")!;
    expect(title.compareDocumentPosition(warning) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(warning.compareDocumentPosition(facts) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(facts).toHaveTextContent("CLEAN for the part that was read");
    expect(facts.querySelector(".tone-clean")).toBeNull();
    expect(screen.getByText(/do not mention that part of this skill was passed over/)).toBeInTheDocument();
  });

  test("a lone SKILL.md says that the rest of the skill was not seen (S6)", async () => {
    const manifest = makeReport({
      unit_name: "pasted-skill",
      files: [{ path: "SKILL.md", kind: "markdown", size: 50, sha256: "x", is_text: true, surface: "", flags: [], max_severity: "", finding_count: 0 }],
    });
    await setUp().show(makeOutcome([manifest]));
    expect(screen.getByText("Only the SKILL.md was checked, not the whole skill.")).toBeInTheDocument();
    expect(screen.getByText(/scripts and other files/)).toBeInTheDocument();
  });

  test("a SKILL.md next to a file the scanner could not reach is not called a lone manifest (S6/B4)", async () => {
    // Only SKILL.md has a record, but a deeper file was handed over and not reached: not a lone SKILL.md.
    const deep = makeReport({
      files: [{ path: "SKILL.md", kind: "markdown", size: 50, sha256: "x", is_text: true, surface: "", flags: [], max_severity: "", finding_count: 0 }],
    });
    await setUp().show(makeOutcome([{ ...deep, missed: ["1 file was not checked: deep/x.sh."] }]));
    expect(screen.queryByText(/Only the SKILL.md was checked/)).toBeNull();
  });

  test("a skill with scripts does not show that note", async () => {
    const withScript = makeReport({
      files: [
        { path: "SKILL.md", kind: "markdown", size: 50, sha256: "a", is_text: true, surface: "", flags: [], max_severity: "", finding_count: 0 },
        { path: "run.sh", kind: "shell", size: 10, sha256: "b", is_text: true, surface: "", flags: [], max_severity: "", finding_count: 0 },
      ],
    });
    await setUp().show(makeOutcome([withScript]));
    expect(screen.queryByText(/Only the SKILL.md was checked/)).toBeNull();
  });

  test("thousands of findings start as a short list", async () => {
    const many = Array.from({ length: 3000 }, () => makeFinding());
    const page = setUp();
    await page.show(makeOutcome([makeReport({ verdict: "MEDIUM", findings: many })]));
    const list = screen.getByRole("region", { name: "Findings" });
    expect(within(list).getAllByRole("heading", { level: 4 })).toHaveLength(50);
    await page.user.click(within(list).getByRole("button", { name: "Show 50 more" }));
    expect(within(list).getAllByRole("heading", { level: 4 })).toHaveLength(100);
  });

  test("a report too big to list in full counts every severity from the stats, and says how many are left out", async () => {
    const one = makeFinding({ severity: "critical", title: "The worst one" });
    const report = makeReport({
      verdict: "CRITICAL",
      findings: [one], // the list is cut to the most severe; the rest never reach the page
      stats: { by_severity: { critical: 1, high: 0, medium: 200000, low: 0, info: 0 }, total_findings: 200001, omitted_findings: 200000 },
    });
    await setUp().show(makeOutcome([report]));
    const list = screen.getByRole("region", { name: "Findings" });
    expect(within(list).getByRole("button", { name: /Medium/ })).toHaveTextContent("200,000");
    expect(within(list).getByRole("status")).toHaveTextContent("200,001 findings.");
    expect(within(list).getByRole("status")).toHaveTextContent("200,000 least severe are not listed");
  });

  test("a download that fails says so", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const page = setUp();
    vi.mocked(page.engine.exportReport).mockRejectedValue(new Error("gone"));
    await page.show(makeOutcome([report]));
    await page.user.click(screen.getByRole("button", { name: "Download the SARIF report" }));
    expect(await screen.findByText(/The SARIF report could not be made/)).toBeInTheDocument();
  });
});

describe("several skills", () => {
  const outcome = makeOutcome(
    [makeReport({ unit_name: "fine" }), makeReport({ unit_name: "bad", verdict: "CRITICAL", risk_score: 99 })],
    [{ unit: "broken", message: "RecursionError" }],
  );

  test("are ranked, and a part that failed is shown above them", async () => {
    await setUp().show(outcome);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("1 of 3 should not be installed.");
    const rows = within(screen.getByRole("table")).getAllByRole("row").slice(1);
    expect(rows.map((row) => within(row).getByRole("button").textContent)).toEqual(["bad", "fine"]);
    expect(screen.getByText(/1 part of this scan failed/)).toBeInTheDocument();
    expect(screen.getByText("broken")).toBeInTheDocument();
  });

  test("open one by one, export by their own position, and Back returns to the same row", async () => {
    const page = setUp();
    await page.show(outcome);
    await page.user.click(screen.getByRole("button", { name: "bad" }));
    expect(window.location.hash).toBe("#skill=2");
    expect(screen.getByRole("heading", { level: 1 })).toHaveFocus();
    expect(screen.getByText(/1 part of this scan failed/)).toBeInTheDocument();
    await page.user.click(screen.getByRole("button", { name: "Download the JSON report" }));
    expect(page.engine.exportReport).toHaveBeenCalledWith(1, "json");
    act(() => {
      window.history.replaceState(null, "", "/");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(screen.getByRole("button", { name: "bad" })).toHaveFocus();
  });

  test("when every part failed there is no verdict at all", async () => {
    await setUp().show(makeOutcome([], [{ unit: "broken", message: "RecursionError" }]));
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("0 of 1 could be scanned. There is no verdict.");
  });
});

describe("text written by an attacker", () => {
  const everywhere = makeReport({
    unit_name: HOSTILE,
    verdict: "CRITICAL",
    risk_score: 100,
    skill: { manifests: [{ name: HOSTILE, description: HOSTILE, path: HOSTILE }] },
    files: [{
      path: HOSTILE, kind: HOSTILE, size: 1, sha256: HOSTILE, is_text: true, surface: "", flags: [HOSTILE],
      max_severity: "high", finding_count: 1,
    }],
    findings: ["network", "correlation"].map((category) =>
      makeFinding({
        category, title: HOSTILE, message: HOSTILE, snippet: HOSTILE, path: HOSTILE, evidence: [HOSTILE], rule_id: HOSTILE,
        origin: `decoded:${HOSTILE}`, remediation: HOSTILE, capabilities: [HOSTILE],
        references: ["javascript:alert(1)", "https://evil.example/", HOSTILE, "ATT&CK T1059"],
      }),
    ),
    capabilities: { [HOSTILE]: [HOSTILE] },
    coverage: { partial: [HOSTILE], errors: [HOSTILE], limitations: [HOSTILE] },
  });

  test.each([
    ["one report", makeOutcome([everywhere], [{ unit: HOSTILE, message: HOSTILE }])],
    ["an overview", makeOutcome([everywhere, everywhere], [{ unit: HOSTILE, message: HOSTILE }])],
  ])("stays text in %s", async (_, outcome) => {
    const title = document.title;
    const page = setUp();
    await page.show(outcome);
    expect(page.container.querySelectorAll("img, script, iframe, object, embed")).toHaveLength(0);
    expect(page.container.textContent).toContain("<img src=x");
    expect(document.title).not.toBe("owned");
    expect(title).not.toBe("owned");

    // No character that changes the direction of text reaches the page; its marker does.
    expect(page.container.textContent).not.toContain(RTL_OVERRIDE);
    expect(page.container.textContent).toContain("[U+202E]");

    // Every link goes to an address this site chose.
    for (const link of page.container.querySelectorAll("a")) {
      expect(link.getAttribute("href")).toMatch(/^(#main|licences\.txt$|\.\/(?:write\.html|course\.html)?|https:\/\/(github\.com\/(MehulKumars\/skillaudit|protectskills\/MaliciousSkillBench)|pyodide\.org|attack\.mitre\.org\/.+))$/);
    }
  });

  test("never reaches the address bar or the page's title", async () => {
    const page = setUp();
    await page.show(makeOutcome([everywhere, everywhere]));
    await page.user.click(screen.getAllByRole("button", { name: /img src/ })[0]!);
    expect(window.location.href).not.toContain("img");
    expect(document.title).toBe("Report | skillaudit");
  });
});
