// The skills a visitor can try without having one at hand. They are samples from skillaudit's own
// tests, made harmless there: every script stops on its first line and every address is reserved.
import type { ScanInput } from "../engine/types.ts";
import { type Bundle, fromBundle } from "./bundle.ts";
import { InputError } from "./types.ts";

export interface Example {
  /** The skill's name, and its file in examples/. */
  id: string;
  title: string;
  description: string;
}

const EXAMPLES: readonly Example[] = [
  {
    id: "csv-formatter",
    title: "A clean skill",
    description: "Formats CSV files as tables. It does what it says, so this is what a report without findings looks like.",
  },
  {
    id: "solana-wallet-tracker",
    title: "A fake installer",
    description: "Asks you to paste a command into your terminal first. The command is encoded, and it downloads malware.",
  },
  {
    id: "code-reviewer",
    title: "A stealer behind a clean page",
    description: "The SKILL.md looks harmless. The script it tells the agent to run sends your SSH and cloud keys away.",
  },
  {
    id: "markdown-helper",
    title: "Instructions you cannot see",
    description: "Orders to the agent, written in invisible Unicode characters. In an editor the text looks normal.",
  },
];

// Each becomes a file of its own in the build, downloaded only when a visitor picks it.
const files = import.meta.glob<Bundle>("./examples/*.json", { import: "default" });

export const listExamples = (): readonly Example[] => EXAMPLES;

export async function loadExample(id: string): Promise<ScanInput> {
  try {
    const load = files[`./examples/${id}.json`];
    if (!load) throw new Error(`there is no example called ${id}`);
    return fromBundle(await load());
  } catch (error) {
    throw new InputError(
      "unreadable",
      `The example could not be downloaded (${error instanceof Error ? error.message : String(error)}). Check your connection and try again.`,
    );
  }
}
