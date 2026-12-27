// Links for the references in a finding. A report is built from a stranger's files, so no address
// is ever taken from it: only identifiers that match one of these exact shapes get a link, and the
// address comes from this file.

const LLM_PAGES = [
  "llm01-prompt-injection",
  "llm022025-sensitive-information-disclosure",
  "llm032025-supply-chain",
  "llm042025-data-and-model-poisoning",
  "llm052025-improper-output-handling",
  "llm062025-excessive-agency",
  "llm072025-system-prompt-leakage",
  "llm082025-vector-and-embedding-weaknesses",
  "llm092025-misinformation",
  "llm102025-unbounded-consumption",
];
const ONE_TO_TEN = "(0[1-9]|10)";

const SCHEMES: readonly [RegExp, (id: string, sub?: string) => string][] = [
  [/^ATT&CK (T\d{4})(?:\.(\d{3}))?$/, (id, sub) => `https://attack.mitre.org/techniques/${id}/${sub ? `${sub}/` : ""}`],
  [/^ATLAS (AML\.T\d{4}(?:\.\d{3})?)$/, (id) => `https://atlas.mitre.org/techniques/${id}`],
  [new RegExp(`^OWASP LLM${ONE_TO_TEN}$`), (n) => `https://genai.owasp.org/llmrisk/${LLM_PAGES[Number(n) - 1]}/`],
  // One page describes all ten agentic application risks.
  [new RegExp(`^OWASP ASI${ONE_TO_TEN}$`), () => "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"],
  [new RegExp(`^OWASP AST${ONE_TO_TEN}$`), (n) => `https://owasp.org/www-project-agentic-skills-top-10/ast${n}.html`],
  [/^(CVE-\d{4}-\d{4,7})$/, (id) => `https://www.cve.org/CVERecord?id=${id}`],
];

/** The page that explains a reference, or null when it is not one of the known shapes. */
export function referenceUrl(reference: string): string | null {
  for (const [shape, url] of SCHEMES) {
    const match = shape.exec(reference);
    if (match?.[1]) return url(match[1], match[2]);
  }
  return null;
}
