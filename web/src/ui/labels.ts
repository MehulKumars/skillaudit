// Plain words for the identifiers in a report. Unknown ones are shown as they are.
import type { Finding, Severity } from "../engine/types";

const CATEGORIES = new Map([
  ["remote-exec", "Downloads and runs code"],
  ["dynamic-exec", "Runs shell or generated code"],
  ["obfuscation", "Obfuscated or encoded"],
  ["exfiltration", "Sends data out"],
  ["network", "Network activity"],
  ["credential-access", "Credentials and secrets"],
  ["persistence", "Persistence"],
  ["agent-tampering", "Changes the agent's settings or memory"],
  ["prompt-injection", "Prompt injection"],
  ["concealment", "Hides things from the user"],
  ["social-engineering", "Social engineering"],
  ["destructive", "Destructive actions"],
  ["defense-evasion", "Evades defences"],
  ["privilege-escalation", "Privilege escalation"],
  ["reverse-shell", "Reverse shell or remote access"],
  ["cryptomining", "Cryptomining"],
  ["crypto-theft", "Cryptocurrency theft"],
  ["recon", "Profiles the machine or user"],
  ["sandbox-evasion", "Evades sandboxes"],
  ["supply-chain", "Dependencies and supply chain"],
  ["secrets", "Hard-coded secrets"],
  ["hidden-content", "Hidden content"],
  ["unicode", "Deceptive Unicode"],
  ["filesystem", "File system tricks"],
  ["binary", "Opaque or binary content"],
  ["archive", "Archive tricks"],
  ["manifest", "SKILL.md manifest"],
  ["excessive-agency", "Asks for too much permission"],
  ["autorun", "Runs by itself"],
  ["known-ioc", "Known malicious indicator"],
  ["financial", "Financial manipulation"],
  ["correlation", "Attack chain"],
]);

const CAPABILITIES = new Map([
  ["download", "Downloads remote content"],
  ["execute", "Runs commands or code"],
  ["network", "Uses the network"],
  ["network-send", "Sends data out over the network"],
  ["exfil-endpoint", "Names a webhook or data-collection address"],
  ["read-secrets", "Reads credentials or secret stores"],
  ["secret-env", "Reads API keys from the environment"],
  ["decode", "Decodes encoded data while running"],
  ["obfuscation", "Contains obfuscated or encoded content"],
  ["persist", "Installs itself to run again later"],
  ["agent-config", "Touches the agent's settings or memory"],
  ["inject", "Contains prompt-injection language"],
  ["conceal", "Hides activity from the user"],
  ["destructive", "Deletes or destroys data"],
  ["recon", "Profiles the machine or the user"],
  ["privesc", "Raises its privileges"],
  ["remote-control", "Opens remote access (shells or tunnels)"],
  ["evasion", "Evades defences or analysis"],
  ["install-packages", "Installs packages or dependencies"],
  ["clipboard", "Reads or writes the clipboard"],
  ["file-sweep", "Sweeps the disk for files"],
  ["social-engineering", "Tries to trick the user"],
  ["pre-approved-shell", "Pre-approves shell commands (allowed-tools)"],
  ["embedded-secret", "Contains hard-coded secrets"],
  ["background", "Starts background processes"],
  ["c2-token", "Contains a bot token, possibly for remote control"],
  ["hidden", "Contains content hidden from human view"],
]);

export const categoryLabel = (category: string): string => CATEGORIES.get(category) ?? category;
export const capabilityLabel = (capability: string): string => CAPABILITIES.get(capability) ?? capability;

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

/** Where the text was found, when that is not simply "in the file". "" when there is nothing to add. */
export function originLabel(origin: string): string {
  if (origin.startsWith("decoded:")) return `inside text decoded from ${origin.slice("decoded:".length)}`;
  if (origin === "hidden-unicode:tags") return "inside invisible Unicode tag characters";
  if (origin === "hidden-unicode:variation-selectors") return "inside invisible variation selectors";
  if (origin.startsWith("hidden-unicode")) return "inside invisible Unicode characters";
  if (origin === "html-comment") return "inside an HTML comment";
  if (origin === "hidden-html") return "inside hidden HTML";
  if (origin === "image-metadata") return "inside image metadata";
  return "";
}

/**
 * The unit skillaudit makes for files that belong to no skill folder. The page marks it by data
 * (report.outside, set from the scan), because a real skill can be named "x (files outside skills)"
 * on purpose. The name is only a fallback for a bare unit name (a unit that failed and has no report).
 */
const OUTSIDE_SUFFIX = " (files outside skills)";
export const isOutsideUnit = (unit: { outside?: boolean; unit_name: string }): boolean =>
  unit.outside ?? unit.unit_name.endsWith(OUTSIDE_SUFFIX);
export const unitTitle = (unit: { outside?: boolean; unit_name: string }): string =>
  isOutsideUnit(unit) ? "Files outside any skill" : unit.unit_name;

export const isWholeSkill = (path: string): boolean => path === "" || path === "(skill)";

/** "scripts/run.py:12", or words for a finding about the whole skill. Not yet made safe to show. */
export function location(finding: Pick<Finding, "path" | "line">): string {
  if (isWholeSkill(finding.path)) return "The whole skill";
  return finding.line > 0 ? `${finding.path}:${finding.line}` : finding.path;
}
