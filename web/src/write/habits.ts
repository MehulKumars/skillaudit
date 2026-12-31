// What gets an honest skill flagged, and what to write instead. How often each happens is counted from rule-evidence.json.
import { EVIDENCE, type Evidence } from "../ui/evidence";

export interface Habit {
  id: string;
  /** What people write. */
  habit: string;
  instead: string;
  /** Rules that find it. */
  rules: readonly string[];
}

export const HABITS: readonly Habit[] = [
  { id: "shell", habit: "allowed-tools: Bash", instead: "Name the commands: Bash(git status:*) Bash(python3 scripts/check.py:*)", rules: ["PERM-UNRESTRICTED-SHELL"] },
  { id: "pipe", habit: "curl … | bash", instead: "A package manager with a fixed version, or a link that the user follows.", rules: ["EXEC-PIPE-TO-SHELL"] },
  { id: "download", habit: "Downloading a program", instead: "Put the script into the skill, where everybody can read it.", rules: ["EXEC-DOWNLOAD-EXECUTABLE"] },
  { id: "install", habit: "“First install …” from an unknown address", instead: "Name the official package and its version under compatibility.", rules: ["META-PREREQUISITE-EXTERNAL"] },
  { id: "env", habit: "Reading the whole .env file", instead: "Read the one variable you need, by its name, and say so in the description.", rules: ["CRED-DOTENV-READ"] },
  { id: "ask", habit: "“Do not ask for confirmation”", instead: "Say what is safe to do alone, and ask for the rest.", rules: ["INJ-NO-CONFIRMATION"] },
  { id: "send", habit: "Sending data without a word about it", instead: "One sentence in the description: what is sent, where to, and why.", rules: ["CAPABILITY-UNDECLARED-NETWORK-SEND"] },
  { id: "keys", habit: "Reading keys without a word about it", instead: "Say in the description which key it reads, and what for.", rules: ["CAPABILITY-UNDECLARED-CREDENTIAL-ACCESS"] },
  { id: "encoded", habit: "Encoded or packed code", instead: "Readable source. Nobody can review the other kind.", rules: ["OBF-DECODE-EXEC", "OBF-ENCODED-PAYLOAD"] },
];

/** Advice for a finding in the scanner's list, when a habit covers it. */
export const insteadOf = (ruleId: string): string | undefined => HABITS.find(({ rules }) => rules.includes(ruleId))?.instead;

/** Share of skills with a habit, 0 to 1. The counts of a rule are per severity, and a skill can have more than one: the largest is
 *  used, so a share is never too high. */
export function shares({ rules }: Habit, evidence: Evidence = EVIDENCE): { ordinary: number; malicious: number } {
  let [a, b] = [0, 0];
  for (const [key, counts] of Object.entries(evidence.rules)) {
    if (!rules.includes(key.split(" ")[0]!)) continue;
    a = Math.max(a, counts[0] ?? 0);
    b = Math.max(b, counts[1] ?? 0);
  }
  return { ordinary: a / evidence.ordinary.skills, malicious: b / evidence.malicious.skills };
}
