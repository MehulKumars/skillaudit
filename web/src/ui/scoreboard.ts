// Four scanners on the same 125 ordinary and 125 malicious skills. A test compares these numbers with
// benchmark/results/scoreboard-2026-12.md, which benchmark/scoreboard.py wrote.
export type Level = "HIGH" | "MEDIUM";
interface Result {
  /** Percent of the malicious skills rated at this level or worse. */
  caught: number;
  /** Percent of the ordinary skills rated at this level or worse. */
  alarms: number;
  /** Where the name stands, seen from the point. */
  dx: number;
  dy: number;
  end?: boolean;
}
export interface Scored {
  name: string;
  at: Record<Level, Result>;
}
export const SCOREBOARD: readonly Scored[] = [
  { name: "SkillFortify", at: { HIGH: { caught: 76.8, alarms: 84.8, dx: -27, dy: 4, end: true }, MEDIUM: { caught: 76.8, alarms: 84.8, dx: -27, dy: 4, end: true } } },
  { name: "SkillSpector", at: { HIGH: { caught: 42.4, alarms: 16.8, dx: 28, dy: 4 }, MEDIUM: { caught: 74.4, alarms: 40.8, dx: 33, dy: 12 } } },
  { name: "Cisco, all rules on", at: { HIGH: { caught: 94.4, alarms: 89.6, dx: -26, dy: 4, end: true }, MEDIUM: { caught: 96.8, alarms: 95.2, dx: -20, dy: 4, end: true } } },
  { name: "Cisco", at: { HIGH: { caught: 63.2, alarms: 7.2, dx: 3, dy: 34 }, MEDIUM: { caught: 71.2, alarms: 16, dx: -9, dy: -14, end: true } } },
  { name: "skillaudit", at: { HIGH: { caught: 64.8, alarms: 11.2, dx: 9, dy: -11 }, MEDIUM: { caught: 83.2, alarms: 40.8, dx: 9, dy: -12 } } },
];
export const SCOREBOARD_SKILLS = 125;

/** The 95% range of a share measured on so few skills, in percent (Wilson's interval). */
export function range(percent: number, skills = SCOREBOARD_SKILLS): [low: number, high: number] {
  const [p, z] = [percent / 100, 1.96];
  const spread = z * Math.sqrt((p * (1 - p)) / skills + (z / (2 * skills)) ** 2);
  const [middle, scale] = [p + (z * z) / (2 * skills), 1 + (z * z) / skills];
  return [(100 * (middle - spread)) / scale, (100 * (middle + spread)) / scale];
}
