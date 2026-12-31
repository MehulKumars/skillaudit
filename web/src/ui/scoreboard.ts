// Four scanners on the same 125 ordinary and 125 malicious skills. A test compares these numbers with
// benchmark/results/scoreboard-2026-12.md, which benchmark/scoreboard.py wrote.
export interface Scored {
  name: string;
  /** Of 100 malicious skills: rated HIGH or worse. */
  caught: number;
  /** Of 100 ordinary skills: rated HIGH or worse. */
  alarms: number;
  /** Where its name stands in the drawing. */
  label: { dx: number; dy: number; end?: boolean };
}
export const SCOREBOARD: readonly Scored[] = [
  { name: "skillaudit", caught: 64.8, alarms: 11.2, label: { dx: 12, dy: -8 } },
  { name: "Cisco", caught: 63.2, alarms: 7.2, label: { dx: 2, dy: 24 } },
  { name: "Cisco, all rules on", caught: 94.4, alarms: 89.6, label: { dx: -12, dy: 5, end: true } },
  { name: "SkillSpector", caught: 42.4, alarms: 16.8, label: { dx: 12, dy: 5 } },
  { name: "SkillFortify", caught: 76.8, alarms: 84.8, label: { dx: -12, dy: 5, end: true } },
];
export const SCOREBOARD_SKILLS = 125;
