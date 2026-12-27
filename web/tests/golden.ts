// The golden files, made by tools/build_golden.py, for every test that needs them.
import { readFileSync } from "node:fs";
import { type Bundle, fromBundle } from "../src/input/bundle.ts";

const read = <T>(name: string): T => JSON.parse(readFileSync(new URL(`golden/${name}.json`, import.meta.url), "utf8")) as T;

export type GoldenReport = Record<string, unknown> & { files: Record<string, unknown>[] };

/** The demo folder, as a visitor would drop it. */
export const demoFolder = () => fromBundle(read<Bundle>("demo-skills"));
/** A .zip and a .tar.gz. */
export const archives = () => fromBundle(read<Bundle>("archives")).files;
/** What the command line reports, by unit name. */
export const commandLineReports = (of: "demo-skills" | "archives") => read<Record<string, GoldenReport>>(`${of}.reports`);
export const madeWith = () => read<{ skillaudit: string; skillaudit_sha256: string }>("made-with");

/** A report without what depends on when and where the scan ran. VOLATILE_*_FIELDS in the tool. */
export function comparable(json: string): GoldenReport {
  const { started: _s, finished: _f, duration_s: _d, target: _t, ...report } = JSON.parse(json) as GoldenReport;
  return { ...report, files: report.files.map(({ mtime: _m, mode: _p, ...file }) => file) };
}
