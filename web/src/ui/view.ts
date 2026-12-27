// The part of the page's state that lives in the address bar, after the "#". Browsers never send
// that part to a server. It holds only choices from fixed lists and a position number: never a file
// name, a search or anything else that came from the visitor's files.
import { SEVERITIES, type Severity } from "../engine/types";
import type { Grouping } from "./findings";

export interface View {
  /** Position of the open report in the scan, or null for the overview. */
  skill: number | null;
  severities: Severity[];
  grouping: Grouping;
}

export const DEFAULT_VIEW: View = { skill: null, severities: [], grouping: "severity" };

export function parseView(hash: string): View {
  const params = new URLSearchParams(hash.replace(/^#/, ""));
  const skill = params.get("skill") ?? "";
  const asked = (params.get("severity") ?? "").split(",");
  return {
    // Counted from 1 in the address, as a person would.
    skill: /^[1-9]\d{0,5}$/.test(skill) ? Number(skill) - 1 : null,
    severities: SEVERITIES.filter((severity) => asked.includes(severity)),
    grouping: params.get("group") === "file" ? "file" : "severity",
  };
}

/** "" for the default view, otherwise a string that starts with "#". */
export function formatView(view: View): string {
  const parts: string[] = [];
  if (view.skill !== null) parts.push(`skill=${view.skill + 1}`);
  if (view.severities.length > 0) parts.push(`severity=${SEVERITIES.filter((s) => view.severities.includes(s)).join(",")}`);
  if (view.grouping === "file") parts.push("group=file");
  return parts.length > 0 ? `#${parts.join("&")}` : "";
}
