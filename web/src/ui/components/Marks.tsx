// Small marks shared by every part of a report. Colour is only ever in the square, never in the
// words beside it, so nothing depends on seeing the colour.
import type { Severity, Verdict } from "../../engine/types";
import { SEVERITY_LABEL } from "../labels";
import { isReassuring, verdictSeverity } from "../verdicts";

export const Swatch = ({ tone }: { tone: Severity | "clean" }) => (
  <span className={`swatch tone-${tone}`} aria-hidden="true" />
);

/** A good verdict that covers only part of a skill gets a hatched mark, not the colour of a good one. */
export const VerdictMark = ({ verdict, complete = true }: { verdict: Verdict; complete?: boolean }) => (
  <span className="verdict">
    {complete || !isReassuring(verdict) ? (
      <Swatch tone={verdictSeverity(verdict)} />
    ) : (
      <span className="swatch swatch-unknown" aria-hidden="true" />
    )}
    {verdict}
  </span>
);

export const SeverityMark = ({ severity }: { severity: Severity }) => (
  <span className="severity">
    <Swatch tone={severity} />
    {SEVERITY_LABEL[severity]}
  </span>
);

export function Shield() {
  return (
    <svg className="shield" viewBox="0 0 96 96" aria-hidden="true">
      <path className="shield-body" d="M48 6 L82 18 V44 C82 66 67 82 48 90 C29 82 14 66 14 44 V18 Z" />
      <circle className="shield-glass" cx="44" cy="43" r="14" />
      <line className="shield-glass" x1="54.5" y1="53.5" x2="66" y2="65" />
    </svg>
  );
}

/** A link to another site opens beside the page: leaving it would throw the report away. */
export function OutsideLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {children}
      <span className="visually-hidden"> (opens in a new tab)</span>
    </a>
  );
}
