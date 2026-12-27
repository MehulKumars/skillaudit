import { plural } from "../format";

/** The most that one press adds, so that the page never stops to draw thousands of items at once. */
const LEAP = 500;

interface ShowMoreProps {
  shown: number;
  total: number;
  step: number;
  noun: string;
  onMore: (by: number) => void;
}

export function ShowMore({ shown, total, step, noun, onMore }: ShowMoreProps) {
  if (shown >= total) return null;
  const rest = total - shown;
  return (
    <div className="show-more">
      <p>
        Showing {shown.toLocaleString("en")} of {plural(total, noun)}.
      </p>
      <button type="button" className="button button-quiet button-small" onClick={() => onMore(step)}>
        Show {Math.min(step, rest).toLocaleString("en")} more
      </button>
      {rest > step && (
        <button type="button" className="text-button" onClick={() => onMore(LEAP)}>
          {rest > LEAP ? `Show ${LEAP} more` : `Show all ${total.toLocaleString("en")}`}
        </button>
      )}
    </div>
  );
}
