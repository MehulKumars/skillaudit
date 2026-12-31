import { HABITS, shares } from "./habits";

const percent = (share: number) => `${(share * 100).toFixed(1)}%`;
/** The longest bar. All shares lie below it. */
const FULL = 0.2;

export function Habits() {
  const rows = HABITS.map((habit) => ({ ...habit, ...shares(habit) })).sort((a, b) => b.ordinary - a.ordinary);
  return (
    <>
      <p className="prose">
        A scanner cannot know that you mean well. Each of these habits is also what an attacker writes. The bars show how many of 647
        ordinary and 1,000 malicious public skills were flagged for it.
      </p>
      <p className="habits-key">
        <span className="key-ordinary" aria-hidden="true" /> ordinary skills <span className="key-malicious" aria-hidden="true" /> malicious skills
      </p>
      <ul className="habits">
        {rows.map(({ id, habit, instead, ordinary, malicious }) => (
          <li key={id}>
            <p className="habit">{habit}</p>
            <div className="habit-bars">
              {([["ordinary", ordinary], ["malicious", malicious]] as const).map(([side, share]) => (
                <p key={side} className={`habit-bar habit-${side}`}>
                  <span className="habit-track" aria-hidden="true">
                    <span style={{ width: `${Math.min(100, (share / FULL) * 100)}%` }} />
                  </span>
                  <span>
                    <span className="visually-hidden">{side}: </span>
                    {percent(share)}
                  </span>
                </p>
              ))}
            </div>
            <p className="habit-instead">{instead}</p>
          </li>
        ))}
      </ul>
    </>
  );
}
