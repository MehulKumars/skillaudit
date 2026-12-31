// The top of every page made with React. course.html has the same links in its HTML.
import type { ReactNode } from "react";
import { Shield } from "./Marks";

const PAGES = [
  ["check", "Check", "./"],
  ["write", "Write", "./write.html"],
  ["learn", "Learn", "./course.html"],
] as const;

/** `beside`: open the other pages in a new tab, because leaving this one would throw a report away. */
export function Masthead({ here, beside = false, children }: { here: "check" | "write"; beside?: boolean; children?: ReactNode }) {
  return (
    <header className="masthead">
      <div className="frame masthead-inner">
        <p className="wordmark">
          <Shield />
          <span>skillaudit</span>
        </p>
        <nav className="masthead-links" aria-label="Pages">
          {children}
          {PAGES.map(([id, name, address]) =>
            id === here ? (
              <a key={id} href={address} aria-current="page" onClick={beside ? (event) => event.preventDefault() : undefined}>
                {name}
              </a>
            ) : (
              <a key={id} href={address} {...(beside ? { target: "_blank", rel: "noopener" } : {})}>
                {name}
                {beside && <span className="visually-hidden"> (opens in a new tab)</span>}
              </a>
            ),
          )}
        </nav>
      </div>
    </header>
  );
}
