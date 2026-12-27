import type { ReactNode } from "react";

/** One numbered section. The number is counted by the stylesheet, so an absent section leaves no gap. */
export function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section className="section" aria-labelledby={id}>
      <h2 className="section-label" id={id} tabIndex={-1}>
        {title}
      </h2>
      <div className="section-body">{children}</div>
    </section>
  );
}

/** Move the reader to a part of the page without touching the address bar, which holds the view. */
export function goTo(id: string): void {
  const target = document.getElementById(id);
  if (!target) return;
  target.focus({ preventScroll: true });
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  target.scrollIntoView({ block: "start", behavior: calm ? "auto" : "smooth" });
}
