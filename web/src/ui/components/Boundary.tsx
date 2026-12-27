import { Component, type ReactNode } from "react";

/** If drawing the page fails, say so. A blank page after a scan could be taken for a clean result. */
export class Boundary extends Component<{ children: ReactNode }, { broken: boolean }> {
  override state = { broken: false };

  static getDerivedStateFromError() {
    return { broken: true };
  }

  override render() {
    if (!this.state.broken) return this.props.children;
    return (
      <main className="frame broken">
        <h1>This page stopped working.</h1>
        <p>There is no result to rely on. Reload the page and scan again. Your files were not sent anywhere.</p>
        <button type="button" className="button" onClick={() => window.location.reload()}>
          Reload the page
        </button>
      </main>
    );
  }
}
