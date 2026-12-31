// What happens to a visitor's files, as one drawing: everything on this side of the line stays in the tab.
export function Journey() {
  return (
    <figure className="journey">
      <svg viewBox="0 0 640 178" role="img" aria-labelledby="journey-title">
        <title id="journey-title">Your files go to the scanner inside this tab, and a report comes out. Nothing crosses to a server.</title>
        <path className="journey-tab" d="M1 177 V1 H480 V177 Z M1 34 H480" />
        <circle cx="17" cy="18" r="4" />
        <circle cx="31" cy="18" r="4" />
        <circle cx="45" cy="18" r="4" />
        <text x="240" y="23">
          This tab
        </text>
        <g className="journey-files">
          <path className="journey-sheet" d="M52 68 H84 L98 82 V134 H52 Z" />
          <path d="M84 68 V82 H98 M61 94 H88 M61 104 H88 M61 114 H78" />
        </g>
        <path className="journey-flow" d="M112 101 H186" />
        <path className="journey-tip" d="M186 95 L198 101 L186 107 Z" />
        <g className="journey-scanner">
          <path className="journey-shield" d="M240 60 L276 73 V101 C276 123 259 138 240 145 C221 138 204 123 204 101 V73 Z" />
          <path className="journey-ray" d="M212 100 H268" />
        </g>
        <path className="journey-flow" d="M284 101 H358" />
        <path className="journey-tip" d="M358 95 L370 101 L358 107 Z" />
        <path className="journey-sheet" d="M382 68 H436 V134 H382 Z" />
        <path d="M400 82 H427 M400 98 H427 M400 114 H418" />
        <path className="journey-marks" d="M389 82 H394 M389 98 H394 M389 114 H394" />
        <text x="75" y="160">
          Your files
        </text>
        <text x="240" y="165">
          Read, never run
        </text>
        <text x="409" y="160">
          Your report
        </text>
        <path className="journey-server" d="M536 70 H604 V92 H536 Z M536 100 H604 V122 H536 Z M545 81 H551 M545 111 H551" />
        <path className="journey-cut" d="M488 96 H522 M498 86 L512 106 M512 86 L498 106" />
        <text x="566" y="150">
          Any server
        </text>
      </svg>
    </figure>
  );
}
