// What the page needs from the rest of the code. main.tsx passes the real parts in; tests pass
// stand-ins.
import type { Engine, ScanInput } from "../engine/types";
import type { InputReaders } from "../input/types";

export interface Example {
  id: string;
  title: string;
  description: string;
}

export interface Inputs extends InputReaders {
  listExamples(): readonly Example[];
  loadExample(id: string): Promise<ScanInput>;
}

export interface Ports {
  engine: Engine;
  inputs: Inputs;
  /** How much the first scan downloads, so the page can say so beforehand. */
  scannerBytes: number;
}
