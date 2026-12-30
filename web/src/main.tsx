import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import engineFiles from "virtual:engine-files";
import { createEngine } from "./engine";
import { fromDrop, fromFileList, fromPastedText, listExamples, loadExample } from "./input";
import { fromLink } from "./github";
import { App } from "./ui/App";
import { Boundary } from "./ui/components/Boundary";
import "./ui/styles/index.css";

const root = document.getElementById("root");
if (!root) throw new Error("index.html has no #root element");

const engine = createEngine();
const inputs = { fromDrop, fromFileList, fromPastedText, fromLink, listExamples, loadExample };
const scannerBytes = Object.values(engineFiles.sizes).reduce((sum, bytes) => sum + bytes, 0);

createRoot(root).render(
  <StrictMode>
    <Boundary>
      <App engine={engine} inputs={inputs} scannerBytes={scannerBytes} />
    </Boundary>
  </StrictMode>,
);
