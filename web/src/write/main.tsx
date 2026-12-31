import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import engineFiles from "virtual:engine-files";
import { createEngine } from "../engine";
import { Boundary } from "../ui/components/Boundary";
import "../ui/styles/index.css";
import { App } from "./App";
import "./write.css";

const root = document.getElementById("root");
if (!root) throw new Error("write.html has no #root element");

const scannerBytes = Object.values(engineFiles.sizes).reduce((sum, bytes) => sum + bytes, 0);

createRoot(root).render(
  <StrictMode>
    <Boundary>
      <App engine={createEngine()} scannerBytes={scannerBytes} />
    </Boundary>
  </StrictMode>,
);
