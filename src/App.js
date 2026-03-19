import React, { useState } from "react";
import BPFCodeExplorer from "./BPFCodeExplorer";
import BPFArchDiagram from "./BPFArchDiagram";

export default function App() {
  const [view, setView] = useState("explorer");

  return (
    <div>
      <div style={{ padding: 10 }}>
        <button onClick={() => setView("explorer")}>Explorer</button>
        <button onClick={() => setView("arch")}>Architecture</button>
      </div>

      {view === "explorer" && <BPFCodeExplorer />}
      {view === "arch" && <BPFArchDiagram />}
    </div>
  );
}
