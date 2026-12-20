import React, { useEffect, useState } from "react";
import { api } from "./api.js";
import Home from "./pages/Home.jsx";
import O3 from "./pages/O3.jsx";
import O4 from "./pages/O4.jsx";
import O5 from "./pages/O5.jsx";

const TABS = [
  { id: "home", label: "Overview", el: Home },
  { id: "o3", label: "O3 Develop", el: O3 },
  { id: "o4", label: "O4 Test", el: O4 },
  { id: "o5", label: "O5 Evaluate", el: O5 }
];

export default function App() {
  const [tab, setTab] = useState(() => location.hash.slice(1) || "home");
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { location.hash = tab; }, [tab]);
  useEffect(() => {
    api("/status").then(setStatus).catch((e) => setError(e.message));
  }, []);
  const Page = (TABS.find((t) => t.id === tab) || TABS[0]).el;
  return (
    <div className="app">
      <header>
        <div>
          <h1>Funding Record Evidence Lab</h1>
          <p className="sub">Permissioned blockchain evidence layer vs hash-chained database comparator · real UNDP Sri Lanka IATI data</p>
        </div>
        <div className={`status ${status ? "ok" : "bad"}`}>
          {status ? <>● API · MongoDB ({status.mongo}) · chain block {status.chain.block}</> : <>● {error ? "API not reachable: start the server" : "connecting…"}</>}
        </div>
      </header>
      <nav>
        {TABS.map((t) => (
          <button key={t.id} className={t.id === tab ? "active" : ""} onClick={() => setTab(t.id)}>{t.label}</button>
        ))}
      </nav>
      <main><Page status={status} go={setTab} /></main>
      <footer>Research prototype for a final-year computing project. Results from the example attack file are NOT experimental results.</footer>
    </div>
  );
}
