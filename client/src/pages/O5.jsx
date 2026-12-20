import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import { Card, Table, ErrorBox, pct, ms } from "../components.jsx";

export default function O5() {
  const [e, setE] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { api("/o5/evaluate").then(setE).catch((x) => setError(x.message)); }, []);
  if (error) return <ErrorBox error={error} />;
  if (!e) return <p>Loading…</p>;
  if (!e.ready) return <Card title="O5 · Evaluate"><p>{e.message}</p></Card>;
  return (
    <>
      {e.warnings.map((w) => <div key={w} className="warnbox">⚠ {w}</div>)}
      <Card title="O5 · Evaluate — failure condition (proposal Section 3.5)" tag={{ text: e.label, kind: e.sealed ? "good" : "warn" }}>
        <p><b>Overall verdict:</b> <span className={e.overall === "CLAIM HOLDS" ? "good" : "bad"}>{e.overall}</span></p>
        <ul>{e.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
        <p className="muted">Rule: per level and holder the claim fails if the ledger's undetected-success rate is not lower than the comparator's. Overall it fails if no combination is lower, or if every lower combination needs more than twice the comparator's median processing time or storage per record, or has a higher false-alarm rate.</p>
      </Card>
      <Card title="Per attacker level and digest-holder condition">
        <Table columns={[
          { key: "holder", label: "Holder" }, { key: "level", label: "Level" },
          { key: "baseline", label: "Baseline", render: (r) => pct(r.baseline) }, { key: "comparator", label: "Comparator", render: (r) => pct(r.comparator) },
          { key: "ledger", label: "Ledger", render: (r) => pct(r.ledger) },
          { key: "verdict", label: "Verdict", render: (r) => <span className={r.verdict === "advantage" ? "good" : r.verdict === "claim fails" ? "bad" : "muted"}>{r.verdict}</span> },
          { key: "why", label: "Why" }
        ]} rows={e.cells} />
      </Card>
      <div className="two">
        <Card title="Cost">
          {e.cost ? (
            <Table columns={[{ key: "k", label: "Measure" }, { key: "v", label: "Value" }]} rows={[
              { k: "Processing per change: ledger / comparator", v: `${ms(e.cost.ledgerMs)} / ${ms(e.cost.comparatorMs)} = ×${e.cost.processingRatio.toFixed(1)}` },
              { k: "Evidence storage per record ratio", v: `×${e.cost.storageRatio.toFixed(2)}` },
              { k: "Verification: ledger / comparator", v: `${ms(e.cost.ledgerVerifyMs)} / ${ms(e.cost.comparatorVerifyMs)}` },
              { k: "Timing runs", v: e.cost.runs }
            ]} />
          ) : <p className="muted">Run timing in O4.</p>}
        </Card>
        <Card title="False alarms and privacy">
          <Table columns={[{ key: "k", label: "Measure" }, { key: "v", label: "Value" }]} rows={[
            { k: "False-alarm rate: baseline / comparator / ledger", v: `${pct(e.falseAlarms.baseline)} / ${pct(e.falseAlarms.comparator)} / ${pct(e.falseAlarms.ledger)}` },
            { k: "Restricted fields kept off the ledger (P1)", v: e.restrictedFieldsOffLedger == null ? "run privacy checks" : e.restrictedFieldsOffLedger ? "yes" : "NO" }
          ]} />
        </Card>
      </div>
    </>
  );
}
