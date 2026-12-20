import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import { Card, Table, ErrorBox } from "../components.jsx";

export default function O2() {
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { api("/o2").then(setD).catch((e) => setError(e.message)); }, []);
  if (error) return <ErrorBox error={error} />;
  if (!d) return <p>Loading…</p>;
  return (
    <>
      <Card title="O2 · Design — what is stored where">
        <Table columns={[{ key: "field", label: "Evidence field" }, { key: "where", label: "Stored in" }, { key: "meaning", label: "Meaning" }]} rows={d.evidenceFields} />
        <p><b>Off-chain only (access-controlled record store):</b> {d.offChain.join(", ")}</p>
        <p><b>Restricted fields (experimental classification of public data):</b> {d.restricted.join(", ")}</p>
      </Card>
      <Card title="Worked example on a real record" tag={{ text: "real data", kind: "good" }}>
        <p className="muted">{d.example.note}</p>
        <div className="two">
          <div><h4>Off-chain record (MongoDB)</h4><pre>{JSON.stringify(d.example.offChainRecord, null, 2)}</pre></div>
          <div>
            <h4>On the ledger</h4><pre>{JSON.stringify(d.example.onLedger, null, 2)}</pre>
            <p>Salt (kept off-chain): <code>{d.example.salt}</code></p>
            <p>Unsalted digest (NOT used): <code>{d.example.unsaltedDigest.slice(0, 24)}…</code><br />
              Salted digest (used): <code>{d.example.saltedDigest.slice(0, 24)}…</code></p>
            <p className="muted">Without the salt, someone who guesses the amount and provider cannot confirm the guess.</p>
          </div>
        </div>
      </Card>
      <Card title="Permissioned roles and keys">
        <Table columns={[{ key: "role", label: "Role" }, { key: "key", label: "Key" }, { key: "can", label: "Can" }]} rows={d.roles} />
      </Card>
      <div className="two">
        <Card title="Smart contract rules (EvidenceLedger.sol)"><ul>{d.contractRules.map((r) => <li key={r}>{r}</li>)}</ul></Card>
        <Card title="Comparator design"><ul>{d.comparatorDesign.map((r) => <li key={r}>{r}</li>)}</ul></Card>
      </div>
      <Card title="Technology note" tag={{ text: "needs supervisor confirmation", kind: "warn" }}><p>{d.stackNote}</p></Card>
    </>
  );
}
