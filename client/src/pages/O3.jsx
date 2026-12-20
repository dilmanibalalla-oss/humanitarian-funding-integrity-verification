import React, { useEffect, useState } from "react";
import { api, runJob } from "../api.js";
import { Card, Table, Progress, ErrorBox, ms, short } from "../components.jsx";

const SYS = ["baseline", "comparator", "ledger"];

export default function O3() {
  const [demo, setDemo] = useState(null);
  const [p, setP] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [holder, setHolder] = useState("H1");
  const [system, setSystem] = useState("ledger");
  const [role, setRole] = useState("reader");
  const [records, setRecords] = useState(null);
  const [evidence, setEvidence] = useState(null);

  useEffect(() => { api("/o3/latest").then(setDemo).catch(() => {}); }, []);
  useEffect(() => {
    api(`/o3/records?system=${system}&role=${role}&limit=10`).then(setRecords).catch(() => {});
    api(`/o3/evidence?system=${system}&limit=10`).then(setEvidence).catch(() => {});
  }, [system, role, demo]);

  async function start() {
    setBusy(true); setError(null);
    try { setDemo(await runJob("/o3/demo", { holder }, setP)); } catch (e) { setError(e.message); }
    setBusy(false);
  }

  return (
    <>
      <Card title="O3 · Develop — load the real versions into all three systems">
        <p>Each version is published in date order into the <b>baseline</b>, the <b>comparator</b> and the <b>ledger</b> with the same rules. Corrections (UPDATE, REMOVE) are signed by the correction approver. After each version the independent verifier checks every system.</p>
        <div className="row">
          <label>Comparator digest holder:&nbsp;
            <select value={holder} onChange={(e) => setHolder(e.target.value)}><option>H1</option><option>H2</option></select>
          </label>
          <button onClick={start} disabled={busy}>{busy ? "Running…" : "Run demonstration (V1 → V3)"}</button>
        </div>
        {busy && <Progress p={p} />}
        <ErrorBox error={error} />
      </Card>
      {demo && (
        <Card title={`Result · holder ${demo.holder} · ${new Date(demo.at).toLocaleString()}`}>
          <Table columns={[
            { key: "version", label: "Version" },
            { key: "ch", label: "Insert / update / remove", render: (r) => `${r.inserts} / ${r.updates} / ${r.removes}` },
            ...SYS.map((s) => ({ key: s, label: `${s}: ms per change`, render: (r) => ms(r.msPerChange[s]) })),
            ...SYS.map((s) => ({ key: s + "f", label: `${s}: findings`, render: (r) => <span className={r.checks[s].findings ? "bad" : "good"}>{r.checks[s].findings}</span> }))
          ]} rows={demo.steps} />
          <p className="muted">0 findings = no false alarms on real legitimate changes. Timing here is from a single demonstration; use O4 timing for repeated runs.</p>
        </Card>
      )}
      <Card title="Browse a system (latest demonstration only)">
        <div className="row">
          <select value={system} onChange={(e) => setSystem(e.target.value)}>{SYS.map((s) => <option key={s}>{s}</option>)}</select>
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="reader">as ordinary user (restricted fields hidden)</option>
            <option value="verifier">as independent verifier (full records)</option>
          </select>
        </div>
        {records?.message && <p className="muted">{records.message}</p>}
        <Table columns={[
          { key: "token", label: "Token", render: (r) => <code>{short(r.token)}</code> }, { key: "version", label: "Ver." },
          { key: "activity", label: "Activity", render: (r) => r.fields.activity_id }, { key: "date", label: "Date", render: (r) => r.fields.transaction_date },
          { key: "value", label: "Amount", render: (r) => r.fields.value ?? "🔒" }, { key: "prov", label: "Provider", render: (r) => r.fields.provider_name ?? "🔒" }
        ]} rows={records?.records} />
        <h4>Latest evidence entries ({system})</h4>
        <pre className="small">{evidence?.entries?.length ? JSON.stringify(evidence.entries.slice(0, 4), null, 1) : "—"}</pre>
      </Card>
    </>
  );
}
