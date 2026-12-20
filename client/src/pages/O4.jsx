import React, { useEffect, useState } from "react";
import { api, runJob } from "../api.js";
import { Card, Table, Progress, ErrorBox, Outcome, ms, pct } from "../components.jsx";

const SYS = ["baseline", "comparator", "ledger"];

function Matrix({ exp, holder }) {
  const rows = [];
  for (const level of exp.levels) for (const type of exp.types) {
    const cell = (s) => exp.rows.find((r) => r.holder === holder && r.level === level && r.type === type && r.system === s);
    if (!cell("ledger")) continue;
    rows.push({ level, type, cells: Object.fromEntries(SYS.map((s) => [s, cell(s)])) });
  }
  return (
    <Table columns={[
      { key: "level", label: "Level" }, { key: "type", label: "Attack type", render: (r) => r.type.replaceAll("_", " ") },
      ...SYS.map((s) => ({ key: s, label: s, render: (r) => <span title={(r.cells[s].notes || []).join("; ")}><Outcome value={r.cells[s].outcome} /> <small>{r.cells[s].mechanism.join(",")}</small></span> }))
    ]} rows={rows} />
  );
}

export default function O4() {
  const [files, setFiles] = useState([]);
  const [file, setFile] = useState("");
  const [latest, setLatest] = useState({});
  const [p, setP] = useState(null);
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [runs, setRuns] = useState(5);
  const [holder, setHolder] = useState("H2");

  const refresh = () => api("/o4/latest").then(setLatest).catch(() => {});
  useEffect(() => {
    api("/attacks").then((f) => { setFiles(f); if (f[0]) setFile(f[0].file); }).catch((e) => setError(e.message));
    refresh();
  }, []);

  async function go(kind, path, body) {
    setBusy(kind); setError(null); setP(null);
    try { await runJob(path, body, setP); await refresh(); } catch (e) { setError(e.message); }
    setBusy(null);
  }
  const exp = latest.experiment, timing = latest.timing, privacy = latest.privacy;

  return (
    <>
      <Card title="O4 · Test — attack experiment">
        <p>Every attack runs against every system under both digest-holder conditions, always from the same clean state (V1 and V2 loaded). Afterwards the real V3 corrections are applied to measure false alarms.</p>
        <div className="row">
          <label>Attack file:&nbsp;<select value={file} onChange={(e) => setFile(e.target.value)}>{files.map((f) => <option key={f.file}>{f.file}</option>)}</select></label>
          <button disabled={!!busy || !file} onClick={() => go("experiment", "/o4/experiment", { attackFile: file })}>{busy === "experiment" ? "Running… (a few minutes)" : "Run experiment"}</button>
        </div>
        {busy === "experiment" && <Progress p={p} />}
        <ErrorBox error={error} />
      </Card>

      {exp && (
        <Card title={`Detection matrix · ${exp.attackFile}`} tag={{ text: exp.label, kind: exp.sealed ? "good" : "warn" }}>
          <p className="muted">File SHA-256: <code>{exp.attackFileSha256}</code> · {exp.rows.length} trials · {new Date(exp.finishedAt).toLocaleString()}</p>
          <div className="row">Holder:&nbsp;<select value={holder} onChange={(e) => setHolder(e.target.value)}>{exp.holders.map((h) => <option key={h}>{h}</option>)}</select></div>
          <Matrix exp={exp} holder={holder} />
          <h4>Undetected-success rate (undetected ÷ succeeded; blocked attempts excluded)</h4>
          <Table columns={[
            { key: "holder", label: "Holder" }, { key: "level", label: "Level" }, { key: "system", label: "System" },
            { key: "attempts", label: "Attempts" }, { key: "blocked", label: "Blocked" }, { key: "detected", label: "Detected" },
            { key: "undetected", label: "Undetected" }, { key: "r", label: "Undetected-success rate", render: (r) => pct(r.undetectedSuccessRate) }
          ]} rows={exp.summary.filter((s) => s.holder === holder)} />
          <h4>False alarms on real legitimate changes</h4>
          <Table columns={[{ key: "h", label: "Holder" }, { key: "w", label: "Workload" }, ...SYS.map((s) => ({ key: s, label: s, render: (r) => r.res[s].findings }))]}
            rows={exp.holders.map((h) => ({ h, w: `${exp.legit[h].workload.versions.join(", ")}: ${exp.legit[h].workload.changes} changes`, res: exp.legit[h].workload.result }))} />
        </Card>
      )}

      <Card title="Time and storage (repeated runs)">
        <div className="row">
          <label>Runs:&nbsp;<input type="number" min="1" max="50" value={runs} onChange={(e) => setRuns(e.target.value)} /></label>
          <button disabled={!!busy} onClick={() => go("timing", "/o4/timing", { runs })}>{busy === "timing" ? "Running…" : "Run timing"}</button>
          <span className="muted">The proposal uses 30 runs (about 6 minutes).</span>
        </div>
        {busy === "timing" && <Progress p={p} />}
        {timing && (
          <>
            <p className="muted">{timing.note} · median ledger gas per change: {timing.ledgerGasMedian}</p>
            <Table columns={[
              { key: "s", label: "System" },
              { key: "p", label: "Processing per change: median (min–max)", render: (r) => `${ms(r.v.processingMsPerChange.median)} (${ms(r.v.processingMsPerChange.min)}–${ms(r.v.processingMsPerChange.max)})` },
              { key: "v", label: "Verification of full state", render: (r) => ms(r.v.verificationMs.median) },
              { key: "st", label: "Evidence storage per record", render: (r) => `${Math.round(r.v.evidenceBytesPerRecord.median)} B` },
              { key: "m", label: "Storage method", render: (r) => <small>{r.v.storageMethod}</small> }
            ]} rows={SYS.map((s) => ({ s, v: timing.summary[s] }))} />
          </>
        )}
      </Card>

      <Card title="Privacy checks P1–P5">
        <button disabled={!!busy} onClick={() => go("privacy", "/o4/privacy")}>{busy === "privacy" ? "Running…" : "Run privacy checks"}</button>
        {busy === "privacy" && <Progress p={p} />}
        {privacy && (
          <Table columns={[
            { key: "id", label: "Check" }, { key: "name", label: "Name" },
            { key: "pass", label: "Result", render: (r) => (r.pass == null ? "—" : r.pass ? <span className="good">pass</span> : <span className="bad">fail</span>) },
            { key: "detail", label: "Detail" }
          ]} rows={privacy.checks} />
        )}
      </Card>
    </>
  );
}
