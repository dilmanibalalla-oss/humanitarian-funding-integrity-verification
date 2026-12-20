import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import { Card, Table, ErrorBox, short } from "../components.jsx";

const yes = (b) => (b ? "✓" : "");

export default function O1() {
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { api("/o1").then(setD).catch((e) => setError(e.message)); }, []);
  if (error) return <ErrorBox error={error} />;
  if (!d) return <p>Loading…</p>;
  const levels = d.threatModel.levels;
  return (
    <>
      <Card title="O1 · Identify — integrity requirements" tag={{ text: "derived from the proposal" }}>
        <Table columns={[{ key: "id", label: "ID" }, { key: "text", label: "Requirement" }, { key: "source", label: "Proposal section" }]} rows={d.requirements} />
        <p className="muted">The critical literature review is written in the thesis. This page holds its outputs as data, so the later objectives use exactly these definitions.</p>
      </Card>
      <Card title="Threat model — attacker levels and their powers">
        <Table columns={[
          { key: "level", label: "Level" }, { key: "info", label: "Attacker" },
          { key: "rs", label: "Record store", render: (r) => yes(r.powers.comparator.H1.recordStore) },
          { key: "as", label: "Audit store", render: (r) => yes(r.powers.comparator.H1.auditStore) },
          { key: "d1", label: "Digest (H1)", render: (r) => yes(r.powers.comparator.H1.digestStore) },
          { key: "d2", label: "Digest (H2)", render: (r) => yes(r.powers.comparator.H2.digestStore) },
          { key: "lk", label: "Ledger node keys", render: (r) => r.powers.ledger.H1.ledgerKeys.join(", ") }
        ]} rows={levels} />
        <p><b>Attack types:</b> {d.threatModel.attackTypes.map((t) => t.replaceAll("_", " ")).join(" · ")}</p>
        <p><b>H1:</b> {d.threatModel.holders.H1}<br /><b>H2:</b> {d.threatModel.holders.H2}</p>
      </Card>
      <Card title="Choice of the conventional comparator">
        <Table columns={[{ key: "option", label: "Option" }, { key: "decision", label: "Decision" }, { key: "sources", label: "Sources (from proposal)" }]} rows={d.comparator} />
      </Card>
      <Card title="Dataset analysis — real UNDP Sri Lanka IATI versions" tag={{ text: "real data", kind: "good" }}>
        <p className="muted">{d.dataset.source}. {d.dataset.note}</p>
        <Table columns={[
          { key: "label", label: "Version" }, { key: "generated", label: "Generated" }, { key: "activities", label: "Activities" },
          { key: "transactions", label: "Transactions" }, { key: "incomingEntries", label: "Incoming-funds entries" },
          { key: "incomingActivities", label: "…across activities" }, { key: "humanitarianActivities", label: "Humanitarian activities" },
          { key: "negativeEntries", label: "Negative entries" }, { key: "range", label: "Date range", render: (r) => `${r.dateFrom} → ${r.dateTo}` },
          { key: "sha256", label: "SHA-256", render: (r) => <code>{short(r.sha256)}</code> }
        ]} rows={d.dataset.stats} />
        <h4>Real changes between versions (the legitimate-change workload)</h4>
        <Table columns={[
          { key: "v", label: "From → to", render: (r) => `${r.from} → ${r.to}` }, { key: "inserted", label: "New entries" },
          { key: "updated", label: "Changed entries" }, { key: "removed", label: "Removed entries" },
          { key: "f", label: "Changed fields", render: (r) => Object.entries(r.fieldChanges).map(([k, v]) => `${k} (${v})`).join(", ") || "—" }
        ]} rows={d.dataset.diffs} />
        <p className="muted">Removals plus new entries in V2 → V3 come from year-to-date re-dating: the matching key contains the date, so a re-dated entry appears as a removal and an addition. These are normal publishing changes, never described as improper.</p>
      </Card>
    </>
  );
}
