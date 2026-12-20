import React from "react";

export function Table({ columns, rows, empty = "No data yet." }) {
  if (!rows?.length) return <p className="muted">{empty}</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr>{columns.map((c) => <th key={c.key}>{c.label}</th>)}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>{columns.map((c) => <td key={c.key}>{c.render ? c.render(r) : String(r[c.key] ?? "")}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Card({ title, children, tag }) {
  return (
    <section className="card">
      <h3>{title} {tag && <span className={`tag ${tag.kind || ""}`}>{tag.text}</span>}</h3>
      {children}
    </section>
  );
}

export function Progress({ p }) {
  if (!p) return null;
  const pct = p.total ? Math.round((100 * p.done) / p.total) : 0;
  return (
    <div className="progress">
      <div className="bar"><div style={{ width: `${pct}%` }} /></div>
      <span>{p.done} / {p.total} {p.current ? `· ${p.current}` : ""}</span>
    </div>
  );
}

export function Outcome({ value }) {
  return <span className={`outcome ${value}`}>{value}</span>;
}

export const short = (h) => (h ? `${String(h).slice(0, 10)}…` : "");
export const ms = (v) => (v == null ? "—" : `${v.toFixed(v < 10 ? 2 : 0)} ms`);
export const pct = (v) => (v == null ? "—" : `${Math.round(v * 100)}%`);

export function ErrorBox({ error }) {
  return error ? <div className="error">⚠ {error}</div> : null;
}
