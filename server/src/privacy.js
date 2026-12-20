// Privacy checks P1-P5 (proposal Section 3.7), prototype level only.
import { dbs } from "./db.js";
import { chain } from "./chain.js";
import { newRun } from "./runtime.js";
import { loadAllVersions, RESTRICTED_FIELDS, INTERNAL_FIELDS } from "./ingest.js";
import { publishVersion } from "./publisher.js";
import { unsaltedDigest, sha256, toBytes32, fromBytes32 } from "./crypto.js";
import { saveResult } from "./experiment.js";

/** What an ordinary (unauthorised) user may read: no restricted fields. */
export function readerView(rec) {
  const f = { ...rec.fields };
  for (const k of RESTRICTED_FIELDS) delete f[k];
  return { token: rec.token, version: rec.version, fields: f };
}

function sensitiveValues(versions) {
  const vals = new Map(); // value -> field
  for (const v of versions) for (const rec of v.records.values()) {
    for (const f of [...RESTRICTED_FIELDS, ...INTERNAL_FIELDS]) {
      if (f === "humanitarian" || f === "transaction_type") continue;
      const s = String(rec[f] ?? "");
      if (s.length >= 4) vals.set(s, f);  // shorter values (e.g. "USD") would match random hex by chance
    }
  }
  return vals;
}

export const DISCLOSURE = [
  { actor: "Record-store administrator (T2)", reads: "All record fields in the record store, salts", infers: "—" },
  { actor: "Ordinary user", reads: "Records without restricted fields (amount, currency, provider)", infers: "—" },
  { actor: "Ledger node operator (Org1/Org2/Org3)", reads: "Tokens, salted digests, versions, version links, reason codes, approver role, times", infers: "Number and timing of changes per token; not values" },
  { actor: "Independent verifier", reads: "Full records (read-only, recorded as a disclosure) + all evidence", infers: "Everything needed to recompute digests" },
  { actor: "External reader", reads: "The published IATI file (public)", infers: "Cannot link tokens to records without the publisher's token key" }
];

export async function runPrivacy({ onProgress = () => {} } = {}) {
  const versions = loadAllVersions();
  const run = await newRun({ holder: "H1" });
  for (const v of versions) await publishVersion({ ...run, version: v });
  onProgress({ done: 1, total: 2, current: "scanning" });

  const values = sensitiveValues(versions);
  const hex = (s) => Buffer.from(s, "utf8").toString("hex");

  // ---- P1: everything this run put on the ledger (calldata, event data, state)
  const c = chain().reader;
  const events = await c.queryFilter(c.filters.EntryAppended(toBytes32(run.ctx.runId)), 0, "latest");
  let blob = "";
  for (const ev of events) {
    const tx = await chain().provider.getTransaction(ev.transactionHash);
    blob += tx.data.toLowerCase() + ev.data.toLowerCase() + ev.topics.join("").toLowerCase();
  }
  const entries = await run.systems.ledger.readEntries();
  blob += JSON.stringify(entries.map((e) => e.toArray().map(String))).toLowerCase();
  const scan = (text, isHex) => {
    const hits = [];
    for (const [val, field] of values) {
      const needle = isHex ? hex(val).toLowerCase() : val;
      if (needle.length >= 8 && text.includes(needle)) hits.push({ field, value: val.length > 40 ? val.slice(0, 40) + "…" : val });
    }
    return hits;
  };
  const p1Hits = scan(blob, true);
  // The only readable text on the ledger: reason codes and source-version labels.
  const allowedText = new Set(["NEW_ENTRY", "REPUBLICATION_UPDATE", "REPUBLICATION_REMOVAL", ...versions.map((v) => v.label)]);
  const { decodeBytes32String } = await import("ethers");
  const textOnLedger = [...new Set(entries.flatMap((e) => [decodeBytes32String(e.reasonCode), decodeBytes32String(e.sourceVersion)]))];
  const unexpectedText = textOnLedger.filter((t) => !allowedText.has(t));

  // ---- P5: the same scan on the comparator's audit tables and digest store
  const comp = run.systems.comparator;
  const compText = JSON.stringify([await comp.log.find({}).toArray(), await comp.approvals.find({}).toArray(), await comp.holderStore().find({}).toArray()]);
  const p5Hits = scan(compText, false);
  const backupDocs = await dbs().backups.collection("snapshots").countDocuments();

  // ---- P2: guessing resistance. Worst case: the observer knows EVERY field exactly.
  const recs = await run.systems.ledger.records.find({}).toArray();
  const onChain = new Set(entries.map((e) => fromBytes32(e.recordDigest)));
  let confirmable = 0;
  for (const r of recs) if (onChain.has(unsaltedDigest(r.fields))) confirmable++;
  const tokenGuessable = recs.filter((r) => r.token === sha256(Buffer.from([r.fields.activity_id, r.fields.transaction_type, r.fields.transaction_date, r.fields.provider_ref].join("\x1f")))).length;

  // ---- P3: access control (application level)
  const leaked = recs.map(readerView).filter((v) => RESTRICTED_FIELDS.some((f) => f in v.fields)).length;

  const result = {
    id: `privacy-${Date.now()}`, at: new Date().toISOString(),
    checks: [
      { id: "P1", name: "Field exclusion (ledger)", pass: p1Hits.length === 0 && unexpectedText.length === 0,
        detail: `${events.length} ledger transactions (calldata, event data, contract state) scanned for ${values.size} distinct record values of 4+ characters (UTF-8). Matches: ${p1Hits.length}. Readable text on the ledger: ${textOnLedger.join(", ")} (unexpected: ${unexpectedText.length}).`, hits: p1Hits.slice(0, 10) },
      { id: "P2", name: "Guessing resistance", pass: confirmable === 0,
        detail: `Observer who knows all fields of all ${recs.length} live records can confirm ${confirmable} digests without the salt. Without salting, all ${recs.length} would be confirmable. Tokens confirmable without the publisher's key: ${tokenGuessable}.` },
      { id: "P3", name: "Access control (record store)", pass: leaked === 0,
        detail: `Reader view returns restricted fields for ${leaked} of ${recs.length} records. Limitation: enforced in the application layer; MongoDB user roles are not configured in this build.` },
      { id: "P4", name: "Disclosure per actor", pass: null, detail: "Design table (not a test).", table: DISCLOSURE },
      { id: "P5", name: "Comparator parity", pass: p5Hits.length === 0,
        detail: `Comparator evidence log, approvals and external digest scanned: ${p5Hits.length} matches. Backups (${backupDocs} copies) contain full records BY DESIGN in every system, like any database backup.`, hits: p5Hits.slice(0, 10) }
    ]
  };
  await saveResult("privacy", result);
  return result;
}
