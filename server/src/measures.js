// Time and storage measures (proposal Section 3.5) and the timing harness.
import { BSON } from "mongodb";
import { newRun } from "./runtime.js";
import { loadAllVersions } from "./ingest.js";
import { publishVersion, Publisher } from "./publisher.js";
import { verify } from "./verifier.js";
import { saveResult } from "./experiment.js";
import { SYSTEMS } from "./threatModel.js";

export const median = (a) => {
  if (!a.length) return null;
  const s = [...a].sort((x, y) => x - y);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};
const bytesOf = (docs) => docs.reduce((n, d) => n + BSON.calculateObjectSize(d), 0);

// Storage layout of EvidenceLedger.Entry: 6 x bytes32 + one packed slot = 7 slots.
const SLOT = 32, ENTRY_SLOTS = 7, EVENT_BYTES = 4 * 32 + 10 * 32;

/** Storage of each system. Evidence = what the system adds on top of the shared record store. */
export async function measureStorage(run) {
  const out = {};
  for (const name of SYSTEMS) {
    const sys = run.systems[name];
    const records = await sys.records.find({}).toArray();
    const recordBytes = bytesOf(records);
    let evidenceBytes, method;
    if (name === "ledger") {
      const entries = await sys.readEntries();
      const tokens = new Set(entries.map((e) => e.token)).size;
      const approvals = entries.filter((e) => Number(e.op) !== 1).length;
      const state = entries.length * ENTRY_SLOTS * SLOT + tokens * SLOT + approvals * SLOT + SLOT;
      const events = entries.length * EVENT_BYTES;
      evidenceBytes = state + events;
      method = `on-chain state estimated from the storage layout (${state} B) + event logs (${events} B); Hardhat's own database files are not measured`;
    } else {
      const log = await sys.log.find({}).toArray();
      const apps = await sys.approvals.find({}).toArray();
      const anchor = name === "comparator" ? await sys.holderStore().find({}).toArray() : [];
      evidenceBytes = bytesOf(log) + bytesOf(apps) + bytesOf(anchor);
      method = "logical BSON size of evidence log + approvals" + (name === "comparator" ? " + external digest" : "");
    }
    out[name] = { liveRecords: records.length, recordBytes, evidenceBytes, evidenceBytesPerRecord: records.length ? evidenceBytes / records.length : null, method };
  }
  return out;
}

/** Repeated runs over the real versions; medians and ranges (proposal: 30 runs). */
export async function runTiming({ runs = 5, onProgress = () => {} } = {}) {
  const versions = loadAllVersions();
  const publisher = new Publisher();
  const perRun = [];
  for (let r = 0; r < runs; r++) {
    const run = await newRun({ holder: "H1", publisher });
    const times = Object.fromEntries(SYSTEMS.map((n) => [n, []]));
    for (const v of versions) {
      const res = await publishVersion({ ...run, version: v, backups: false });
      for (const n of SYSTEMS) times[n].push(...res.timings[n]);
    }
    const verifyMs = {};
    for (const n of SYSTEMS) verifyMs[n] = (await verify(run.systems[n], run.ctx)).ms;
    perRun.push({
      run: r + 1,
      processingMedianMs: Object.fromEntries(SYSTEMS.map((n) => [n, median(times[n])])),
      verifyMs,
      changes: times.baseline.length,
      ledgerGasMedian: median(run.systems.ledger.gas),
      storage: await measureStorage(run)
    });
    onProgress({ done: r + 1, total: runs, current: `run ${r + 1}` });
  }
  const stat = (vals) => ({ median: median(vals), min: Math.min(...vals), max: Math.max(...vals) });
  const summary = Object.fromEntries(SYSTEMS.map((n) => [n, {
    processingMsPerChange: stat(perRun.map((p) => p.processingMedianMs[n])),
    verificationMs: stat(perRun.map((p) => p.verifyMs[n])),
    evidenceBytesPerRecord: stat(perRun.map((p) => p.storage[n].evidenceBytesPerRecord)),
    storageMethod: perRun[0].storage[n].method
  }]));
  const result = {
    id: `timing-${Date.now()}`, at: new Date().toISOString(), runs,
    note: runs < 30 ? `Only ${runs} runs. The proposal requires 30 runs for reported results.` : "30 or more runs, as planned in the proposal.",
    environment: { node: process.version, platform: process.platform, chain: "Hardhat local node (automine), one process" },
    ledgerGasMedian: median(perRun.map((p) => p.ledgerGasMedian)),
    summary, perRun
  };
  await saveResult("timing", result);
  return result;
}
