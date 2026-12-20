// Independent verifier (read-only). Keeps NO memory between checks: every
// check reads the current stores, and in H2 it reads the publisher's website.
//
//  V1 sequence      evidence positions are 1, 2, 3 ... without gaps
//  V2 chain link    prev_hash equals the previous row's row_hash      (comparator)
//  V3 chain hash    row_hash recomputes                                (comparator)
//  V4 anchor        the digest holder's digest matches the log         (comparator)
//  V5 history       versions 1, 2, 3 ... per token; version links match
//  V6 approval      every UPDATE/REMOVE has one matching approval (signed: comparator, ledger)
//  V7 state         each record's recomputed digest equals its latest evidence, and
//                   every live evidence token has a record (and no extra records)
//  V8 ledger        contract state agrees with the emitted event history (ledger)
import { decodeBytes32String } from "ethers";
import { dbs } from "./db.js";
import { chain } from "./chain.js";
import { OP_NAMES, recoverApprover } from "./approvals.js";
import { GENESIS_HASH, ZERO, recordDigest, rowHash, fromBytes32, toBytes32 } from "./crypto.js";
import { approvalFields } from "./systems.js";

function historyChecks(entries, findings) {
  // entries: [{seq, token, record_version, op, record_digest, prev_record_digest}]
  entries.forEach((e, i) => {
    if (Number(e.seq) !== i + 1) findings.push({ check: "V1", detail: `position ${i + 1} has seq ${e.seq}` });
  });
  const latest = new Map();
  for (const e of entries) {
    const prev = latest.get(e.token);
    const expectedVersion = prev ? Number(prev.record_version) + 1 : 1;
    if (Number(e.record_version) !== expectedVersion) findings.push({ check: "V5", token: e.token, detail: `version ${e.record_version}, expected ${expectedVersion}` });
    if (e.op === "INSERT") {
      if (prev && prev.op !== "REMOVE") findings.push({ check: "V5", token: e.token, detail: "INSERT for a live record" });
      if (e.prev_record_digest !== ZERO) findings.push({ check: "V5", token: e.token, detail: "INSERT with a previous digest" });
    } else {
      if (!prev || prev.op === "REMOVE") findings.push({ check: "V5", token: e.token, detail: `${e.op} without a live record` });
      else if (e.prev_record_digest !== prev.record_digest) findings.push({ check: "V5", token: e.token, detail: "version link does not match the previous digest" });
    }
    latest.set(e.token, e);
  }
  return latest;
}

async function stateCheck(recordsCol, latest, findings) {
  const records = await recordsCol.find({}).toArray();
  const seen = new Set();
  for (const r of records) {
    if (seen.has(r.token)) findings.push({ check: "V7", token: r.token, detail: "two records with the same token" });
    seen.add(r.token);
    const ev = latest.get(r.token);
    if (!ev || ev.op === "REMOVE") { findings.push({ check: "V7", token: r.token, detail: "record has no live evidence" }); continue; }
    if (recordDigest(r.fields, r.salt) !== ev.record_digest) findings.push({ check: "V7", token: r.token, detail: "record does not match its latest digest" });
  }
  for (const [token, ev] of latest) {
    if (ev.op !== "REMOVE" && !seen.has(token)) findings.push({ check: "V7", token, detail: "live evidence but the record is missing" });
  }
  return records.length;
}

/** Verify the baseline or the comparator. */
export async function verifyDb(system, ctx) {
  const findings = [];
  const log = await system.log.find({}).sort({ seq: 1 }).toArray();
  const latest = historyChecks(log, findings);

  if (system.chained) {
    let prev = GENESIS_HASH;
    for (const row of log) {
      if (row.prev_hash !== prev) findings.push({ check: "V2", detail: `seq ${row.seq}: chain link broken` });
      if (rowHash(row) !== row.row_hash) findings.push({ check: "V3", detail: `seq ${row.seq}: row hash does not recompute` });
      prev = row.row_hash;
    }
    const holder = system.holderStore();
    const anchor = await holder.findOne({ _id: "latest" });
    if (!anchor) findings.push({ check: "V4", detail: "no digest held" });
    else if (anchor.seq > 0) {
      const row = log.find((r) => r.seq === anchor.seq);
      if (!row || row.row_hash !== anchor.row_hash) findings.push({ check: "V4", detail: `digest held by ${ctx.holder === "H1" ? "verifier" : "publisher website"} does not match seq ${anchor.seq}` });
    }
  }

  // V6 approvals
  const approvals = await system.approvals.find({}).toArray();
  const byId = new Map(approvals.map((a) => [a.approval_id, a]));
  const used = new Set();
  let approverKey = null;
  if (system.signed) approverKey = (await system.holderStore().findOne({ _id: "approver" }))?.address || null;
  for (const e of log) {
    if (e.op === "INSERT") continue;
    const a = byId.get(e.approval_id);
    if (!a) { findings.push({ check: "V6", token: e.token, detail: `seq ${e.seq}: no approval` }); continue; }
    if (used.has(e.approval_id)) findings.push({ check: "V6", token: e.token, detail: `seq ${e.seq}: approval used twice` });
    used.add(e.approval_id);
    if (a.token !== e.token || a.op !== e.op || a.prev_digest !== e.prev_record_digest || a.new_digest !== e.record_digest) {
      findings.push({ check: "V6", token: e.token, detail: `seq ${e.seq}: approval does not match the change` });
    }
    if (system.signed) {
      const who = recoverApprover(approvalFields(ctx, a), a.signature || "0x");
      if (!who || !approverKey || who.toLowerCase() !== approverKey.toLowerCase()) findings.push({ check: "V6", token: e.token, detail: `seq ${e.seq}: approval signature invalid` });
    }
  }
  const nRecords = await stateCheck(system.records, latest, findings);
  return { system: system.name, entries: log.length, records: nRecords, findings };
}

/** Verify the ledger system (reads the contract through the verifier's connection). */
export async function verifyLedger(system, ctx) {
  const findings = [];
  const raw = await system.readEntries();
  const entries = raw.map((e, i) => ({
    seq: i + 1, token: fromBytes32(e.token), record_version: Number(e.recordVersion), op: OP_NAMES[Number(e.op)],
    record_digest: fromBytes32(e.recordDigest), prev_record_digest: fromBytes32(e.prevRecordDigest),
    approval_id: fromBytes32(e.approvalId), reason_code: decodeBytes32String(e.reasonCode)
  }));
  const latest = historyChecks(entries, findings);

  // V8: state vs event history
  const c = chain().reader;
  const events = await c.queryFilter(c.filters.EntryAppended(toBytes32(ctx.runId)), 0, "latest");
  if (events.length !== entries.length) findings.push({ check: "V8", detail: `state has ${entries.length} entries, events ${events.length}` });
  const approverEvents = await c.queryFilter(c.filters.ApproverChanged(), 0, "latest");
  for (const ev of events) {
    const e = entries[Number(ev.args.seq) - 1];
    if (!e || e.token !== fromBytes32(ev.args.token) || e.record_digest !== fromBytes32(ev.args.recordDigest)) {
      findings.push({ check: "V8", detail: `event seq ${ev.args.seq} does not match state` });
    }
    // V6: approvals on the ledger were checked by the contract; confirm the approver was registered.
    if (e && e.op !== "INSERT") {
      const approver = ev.args.approver;
      const registered = approverEvents.some((a) => a.args.approver === approver && a.args.added);
      if (!registered) findings.push({ check: "V6", token: e.token, detail: `seq ${e.seq}: approver not registered` });
    }
  }
  const nRecords = await stateCheck(system.records, latest, findings);
  return { system: "ledger", entries: entries.length, records: nRecords, findings };
}

export async function verify(system, ctx) {
  const t0 = performance.now();
  const r = system.name === "ledger" ? await verifyLedger(system, ctx) : await verifyDb(system, ctx);
  r.ms = performance.now() - t0;
  r.checks = [...new Set(r.findings.map((f) => f.check))].sort();
  return r;
}
