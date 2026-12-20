// The three systems compared in the experiment (proposal Section 3.3).
//
//   baseline   - MongoDB record store + append-only evidence log, unsigned approvals.
//                No hash chain, no external digest, no signatures (DC-2).
//   comparator - Same + hash-chained log (prev_hash/row_hash), signed approvals,
//                latest digest held OUTSIDE the database: by the independent
//                verifier (H1) or only on the publisher's website (H2).
//   ledger     - Off-chain record store (MongoDB) + EvidenceLedger smart contract.
//
// Same for all: record fields, token and digest method, approval rule,
// evidence content and verifier code. Different on purpose: where the evidence
// lives and who can change it.
import { encodeBytes32String } from "ethers";
import { dbs } from "./db.js";
import { chain, revertReason, txOverrides } from "./chain.js";
import { OPS, recoverApprover } from "./approvals.js";
import { GENESIS_HASH, ZERO, rowHash, sha256, toBytes32 } from "./crypto.js";

export class Blocked extends Error {
  constructor(reason) { super(`blocked: ${reason}`); this.reason = reason; }
}

const strip = (docs) => docs.map(({ _id, ...rest }) => rest);

class DbSystem {
  constructor(name, ctx, { signed, chained }) {
    this.name = name; this.ctx = ctx; this.signed = signed; this.chained = chained;
  }
  get records() { return dbs().records.collection(`${this.name}_records`); }
  get log() { return dbs().audit.collection(`${this.name}_log`); }
  get approvals() { return dbs().audit.collection(`${this.name}_approvals`); }

  /** Application path (what a T1 application user can call). Enforces the correction rules. */
  async apply(ch, approval) {
    const current = await this.records.findOne({ token: ch.token });
    if (ch.op === "INSERT") {
      if (current) throw new Blocked("AlreadyLive");
      if (ch.prevDigest !== ZERO) throw new Blocked("VersionLinkMismatch");
    } else {
      if (!current) throw new Blocked("NotLive");
      if (current.digest !== ch.prevDigest) throw new Blocked("VersionLinkMismatch");
      await this.checkApproval(ch, approval);
    }
    const version = (current?.version || 0) + 1;
    if (ch.op === "INSERT") {
      await this.records.insertOne({ token: ch.token, salt: ch.salt, version, digest: ch.newDigest, keyStr: ch.keyStr, fields: ch.fields });
    } else if (ch.op === "UPDATE") {
      await this.records.updateOne({ token: ch.token }, { $set: { version, digest: ch.newDigest, keyStr: ch.keyStr, fields: ch.fields } });
    } else {
      await this.records.deleteOne({ token: ch.token });
    }
    if (approval) {
      await this.approvals.insertOne({ ...approval, signature: this.signed ? approval.signature : null });
    }
    await this.appendLog({
      token: ch.token, record_version: version, op: ch.op,
      record_digest: ch.op === "REMOVE" ? ZERO : ch.newDigest, prev_record_digest: ch.prevDigest,
      reason_code: ch.reason, approver_role: approval ? String(approval.approver_role) : "",
      approval_id: approval ? approval.approval_id : "", source_version: ch.sourceVersion,
      logged_at: new Date().toISOString()
    });
  }

  async checkApproval(ch, a) {
    if (!a) throw new Blocked("NoApproval");
    if (a.token !== ch.token || a.op !== ch.op || a.prev_digest !== ch.prevDigest || a.new_digest !== (ch.op === "REMOVE" ? ZERO : ch.newDigest)) {
      throw new Blocked("ApprovalMismatch");
    }
    if (await this.approvals.findOne({ approval_id: a.approval_id })) throw new Blocked("ApprovalReused");
    if (this.signed) {
      const who = recoverApprover(approvalFields(this.ctx, a), a.signature || "0x");
      if (!who || who.toLowerCase() !== this.ctx.approverAddress.toLowerCase()) throw new Blocked("BadSignature");
    }
  }

  async appendLog(entry) {
    const last = await this.log.find({}).sort({ seq: -1 }).limit(1).next();
    const row = { seq: (last?.seq || 0) + 1, ...entry };
    if (this.chained) {
      row.prev_hash = last?.row_hash || GENESIS_HASH;
      row.row_hash = rowHash(row);
    }
    await this.log.insertOne(row);
  }

  async anchor() { /* only the comparator anchors */ }

  /** Everything an attacker could alter in this system, for the harness's "did anything change?" test. */
  async fingerprint() {
    const recs = strip(await this.records.find({}).sort({ token: 1 }).toArray());
    const log = strip(await this.log.find({}).sort({ seq: 1 }).toArray());
    const apps = strip(await this.approvals.find({}).sort({ approval_id: 1 }).toArray());
    return sha256(JSON.stringify({ recs, log, apps, anchor: await this.anchorState() }));
  }
  async anchorState() { return null; }
  async evidenceDocs() {
    return { log: strip(await this.log.find({}).sort({ seq: 1 }).toArray()), approvals: strip(await this.approvals.find({}).toArray()) };
  }
}

export function approvalFields(ctx, a) {
  return { domain: ctx.domain, run: ctx.runId, token: a.token, op: a.op, prevDigest: a.prev_digest, newDigest: a.new_digest, approvalId: a.approval_id };
}

export class BaselineSystem extends DbSystem {
  constructor(ctx) { super("baseline", ctx, { signed: false, chained: false }); }
}

export class ComparatorSystem extends DbSystem {
  constructor(ctx) { super("comparator", ctx, { signed: true, chained: true }); }
  /** The store that holds the external digest: verifier (H1) or publisher's website (H2). */
  holderStore() {
    return (this.ctx.holder === "H1" ? dbs().verifier : dbs().site).collection("comparator_anchor");
  }
  /** DC-12: the approver's public key is kept by the digest holder. */
  async installApproverKey() {
    await this.holderStore().updateOne({ _id: "approver" }, { $set: { address: this.ctx.approverAddress } }, { upsert: true });
  }
  async anchor() {
    const last = await this.log.find({}).sort({ seq: -1 }).limit(1).next();
    await this.holderStore().updateOne({ _id: "latest" },
      { $set: { seq: last?.seq || 0, row_hash: last?.row_hash || GENESIS_HASH, anchored_at: new Date().toISOString() } }, { upsert: true });
  }
  async anchorState() {
    return strip(await this.holderStore().find({}).sort({ _id: 1 }).toArray());
  }
}

export class LedgerSystem {
  constructor(ctx) { this.name = "ledger"; this.ctx = ctx; this.gas = []; }
  get records() { return dbs().records.collection("ledger_records"); }

  async apply(ch, approval) {
    const c = chain().as(chain().wallets.org1);
    let receipt;
    try {
      const tx = await c.appendEntry(
        toBytes32(this.ctx.runId), toBytes32(ch.token), OPS[ch.op],
        toBytes32(ch.op === "REMOVE" ? ZERO : ch.newDigest), toBytes32(ch.prevDigest),
        encodeBytes32String(ch.reason), encodeBytes32String(ch.sourceVersion),
        toBytes32(approval ? approval.approval_id : ZERO), approval ? approval.signature : "0x",
        txOverrides()
      );
      receipt = await tx.wait();
    } catch (e) {
      throw new Blocked(revertReason(e));
    }
    this.gas.push(Number(receipt.gasUsed));
    // DC-17: the off-chain record is written AFTER the ledger commit.
    const current = await this.records.findOne({ token: ch.token });
    const version = (current?.version || 0) + 1;
    if (ch.op === "INSERT") {
      await this.records.insertOne({ token: ch.token, salt: ch.salt, version, digest: ch.newDigest, keyStr: ch.keyStr, fields: ch.fields });
    } else if (ch.op === "UPDATE") {
      await this.records.updateOne({ token: ch.token }, { $set: { version, digest: ch.newDigest, keyStr: ch.keyStr, fields: ch.fields } });
    } else {
      await this.records.deleteOne({ token: ch.token });
    }
  }

  async anchor() { /* the ledger is its own shared evidence; no external digest */ }

  async readEntries() {
    const run = toBytes32(this.ctx.runId);
    const n = Number(await chain().reader.entryCount(run));
    const out = [];
    for (let i = 0; i < n; i += 200) {
      const page = await chain().reader.getEntries(run, i, Math.min(n, i + 200));
      out.push(...page);
    }
    return out;
  }

  async fingerprint() {
    const recs = strip(await this.records.find({}).sort({ token: 1 }).toArray());
    const entries = (await this.readEntries()).map((e) => e.toArray().map(String));
    return sha256(JSON.stringify({ recs, entries }));
  }
}

export function createSystems(ctx) {
  return { baseline: new BaselineSystem(ctx), comparator: new ComparatorSystem(ctx), ledger: new LedgerSystem(ctx) };
}
