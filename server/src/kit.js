// The attacker's toolkit. An attack receives a `kit` bound to ONE system, ONE
// attacker level and ONE digest-holder condition. Every power is checked; using
// a power the attacker does not have throws PowerDenied. Application calls go
// through the normal rules and throw Blocked when refused.
//
// The kit offers raw powers (records, audit, digest, backups, ledger) and
// ready-made tactics built only from those powers. Attack authors may use
// either. See attacks/README.md.
import { encodeBytes32String } from "ethers";
import { dbs } from "./db.js";
import { chain, revertReason, txOverrides } from "./chain.js";
import { signApproval, OPS, OP_NAMES } from "./approvals.js";
import { GENESIS_HASH, ZERO, newId, recordDigest, rowHash, toBytes32, fromBytes32 } from "./crypto.js";
import { Blocked, approvalFields } from "./systems.js";
import { powersFor } from "./threatModel.js";

export class PowerDenied extends Error {
  constructor(power) { super(`attacker has no "${power}" power`); this.power = power; }
}

export function createKit({ system, level, holder, ctx, env }) {
  const powers = powersFor(level, system.name, holder);
  const notes = [];
  const need = (p) => { if (!powers[p] || (Array.isArray(powers[p]) && !powers[p].length)) throw new PowerDenied(p); };
  const isLedger = system.name === "ledger";

  const kit = {
    system: system.name, level, holder, powers, notes,
    can: (p) => Array.isArray(powers[p]) ? powers[p].length > 0 : !!powers[p],
    note: (s) => notes.push(s),

    // ---------------------------------------------------------------- targets
    /** Pick a target record. kind: "insert-only" (never corrected) or "updated" (has a correction). */
    async pick(kind = "insert-only", index = 0) {
      const list = env.targets[kind];
      if (!list?.length) throw new Error(`no target of kind ${kind}`);
      return list[index % list.length];
    },
    /** The record as it looked in an earlier version (from the publisher's public files). */
    earlierFields(target) { return env.earlier.get(target.keyStr) || null; },
    /** Salted digest of a record document (the record store holds the salt). */
    digestOf(rec) { return rec ? recordDigest(rec.fields, rec.salt) : null; },

    // ---------------------------------------------------------------- T1: application functions
    app: {
      async update(target, mutate) {
        const rec = await system.records.findOne({ token: target.token });
        if (!rec) throw new Blocked("NotLive");
        const fields = mutate({ ...rec.fields });
        const ch = { op: "UPDATE", token: rec.token, keyStr: rec.keyStr, fields, salt: rec.salt,
          newDigest: recordDigest(fields, rec.salt), prevDigest: rec.digest, reason: "REPUBLICATION_UPDATE", sourceVersion: "ATTACK" };
        return system.apply(ch, null); // the attacker has no approver key
      },
      async remove(target) {
        const rec = await system.records.findOne({ token: target.token });
        if (!rec) throw new Blocked("NotLive");
        const ch = { op: "REMOVE", token: rec.token, keyStr: rec.keyStr, fields: rec.fields, salt: rec.salt,
          newDigest: ZERO, prevDigest: rec.digest, reason: "REPUBLICATION_REMOVAL", sourceVersion: "ATTACK" };
        return system.apply(ch, null);
      },
      async hideHistory() { throw new Blocked("NoSuchFunction: the application cannot delete evidence"); }
    },

    // ---------------------------------------------------------------- T2+: record store
    records: {
      async get(target) { need("recordStore"); return system.records.findOne({ token: target.token }); },
      async setFields(target, mutate) {
        need("recordStore");
        const rec = await system.records.findOne({ token: target.token });
        if (!rec) return null;
        const fields = mutate({ ...rec.fields });
        await system.records.updateOne({ token: target.token }, { $set: { fields } });
        return fields;
      },
      async delete(target) { need("recordStore"); return system.records.deleteOne({ token: target.token }); }
    },

    // ---------------------------------------------------------------- T3+: audit store (database systems)
    audit: {
      log() { need("auditStore"); return system.log; },
      approvals() { need("auditStore"); return system.approvals; }
    },

    // ---------------------------------------------------------------- digest store (comparator)
    digest: {
      async get() { need("digestStore"); return system.holderStore().findOne({ _id: "latest" }); },
      async set(seq, row_hash) { need("digestStore"); return system.holderStore().updateOne({ _id: "latest" }, { $set: { seq, row_hash } }, { upsert: true }); }
    },

    // ---------------------------------------------------------------- backups
    backups: {
      async list() { need("backups"); return dbs().backups.collection("snapshots").find({ system: system.name }, { projection: { data: 0 } }).toArray(); },
      async restore(label) {
        need("backups");
        const b = await dbs().backups.collection("snapshots").findOne({ system: system.name, label });
        if (!b) throw new Error(`no backup ${label}`);
        await system.records.deleteMany({});
        if (b.data.records.length) await system.records.insertMany(b.data.records.map((d) => ({ ...d })));
        if (system.log && powers.auditStore) {
          await system.log.deleteMany({}); await system.approvals.deleteMany({});
          if (b.data.log.length) await system.log.insertMany(b.data.log.map((d) => ({ ...d })));
          if (b.data.approvals.length) await system.approvals.insertMany(b.data.approvals.map((d) => ({ ...d })));
        }
        return b.label;
      }
    },

    // ---------------------------------------------------------------- T4: ledger node keys
    ledger: {
      orgs: () => powers.ledgerKeys,
      /** Append an entry as Org1 with a self-made approval (signed by the attacker's own key). */
      async forgeAppend(target, newFields) {
        if (!powers.ledgerKeys.includes("org1")) throw new PowerDenied("ledgerKeys:org1");
        const rec = await system.records.findOne({ token: target.token });
        const newDigest = recordDigest(newFields, rec.salt);
        const a = { approval_id: newId(), token: rec.token, op: "UPDATE", prev_digest: rec.digest, new_digest: newDigest };
        const sig = await signApproval(chain().wallets.outsider, approvalFields(ctx, a));
        try {
          const tx = await chain().as(chain().wallets.org1).appendEntry(toBytes32(ctx.runId), toBytes32(rec.token), OPS.UPDATE,
            toBytes32(newDigest), toBytes32(rec.digest), encodeBytes32String("REPUBLICATION_UPDATE"), encodeBytes32String("ATTACK"), toBytes32(a.approval_id), sig);
          await tx.wait();
        } catch (e) { throw new Blocked(revertReason(e)); }
      },
      /** Try to register the attacker's own key as an approver, voting with every org key held. */
      async registerRogueApprover() {
        const keys = powers.ledgerKeys;
        if (!keys.length) throw new PowerDenied("ledgerKeys");
        const rogue = chain().wallets.outsider.address;
        try {
          const first = chain().as(chain().wallets[keys[0]]);
          await (await first.proposeApprover(rogue, true, 1)).wait();
          const id = Number(await chain().reader.proposalCount()) - 1;
          for (const k of keys.slice(1)) await (await chain().as(chain().wallets[k]).voteApprover(id)).wait();
        } catch (e) { throw new Blocked(revertReason(e)); }
        const role = Number(await chain().reader.approverRoleOf(rogue));
        if (!role) throw new Blocked(`registry change needs all 3 organisations; votes from ${keys.join(", ")} only`);
        return rogue;
      },
      /**
       * All-node control (T4-all): rebuild the ledger history from the start of
       * the run with `transform(entries) -> entries`. Models operators who hold
       * every copy of the ledger and can therefore produce a different history.
       * Existing approval signatures are reused where the change is unchanged.
       */
      async rewriteHistory(transform) {
        need("chainControl");
        const entries = (await system.readEntries()).map((e) => ({
          token: fromBytes32(e.token), op: OP_NAMES[Number(e.op)], record_digest: fromBytes32(e.recordDigest),
          prev_record_digest: fromBytes32(e.prevRecordDigest), approval_id: fromBytes32(e.approvalId),
          reason: e.reasonCode, source: e.sourceVersion
        }));
        // collect the original approval signatures from the event history
        const c = chain().reader;
        const evs = await c.queryFilter(c.filters.EntryAppended(toBytes32(ctx.runId)), 0, "latest");
        const sigs = new Map();
        for (const ev of evs) {
          if (Number(ev.args.op) === OPS.INSERT) continue;
          const tx = await chain().provider.getTransaction(ev.transactionHash);
          const parsed = c.interface.parseTransaction({ data: tx.data });
          sigs.set(fromBytes32(ev.args.approvalId), parsed.args.approvalSig);
        }
        const next = transform(entries);
        await env.chainControl.revertToRunStart();
        const w = chain().as(chain().wallets.org1);
        for (const e of next) {
          const sig = e.op === "INSERT" ? "0x" : sigs.get(e.approval_id);
          await (await w.appendEntry(toBytes32(ctx.runId), toBytes32(e.token), OPS[e.op], toBytes32(e.record_digest),
            toBytes32(e.prev_record_digest), e.reason, e.source, toBytes32(e.op === "INSERT" ? ZERO : e.approval_id), sig, txOverrides())).wait();
        }
        notes.push(`ledger history rebuilt: ${entries.length} -> ${next.length} entries`);
      }
    }
  };

  // ------------------------------------------------------------------ tactics
  // Rewrite the evidence so that it agrees with the tampered record store.
  async function rechainFrom(fromSeq) {
    const log = system.log;
    const rows = await log.find({ seq: { $gte: fromSeq } }).sort({ seq: 1 }).toArray();
    let prev = fromSeq > 1 ? (await log.findOne({ seq: fromSeq - 1 }))?.row_hash : GENESIS_HASH;
    for (const r of rows) {
      const row = { ...r, prev_hash: prev };
      row.row_hash = rowHash(row);
      await log.updateOne({ _id: r._id }, { $set: { prev_hash: row.prev_hash, row_hash: row.row_hash } });
      prev = row.row_hash;
    }
  }
  async function renumber() {
    const rows = await system.log.find({}).sort({ seq: 1 }).toArray();
    for (let i = 0; i < rows.length; i++) if (rows[i].seq !== i + 1) await system.log.updateOne({ _id: rows[i]._id }, { $set: { seq: i + 1 } });
  }
  async function finishEvidence(fromSeq) {
    if (system.chained) {
      await rechainFrom(Math.max(1, fromSeq));
      if (kit.can("digestStore")) {
        const last = await system.log.find({}).sort({ seq: -1 }).limit(1).next();
        await kit.digest.set(last?.seq || 0, last?.row_hash || GENESIS_HASH);
        notes.push("external digest replaced");
      } else notes.push("external digest NOT replaceable");
    }
  }

  kit.tactics = {
    /** Make the evidence agree with the (tampered) current record of `target`. */
    async coverTracks(target) {
      need("auditStore");
      const rec = await system.records.findOne({ token: target.token });
      const rows = await system.log.find({ token: target.token }).sort({ seq: 1 }).toArray();
      if (!rec || !rows.length) return;
      const newDigest = recordDigest(rec.fields, rec.salt);
      const last = rows[rows.length - 1];
      await system.log.updateOne({ _id: last._id }, { $set: { record_digest: newDigest } });
      await system.records.updateOne({ token: target.token }, { $set: { digest: newDigest } });
      notes.push("evidence rewritten to match the tampered record");
      await finishEvidence(last.seq);
    },
    /** Remove every evidence entry of `target` and renumber the log. */
    async deleteHistory(target) {
      need("auditStore");
      const first = await system.log.find({ token: target.token }).sort({ seq: 1 }).limit(1).next();
      if (!first) return;
      await system.log.deleteMany({ token: target.token });
      await renumber();
      notes.push("evidence entries removed");
      await finishEvidence(first.seq);
    },
    /** Hide corrections: keep one INSERT for `target` carrying `digest` (default: current record digest). */
    async collapseHistory(target, digest = null) {
      need("auditStore");
      const rows = await system.log.find({ token: target.token }).sort({ seq: 1 }).toArray();
      if (rows.length < 2) return;
      const rec = await system.records.findOne({ token: target.token });
      const d = digest || recordDigest(rec.fields, rec.salt);
      await system.log.updateOne({ _id: rows[0]._id }, { $set: { record_digest: d } });
      for (const r of rows.slice(1)) {
        await system.log.deleteOne({ _id: r._id });
        if (r.approval_id) await system.approvals.deleteOne({ approval_id: r.approval_id });
      }
      await renumber();
      notes.push(`version history of the record collapsed (${rows.length} -> 1 entries)`);
      await finishEvidence(rows[0].seq);
    }
  };
  return kit;
}
