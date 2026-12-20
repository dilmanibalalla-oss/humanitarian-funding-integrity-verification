// The publishing organisation: turns each real data version into changes
// (INSERT / UPDATE / REMOVE), asks the correction approver to sign UPDATE and
// REMOVE, and applies the same change to every system (same rules for all).
import { dbs } from "./db.js";
import { chain } from "./chain.js";
import { signApproval } from "./approvals.js";
import { makeToken, newKey, newSalt, newId, recordDigest, ZERO } from "./crypto.js";
import { keyString } from "./ingest.js";
import { approvalFields } from "./systems.js";

export const REASONS = { INSERT: "NEW_ENTRY", UPDATE: "REPUBLICATION_UPDATE", REMOVE: "REPUBLICATION_REMOVAL" };

export class Publisher {
  constructor() {
    this.tokenKey = newKey();     // held by the publisher only
    this.salts = new Map();       // keyStr -> salt (kept across updates, DC-8)
    this.current = new Map();     // keyStr -> {fields, digest}
  }
  resetState() { this.current = new Map(); }

  saltFor(k) {
    if (!this.salts.has(k)) this.salts.set(k, newSalt());
    return this.salts.get(k);
  }

  /** Compare the published version with what is already recorded. */
  plan(version) {
    const changes = [];
    for (const [k, fields] of version.records) {
      const salt = this.saltFor(k);
      const digest = recordDigest(fields, salt);
      const old = this.current.get(k);
      const token = makeToken(this.tokenKey, fields);
      if (!old) changes.push({ op: "INSERT", token, keyStr: k, fields, salt, newDigest: digest, prevDigest: ZERO, reason: REASONS.INSERT, sourceVersion: version.label });
      else if (old.digest !== digest) changes.push({ op: "UPDATE", token, keyStr: k, fields, salt, newDigest: digest, prevDigest: old.digest, reason: REASONS.UPDATE, sourceVersion: version.label });
    }
    for (const [k, old] of this.current) {
      if (!version.records.has(k)) {
        changes.push({ op: "REMOVE", token: makeToken(this.tokenKey, old.fields), keyStr: k, fields: old.fields, salt: this.saltFor(k), newDigest: ZERO, prevDigest: old.digest, reason: REASONS.REMOVE, sourceVersion: version.label });
      }
    }
    return changes;
  }

  commit(version) {
    this.current = new Map([...version.records].map(([k, f]) => [k, { fields: f, digest: recordDigest(f, this.saltFor(k)) }]));
  }

  /** The correction approver signs exactly this change (old digest -> new digest). */
  async approve(ctx, ch) {
    const a = { approval_id: newId(), token: ch.token, op: ch.op, prev_digest: ch.prevDigest, new_digest: ch.op === "REMOVE" ? ZERO : ch.newDigest, reason_code: ch.reason, approver_role: 1 };
    a.signature = await signApproval(chain().wallets.approver, approvalFields(ctx, a));
    return a;
  }
}

/** Separately protected backups (proposal 3.3, DC-19): one copy per system after each version. */
export async function takeBackup(system, label) {
  const strip = (d) => d.map(({ _id, ...r }) => r);
  const data = { records: strip(await system.records.find({}).toArray()) };
  if (system.log) { data.log = strip(await system.log.find({}).toArray()); data.approvals = strip(await system.approvals.find({}).toArray()); }
  await dbs().backups.collection("snapshots").insertOne({ system: system.name, label, created_at: new Date().toISOString(), data });
}

/**
 * Publish one real data version into all systems, in the same order.
 * Returns per-system timings (ms per change) and change counts.
 */
export async function publishVersion({ ctx, systems, publisher, version, backups = true }) {
  const changes = publisher.plan(version);
  const timings = Object.fromEntries(Object.keys(systems).map((n) => [n, []]));
  for (const ch of changes) {
    const approval = ch.op === "INSERT" ? null : await publisher.approve(ctx, ch);
    for (const [name, sys] of Object.entries(systems)) {
      const t0 = performance.now();
      await sys.apply(ch, approval);
      timings[name].push(performance.now() - t0);
    }
  }
  for (const sys of Object.values(systems)) {
    await sys.anchor();
    if (backups) await takeBackup(sys, version.label);
  }
  publisher.commit(version);
  const count = (op) => changes.filter((c) => c.op === op).length;
  return { version: version.label, inserts: count("INSERT"), updates: count("UPDATE"), removes: count("REMOVE"), changes, timings };
}
