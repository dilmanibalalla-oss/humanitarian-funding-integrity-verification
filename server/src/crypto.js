// Pseudonymous tokens, salted digests and the comparator's row hash.
//  Token  = HMAC-SHA256(publisher's token key, matching key)  -> pseudonymous
//  Digest = SHA-256(salt || canonical record)                 -> salted, guessing-resistant
//  Row hash (comparator only) = SHA-256 of the audit-row fields joined with "|"
// Same construction as prototype/evidence_proto/crypto.py.
import crypto from "node:crypto";
import { RECORD_FIELDS, KEY_FIELDS, canonicalDecimal } from "./ingest.js";

export const GENESIS_HASH = "0".repeat(64);
export const ZERO = "0".repeat(64);
export const ROW_HASH_FIELDS = [
  "seq", "token", "record_version", "op", "record_digest", "prev_record_digest",
  "reason_code", "approver_role", "approval_id", "source_version", "logged_at", "prev_hash"
];

export const newSalt = () => crypto.randomBytes(16).toString("hex");
export const newKey = () => crypto.randomBytes(32).toString("hex");
export const newId = () => crypto.randomBytes(32).toString("hex");
export const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

export function makeToken(tokenKeyHex, rec) {
  const msg = KEY_FIELDS.map((k) => rec[k]).join("\x1f");
  return crypto.createHmac("sha256", Buffer.from(tokenKeyHex, "hex")).update(msg, "utf8").digest("hex");
}

/** One fixed byte form of a record: JSON array in RECORD_FIELDS order. */
export function canonicalRecord(fields) {
  const values = RECORD_FIELDS.map((name) => {
    const v = fields[name];
    if (name === "humanitarian") return v ? "1" : "0";
    if (name === "value") return canonicalDecimal(v);
    return v == null ? "" : String(v);
  });
  return Buffer.from(JSON.stringify(values), "utf8");
}

export function recordDigest(fields, saltHex) {
  return sha256(Buffer.concat([Buffer.from(saltHex, "hex"), canonicalRecord(fields)]));
}

/** Unsalted digest: used ONLY by privacy check P2 to show what salting prevents. */
export function unsaltedDigest(fields) {
  return sha256(canonicalRecord(fields));
}

export function rowHash(row) {
  return sha256(Buffer.from(ROW_HASH_FIELDS.map((f) => String(row[f] ?? "")).join("|"), "utf8"));
}

export const toBytes32 = (hex) => "0x" + (hex || ZERO).replace(/^0x/, "").padStart(64, "0");
export const fromBytes32 = (b) => String(b).replace(/^0x/, "").toLowerCase();
