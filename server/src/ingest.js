// Read an IATI activity file and turn its transactions into funding records.
// Port of prototype/evidence_proto/ingest.py (same fields, same matching key,
// same canonical number form), so digests are comparable between prototypes.
//
// One record = one published transaction. Transactions have no published
// reference, so a record is identified by the matching key (proposal 3.2):
//   (activity identifier, transaction type, transaction date, provider-org ref)
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { XMLParser } from "fast-xml-parser";
import { config } from "./config.js";

// Experimental classification of PUBLIC data for the privacy evaluation (3.7).
export const RESTRICTED_FIELDS = ["value", "currency", "provider_ref", "provider_type", "provider_name"];
export const INTERNAL_FIELDS = [
  "activity_id", "transaction_type", "transaction_date", "value_date",
  "receiver_ref", "receiver_name", "receiver_activity_id", "disbursement_channel", "humanitarian"
];
export const RECORD_FIELDS = [
  "activity_id", "transaction_type", "transaction_date", "value", "currency",
  "value_date", "provider_ref", "provider_type", "provider_name",
  "receiver_ref", "receiver_name", "receiver_activity_id",
  "disbursement_channel", "humanitarian"
];
export const KEY_FIELDS = ["activity_id", "transaction_type", "transaction_date", "provider_ref"];
const INCOMING_FUNDS = "1";

export class IngestError extends Error {}

/** One fixed text form for a number: no exponent, no trailing zeros. Exact (string based). */
export function canonicalDecimal(text) {
  const s = String(text).trim();
  const m = /^([+-]?)(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(s);
  if (!m || (m[2] === "" && (m[3] ?? "") === "")) throw new IngestError(`not a number: ${JSON.stringify(text)}`);
  const sign = m[1] === "-" ? "-" : "";
  let digits = (m[2] || "") + (m[3] || "");
  let point = (m[2] || "").length + Number(m[4] || 0); // position of decimal point in digits
  if (point < 0) { digits = "0".repeat(-point) + digits; point = 0; }
  if (point > digits.length) { digits = digits + "0".repeat(point - digits.length); }
  let intPart = digits.slice(0, point).replace(/^0+/, "") || "0";
  let frac = digits.slice(point).replace(/0+$/, "");
  const out = frac ? `${intPart}.${frac}` : intPart;
  return out === "0" ? "0" : sign + out;
}

export function sha256File(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  parseAttributeValue: false,
  parseTagValue: false,
  trimValues: true,
  isArray: (name) => ["iati-activity", "transaction", "narrative", "humanitarian-scope"].includes(name)
});

const text = (el) => (el == null ? "" : typeof el === "object" ? String(el["#text"] ?? "").trim() : String(el).trim());
const attr = (el, name) => (el && typeof el === "object" ? String(el[`@_${name}`] ?? "") : "");
const narrative = (el) => (el && el.narrative ? text(el.narrative[0]) : "");

export function keyString(rec) {
  return JSON.stringify(KEY_FIELDS.map((k) => rec[k]));
}

/** Parse one IATI file. scope = "incoming" (type 1 only) or "all". */
export function loadVersion(file, label, { scope = config.scope, expectedSha256 = null } = {}) {
  const digest = sha256File(file);
  if (expectedSha256 && digest !== expectedSha256.toLowerCase()) {
    throw new IngestError(`${path.basename(file)}: SHA-256 ${digest} does not match the manifest ${expectedSha256}. ` +
      "The file may be a different copy; do not use it until this is explained.");
  }
  const root = parser.parse(fs.readFileSync(file, "utf8"))["iati-activities"];
  if (!root) throw new IngestError(`${path.basename(file)}: root element is not iati-activities`);

  const version = {
    label, file: path.basename(file), sha256: digest, generated: attr(root, "generated-datetime"),
    activities: 0, transactions: 0, records: new Map(), humanitarianActivities: 0, negatives: 0
  };
  const humActs = new Set();
  for (const act of root["iati-activity"] || []) {
    version.activities += 1;
    const activityId = text(act["iati-identifier"]);
    const defaultCurrency = attr(act, "default-currency");
    const humanitarian = ["1", "true"].includes(attr(act, "humanitarian")) || act["humanitarian-scope"] != null;
    if (humanitarian) humActs.add(activityId);
    for (const tx of act.transaction || []) {
      version.transactions += 1;
      const ttype = attr(tx["transaction-type"], "code");
      if (scope === "incoming" && ttype !== INCOMING_FUNDS) continue;
      const tdate = attr(tx["transaction-date"], "iso-date");
      const valueEl = tx.value;
      if (valueEl == null || !tdate) throw new IngestError(`${path.basename(file)}: transaction without value or date in ${activityId}`);
      const prov = tx["provider-org"];
      const recv = tx["receiver-org"];
      const txHum = tx["@_humanitarian"];
      const rec = {
        activity_id: activityId,
        transaction_type: ttype,
        transaction_date: tdate,
        value: canonicalDecimal(text(valueEl)),
        currency: attr(valueEl, "currency") || defaultCurrency,
        value_date: attr(valueEl, "value-date"),
        provider_ref: attr(prov, "ref"),
        provider_type: attr(prov, "type"),
        provider_name: narrative(prov),
        receiver_ref: attr(recv, "ref"),
        receiver_name: narrative(recv),
        receiver_activity_id: attr(recv, "receiver-activity-id"),
        disbursement_channel: attr(tx["disbursement-channel"], "code"),
        humanitarian: txHum != null ? ["1", "true"].includes(txHum) : humanitarian
      };
      const k = keyString(rec);
      if (version.records.has(k)) throw new IngestError(`${path.basename(file)}: duplicate matching key ${k}`);
      if (rec.value.startsWith("-")) version.negatives += 1;
      version.records.set(k, rec);
    }
  }
  version.humanitarianActivities = humActs.size;
  return version;
}

export function readManifest() {
  return JSON.parse(fs.readFileSync(path.join(config.dataDir, "versions.json"), "utf8"));
}

/** Load every version in the manifest, checking each SHA-256. */
export function loadAllVersions(scope = config.scope) {
  const m = readManifest();
  return m.versions.map((v) => ({
    ...loadVersion(path.join(config.dataDir, v.file), v.label, { scope, expectedSha256: v.sha256 }),
    origin: v.origin
  }));
}

/** Field-level differences between two versions (formative check, proposal 3.6 step 1). */
export function diffVersions(a, b) {
  const inserted = [], removed = [], updated = [];
  const fieldChanges = {};
  for (const [k, rec] of b.records) {
    const old = a.records.get(k);
    if (!old) { inserted.push(k); continue; }
    const changed = RECORD_FIELDS.filter((f) => String(old[f]) !== String(rec[f]));
    if (changed.length) {
      updated.push({ key: k, fields: changed });
      changed.forEach((f) => (fieldChanges[f] = (fieldChanges[f] || 0) + 1));
    }
  }
  for (const k of a.records.keys()) if (!b.records.has(k)) removed.push(k);
  return { from: a.label, to: b.label, inserted: inserted.length, updated: updated.length, removed: removed.length, fieldChanges, updatedDetail: updated };
}
