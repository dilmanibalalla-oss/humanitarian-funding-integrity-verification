// Content for Objectives 1 and 2. Text is DERIVED FROM Working Proposal v1.2
// (research-docs-v2/working-proposal/WORKING_PROPOSAL.md). Citations are only
// those already in the proposal's reference list. Nothing here is a new claim.
import { loadAllVersions, diffVersions, RESTRICTED_FIELDS, INTERNAL_FIELDS, RECORD_FIELDS, readManifest } from "./ingest.js";
import { LEVEL_INFO, ATTACK_TYPES, LEVELS, powersFor, SYSTEMS } from "./threatModel.js";
import { Publisher } from "./publisher.js";
import { recordDigest, unsaltedDigest } from "./crypto.js";

export const OBJECTIVES = [
  { id: "O1", verb: "Identify", text: "Identify the integrity requirements, threat model (four attacker levels and six attack types) and strongest simple conventional comparator, through a critical literature review and analysis of the dataset.", rq: "RQ1", inApp: "Requirements, threat model and comparator choice as data; live analysis of the real UNDP versions. The literature review itself is written in the thesis documents." },
  { id: "O2", verb: "Design", text: "Design a privacy-preserving permissioned blockchain evidence layer (tokens, salted digests, version links only) and a comparator with a hash-chained audit table and an externally held digest.", rq: "RQ2", inApp: "Evidence schema, on-chain vs off-chain split, roles and keys, contract rules, comparator design, and a worked example on a real record." },
  { id: "O3", verb: "Develop", text: "Develop both systems and a plain baseline with the same records, user roles and checking schedule.", rq: "RQ3", inApp: "Loads the real versions V1-V3 into baseline, comparator and ledger in the same order and verifies each after every version." },
  { id: "O4", verb: "Test", text: "Test both systems with an independently written set of unauthorised changes across four attacker levels and two digest-holder conditions, together with real legitimate corrections, recording undetected-success rate, false alarms, blocked attempts, time and storage.", rq: "RQ4", inApp: "Attack harness (sealed attack file + SHA-256), timing harness (repeated runs) and privacy checks P1-P5." },
  { id: "O5", verb: "Evaluate", text: "Evaluate the results against a predefined failure condition: under which conditions the blockchain achieves a lower undetected-success rate than the comparator, at what cost, and whether restricted fields remain off the ledger.", rq: "RQ5", inApp: "Applies the proposal's failure condition (Section 3.5) to the latest results and shows each cell, the cost ratios and the privacy result." }
];

export const REQUIREMENTS = [
  { id: "IR1", text: "Reveal an unauthorised change to a published record's values (amount, date, identifier) after it was written.", source: "§1.2, §1.5 (attack types)" },
  { id: "IR2", text: "Reveal deletion of a published entry.", source: "§1.2, §1.5" },
  { id: "IR3", text: "Reveal replacement of an earlier version and hidden version history.", source: "§1.2, §1.5" },
  { id: "IR4", text: "Allow legitimate corrections with recorded approval, without false alarms.", source: "§1.5, §3.5 (false-alarm rate)" },
  { id: "IR5", text: "Let a checker independent of the publisher verify each record's history.", source: "§1.2, §3.3" },
  { id: "IR6", text: "Keep restricted fields off the ledger; digests must resist guessing.", source: "§3.3, §3.7" },
  { id: "IR7", text: "Apply the same records, user roles, access conditions and checking schedule to every system.", source: "§3.3" }
];

export const COMPARATOR_OPTIONS = [
  { option: "(a) Conventional database + hash-chained audit table + externally held digest", decision: "Comparator (system B): the strongest simple method that does not need a blockchain", sources: "Snodgrass et al., 2004; Antonopoulos et al., 2021" },
  { option: "(b) Ledger feature inside a conventional database", decision: "Discussed, not built: same properties as (a) within one provider's system", sources: "Antonopoulos et al., 2021; Yang et al., 2020" },
  { option: "(c) Permissioned blockchain shared by several parties", decision: "Artefact under study (system A)", sources: "Wüst & Gervais, 2018" }
];

export const HOLDER_INFO = {
  H1: "Independent holder: the independent verifier holds the comparator's latest digest. No attacker at T1-T3 can change it.",
  H2: "Publisher only: the digest is only on the publisher's own website. T2 and T3 insiders can replace it."
};

export function o1() {
  const versions = loadAllVersions();
  const manifest = readManifest();
  const stats = versions.map((v) => {
    const recs = [...v.records.values()];
    const dates = recs.map((r) => r.transaction_date).sort();
    return {
      label: v.label, file: v.file, generated: v.generated, sha256: v.sha256, origin: v.origin,
      activities: v.activities, transactions: v.transactions, incomingEntries: v.records.size,
      incomingActivities: new Set(recs.map((r) => r.activity_id)).size,
      humanitarianActivities: v.humanitarianActivities,
      humanitarianIncomingEntries: recs.filter((r) => r.humanitarian).length,
      negativeEntries: v.negatives, dateFrom: dates[0], dateTo: dates.at(-1), matchingKeyUnique: true
    };
  });
  const diffs = [];
  for (let i = 1; i < versions.length; i++) {
    const d = diffVersions(versions[i - 1], versions[i]);
    diffs.push({ ...d, updatedDetail: d.updatedDetail.map((u) => ({ activity: JSON.parse(u.key)[0], fields: u.fields })) });
  }
  return {
    objectives: OBJECTIVES, requirements: REQUIREMENTS,
    threatModel: {
      levels: LEVELS.map((l) => ({ level: l, info: LEVEL_INFO[l], powers: Object.fromEntries(SYSTEMS.map((s) => [s, { H1: powersFor(l, s, "H1"), H2: powersFor(l, s, "H2") }])) })),
      attackTypes: ATTACK_TYPES, holders: HOLDER_INFO
    },
    comparator: COMPARATOR_OPTIONS,
    dataset: { source: manifest.source, note: "Real published data. No synthetic records are used anywhere in this prototype.", stats, diffs }
  };
}

export function o2() {
  // Worked example on a real record (V2, first record), with a fresh publisher key and salt.
  const v2 = loadAllVersions()[1];
  const pub = new Publisher();
  const [k, rec] = [...v2.records.entries()][0];
  const ch = pub.plan({ ...v2, records: new Map([[k, rec]]) })[0];
  return {
    evidenceFields: [
      { field: "token", where: "ledger + comparator log", meaning: "HMAC-SHA256(publisher key, matching key): pseudonymous" },
      { field: "recordDigest", where: "ledger + comparator log", meaning: "SHA-256(salt ‖ canonical record)" },
      { field: "prevRecordDigest", where: "ledger + comparator log", meaning: "Version link to the previous digest" },
      { field: "recordVersion / op", where: "ledger + comparator log", meaning: "1, 2, 3 …; INSERT, UPDATE, REMOVE" },
      { field: "reasonCode / approverRole / approvalId", where: "ledger + comparator log", meaning: "Limited correction evidence" },
      { field: "sourceVersion / loggedAt", where: "ledger + comparator log", meaning: "Data version that caused the change; time written" },
      { field: "prev_hash / row_hash", where: "comparator only", meaning: "Hash chain; latest digest held by H1 verifier or H2 publisher website" }
    ],
    offChain: RECORD_FIELDS, restricted: RESTRICTED_FIELDS, internal: INTERNAL_FIELDS,
    roles: [
      { role: "Org1 publishing organisation", key: "Ethereum key #0", can: "Write evidence (appendEntry)" },
      { role: "Org2 donor audit team", key: "Ethereum key #1", can: "Vote on approver registry; read" },
      { role: "Org3 independent verifier", key: "Ethereum key #2", can: "Vote on approver registry; read; verifies" },
      { role: "Correction approver", key: "Ethereum key #3 (signs off-chain)", can: "Approve exactly one change: old digest → new digest" }
    ],
    contractRules: [
      "Only Org1 can append evidence; non-members are rejected (permissioned contract).",
      "INSERT: record must not be live; no approval needed.",
      "UPDATE / REMOVE: previous digest must equal the latest digest (version link) and a registered approver must have signed this exact change; each approval can be used once.",
      "Changing the approver registry needs the votes of all three organisations.",
      "Entries are append-only: no function changes or deletes an entry."
    ],
    comparatorDesign: [
      "Same record store and evidence content as the ledger (DC-1).",
      "Each log row stores prev_hash and row_hash = SHA-256(row fields ‖ prev_hash).",
      "After each data version the latest (seq, row_hash) is written to the digest holder: verifier (H1) or publisher website (H2).",
      "Approvals are signed with the same approver key as on the ledger (DC-6); the approver's public key is kept by the digest holder (DC-12).",
      "Separately protected backups after each version (DC-19)."
    ],
    example: {
      note: "Real record from V2 (first in file order). Token key and salt are generated fresh for this example.",
      offChainRecord: rec, salt: ch.salt,
      onLedger: { token: ch.token, op: ch.op, recordDigest: ch.newDigest, prevRecordDigest: ch.prevDigest, reasonCode: ch.reason, sourceVersion: ch.sourceVersion },
      unsaltedDigest: unsaltedDigest(rec), saltedDigest: recordDigest(rec, ch.salt)
    },
    stackNote: "Working Proposal v1.2 names Hyperledger Fabric and PostgreSQL. This build uses a Solidity contract on a local Hardhat chain and MongoDB. The evidence design is the same; see the run guide for what this changes."
  };
}
