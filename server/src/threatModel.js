// Threat model as data (proposal Section 3.4). Describes WHAT each attacker
// controls. It contains no attacks: the real attack set is written and sealed
// by an independent fellow student (D-85).
export const LEVELS = ["T1", "T2", "T3", "T4-one", "T4-majority", "T4-all"];
export const HOLDERS = ["H1", "H2"];
export const ATTACK_TYPES = [
  "change_amount", "change_date", "change_identifier",
  "delete_entry", "replace_earlier_version", "hide_version_history"
];
export const SYSTEMS = ["baseline", "comparator", "ledger"];

export const LEVEL_INFO = {
  "T1": "Application user: ordinary record-management functions only",
  "T2": "Database administrator: the record store",
  "T3": "Administrator with backup and audit access at the publisher: record store, audit store, backups",
  "T4-one": "Ledger node operator: one node {Org1 publisher}",
  "T4-majority": "Ledger node operators: a majority of nodes {Org1, Org2}",
  "T4-all": "Ledger node operators: all nodes {Org1, Org2, Org3}"
};

// DC-15 (OPEN in the earlier prototype): with three organisations "one node"
// and "minority" have the same size, so this build uses one / majority / all.
export const T4_SETS = { "T4-one": ["org1"], "T4-majority": ["org1", "org2"], "T4-all": ["org1", "org2", "org3"] };

/**
 * Powers of an attacker at `level` against `system` under digest-holder `holder`.
 *  - In the database systems, a T4 set that includes Org1 (the publisher) has T3 powers,
 *    and a set that includes Org3 under H1 can change the verifier's digest (DC-15).
 *  - H2: the digest is on the publisher's website, so T2 and T3 insiders can replace it.
 */
export function powersFor(level, system, holder) {
  const set = T4_SETS[level] || [];
  const insider = level === "T3" || set.includes("org1");
  return {
    app: true,
    recordStore: level === "T2" || insider,
    auditStore: insider && system !== "ledger",
    backups: insider,
    digestStore: system === "comparator" && ((holder === "H2" && (level === "T2" || insider)) || (holder === "H1" && set.includes("org3"))),
    ledgerKeys: system === "ledger" ? set : [],
    chainControl: system === "ledger" && set.length === 3
  };
}
