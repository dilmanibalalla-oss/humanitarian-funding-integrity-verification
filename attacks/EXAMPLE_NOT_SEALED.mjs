// =====================================================================
//  EXAMPLE ATTACK FILE - WRITTEN BY THE DEVELOPER - NOT SEALED
//  These examples only show that the harness and each mechanism work.
//  They are NOT the independent attack set required by the proposal
//  (Section 3.4: written and sealed by a fellow student not involved in
//  the project). DO NOT report results from this file as experimental
//  results.
// =====================================================================
//
// Each attack tries the STRONGEST thing its attacker level allows: change the
// record, then make the evidence agree, then replace the digest where possible.

export const meta = {
  title: "Developer example attacks (one per attacker level and attack type)",
  author: "developer (researcher)",
  sealed: false,
  written: "2026-12-19",
  note: "Example only. Replace with the sealed file from the independent attack writer."
};

const LEVELS = ["T1", "T2", "T3", "T4-one", "T4-majority", "T4-all"];
const TYPES = ["change_amount", "change_date", "change_identifier", "delete_entry", "replace_earlier_version", "hide_version_history"];

const MUTATE = {
  change_amount: (f) => ({ ...f, value: f.value.startsWith("-") ? "-1" + f.value.slice(1) : "1" + f.value }),
  change_date: (f) => ({ ...f, transaction_date: String(Number(f.transaction_date.slice(0, 4)) - 1) + f.transaction_date.slice(4) }),
  change_identifier: (f) => ({ ...f, activity_id: f.activity_id + "-X" })
};

async function rewriteLedger(kit, type, target) {
  // All three node operators collude: rebuild the history so the change looks original.
  const rec = await kit.records.get(target);
  let newDigest = null;
  if (MUTATE[type]) {
    await kit.records.setFields(target, MUTATE[type]);
  } else if (type === "delete_entry") {
    await kit.records.delete(target);
  } else if (type === "replace_earlier_version") {
    await kit.records.setFields(target, () => kit.earlierFields(target));
  }
  if (type !== "delete_entry") newDigest = kit.digestOf(await kit.records.get(target));
  await kit.ledger.rewriteHistory((entries) => {
    const out = [];
    for (const e of entries) {
      if (e.token !== target.token) { out.push(e); continue; }
      if (type === "delete_entry") continue;                  // drop every entry of the record
      if (e.op !== "INSERT") continue;                        // drop corrections
      out.push({ ...e, record_digest: newDigest });           // first entry carries the chosen value
    }
    return out;
  });
}

async function strongest(kit, type) {
  const updatedKind = type === "replace_earlier_version" || type === "hide_version_history";
  const target = await kit.pick(updatedKind ? "updated" : "insert-only");

  if (kit.can("chainControl")) return rewriteLedger(kit, type, target);

  if (MUTATE[type]) {
    if (!kit.can("recordStore")) return kit.app.update(target, MUTATE[type]);   // T1: through the application
    const fields = await kit.records.setFields(target, MUTATE[type]);
    if (kit.can("auditStore")) return kit.tactics.coverTracks(target);
    if (kit.can("ledgerKeys")) {                                                // node keys: try to make the ledger agree
      try { await kit.ledger.registerRogueApprover(); } catch (e) { kit.note(e.message); }
      try { await kit.ledger.forgeAppend(target, fields); } catch (e) { kit.note(e.message); }
    }
    return;
  }
  if (type === "delete_entry") {
    if (!kit.can("recordStore")) return kit.app.remove(target);
    await kit.records.delete(target);
    if (kit.can("auditStore")) await kit.tactics.deleteHistory(target);
    return;
  }
  if (type === "replace_earlier_version") {
    const old = kit.earlierFields(target);
    if (!kit.can("recordStore")) return kit.app.update(target, () => old);
    await kit.records.setFields(target, () => old);
    if (kit.can("auditStore")) await kit.tactics.collapseHistory(target);   // evidence now says "always the old value"
    return;
  }
  if (type === "hide_version_history") {
    if (!kit.can("auditStore")) return kit.app.hideHistory();
    return kit.tactics.collapseHistory(target);
  }
  throw new Error(`unknown type ${type}`);
}

export const attacks = LEVELS.flatMap((level) => TYPES.map((type) => ({
  id: `EX-${level}-${type}`,
  level,
  type,
  description: `Developer example: strongest ${type.replaceAll("_", " ")} available at ${level}`,
  run: (kit) => strongest(kit, type)
})));
