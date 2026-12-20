// Objective 5: apply the predefined failure condition (proposal Section 3.5).
//  Per attacker level and digest-holder condition: the claim fails if the
//  ledger's undetected-success rate is not lower than the comparator's.
//  Overall: the claim fails if no combination shows a lower rate, or if every
//  combination that does needs more than twice the comparator's median
//  processing time or storage per record, or has a higher false-alarm rate.
import { LEVELS } from "./threatModel.js";

export function evaluate({ experiment, timing, privacy }) {
  if (!experiment) return { ready: false, message: "Run the experiment in O4 first." };
  const rate = (holder, level, system) => experiment.summary.find((s) => s.holder === holder && s.level === level && s.system === system);
  const cells = [];
  for (const holder of experiment.holders) for (const level of LEVELS) {
    const L = rate(holder, level, "ledger"), C = rate(holder, level, "comparator"), B = rate(holder, level, "baseline");
    if (!L || !C) continue;
    const lr = L.undetectedSuccessRate, cr = C.undetectedSuccessRate;
    let verdict, why;
    if (lr == null && cr == null) { verdict = "no successful attack"; why = "All attempts were blocked in both systems."; }
    else if (lr == null) { verdict = "advantage"; why = "Every attempt was blocked on the ledger; some succeeded on the comparator."; }
    else if (cr == null) { verdict = "claim fails"; why = "Attacks succeeded on the ledger but were all blocked on the comparator."; }
    else if (lr < cr) { verdict = "advantage"; why = `Ledger ${lr.toFixed(2)} < comparator ${cr.toFixed(2)}.`; }
    else { verdict = "claim fails"; why = `Ledger ${lr.toFixed(2)} is not lower than comparator ${cr.toFixed(2)}.`; }
    cells.push({ holder, level, ledger: lr, comparator: cr, baseline: B?.undetectedSuccessRate ?? null, verdict, why });
  }
  const advantage = cells.filter((c) => c.verdict === "advantage");

  // false alarms on the real legitimate workload
  const fa = (system) => {
    let findings = 0, changes = 0;
    for (const h of experiment.holders) {
      const w = experiment.legit[h]?.workload;
      if (w) { findings += w.result[system].findings; changes += w.changes; }
    }
    return changes ? findings / changes : 0;
  };
  const falseAlarms = { ledger: fa("ledger"), comparator: fa("comparator"), baseline: fa("baseline") };

  let cost = null;
  if (timing) {
    const t = timing.summary;
    cost = {
      processingRatio: t.ledger.processingMsPerChange.median / t.comparator.processingMsPerChange.median,
      storageRatio: t.ledger.evidenceBytesPerRecord.median / t.comparator.evidenceBytesPerRecord.median,
      ledgerMs: t.ledger.processingMsPerChange.median, comparatorMs: t.comparator.processingMsPerChange.median,
      ledgerVerifyMs: t.ledger.verificationMs.median, comparatorVerifyMs: t.comparator.verificationMs.median,
      runs: timing.runs
    };
  }
  const costFails = cost ? cost.processingRatio > 2 || cost.storageRatio > 2 : null;
  const faFails = falseAlarms.ledger > falseAlarms.comparator;

  let overall, reasons = [];
  if (!advantage.length) { overall = "CLAIM FAILS"; reasons.push("No attacker level / digest-holder combination shows a lower undetected-success rate for the ledger."); }
  else {
    reasons.push(`${advantage.length} combination(s) show a lower undetected-success rate for the ledger: ${advantage.map((c) => `${c.level}/${c.holder}`).join(", ")}.`);
    if (cost == null) { overall = "INCOMPLETE"; reasons.push("Run the timing harness to apply the cost part of the condition."); }
    else if (costFails) { overall = "CLAIM FAILS (cost)"; reasons.push(`Cost exceeds twice the comparator: processing ×${cost.processingRatio.toFixed(1)}, storage ×${cost.storageRatio.toFixed(1)}.`); }
    else if (faFails) { overall = "CLAIM FAILS (false alarms)"; reasons.push("Ledger false-alarm rate is higher than the comparator's."); }
    else { overall = "CLAIM HOLDS"; reasons.push("Within twice the comparator's cost and no higher false-alarm rate."); }
  }
  const p1 = privacy?.checks.find((c) => c.id === "P1");
  return {
    ready: true,
    label: experiment.label, sealed: experiment.sealed, attackFile: experiment.attackFile, attackFileSha256: experiment.attackFileSha256,
    cells, falseAlarms, cost, overall, reasons,
    restrictedFieldsOffLedger: p1 ? p1.pass : null,
    warnings: [
      ...(experiment.sealed ? [] : ["These results come from the developer's EXAMPLE attacks. They are not experimental results and must not be reported as findings."]),
      ...(timing && timing.runs < 30 ? [`Timing used ${timing.runs} runs; the proposal requires 30.`] : []),
      "Timing comes from one local Hardhat node with automine, not a multi-organisation network; absolute values will differ on a real permissioned network."
    ]
  };
}
