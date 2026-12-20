// Objective 3 demonstration (proposal 3.6 steps 1-2): load the real versions in
// date order into all three systems and verify each system after every version.
import { newRun } from "./runtime.js";
import { loadAllVersions } from "./ingest.js";
import { publishVersion } from "./publisher.js";
import { verify } from "./verifier.js";
import { median } from "./measures.js";
import { SYSTEMS } from "./threatModel.js";
import { saveResult } from "./experiment.js";

let current = null; // the last demo run (for browsing records)
export const currentRun = () => current;
export const clearCurrentRun = () => { current = null; };

export async function runDemo({ holder = "H1", onProgress = () => {} } = {}) {
  const versions = loadAllVersions();
  const run = await newRun({ holder });
  const steps = [];
  for (const [i, v] of versions.entries()) {
    const res = await publishVersion({ ...run, version: v });
    const checks = {};
    for (const n of SYSTEMS) {
      const r = await verify(run.systems[n], run.ctx);
      checks[n] = { entries: r.entries, records: r.records, findings: r.findings.length, checks: r.checks, verifyMs: r.ms };
    }
    steps.push({
      version: v.label, generated: v.generated, inserts: res.inserts, updates: res.updates, removes: res.removes,
      msPerChange: Object.fromEntries(SYSTEMS.map((n) => [n, median(res.timings[n])])), checks,
      corrections: res.changes.filter((c) => c.op !== "INSERT").slice(0, 5).map((c) => ({ op: c.op, activity: c.fields.activity_id, reason: c.reason }))
    });
    onProgress({ done: i + 1, total: versions.length, current: v.label });
  }
  current = run;
  const result = { id: `demo-${Date.now()}`, at: new Date().toISOString(), holder, runId: run.ctx.runId, contract: run.ctx.domain, steps };
  await saveResult("demos", result);
  return result;
}
