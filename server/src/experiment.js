// Experiment harness (Objective 4, proposal Sections 3.4-3.6).
// For each digest-holder condition: load the real versions V1 and V2 into all
// three systems, check for false alarms, then run every attack against every
// system from the same clean state, judge blocked / detected / undetected,
// and finally apply the real V3 corrections as the legitimate-change workload.
import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";
import { dbs, dumpState, restoreState } from "./db.js";
import { snapshot, revertTo } from "./chain.js";
import { loadAllVersions } from "./ingest.js";
import { publishVersion, Publisher } from "./publisher.js";
import { verify } from "./verifier.js";
import { newRun } from "./runtime.js";
import { createKit, PowerDenied } from "./kit.js";
import { Blocked } from "./systems.js";
import { loadAttackFile } from "./attackLoader.js";
import { SYSTEMS, HOLDERS, LEVELS, ATTACK_TYPES } from "./threatModel.js";

async function computeTargets(run, versions) {
  const log = await run.systems.baseline.log.find({}).sort({ seq: 1 }).toArray();
  const count = new Map();
  log.forEach((e) => count.set(e.token, (count.get(e.token) || 0) + 1));
  const recs = await run.systems.baseline.records.find({}).sort({ token: 1 }).toArray();
  const insertOnly = recs.filter((r) => count.get(r.token) === 1).map((r) => ({ token: r.token, keyStr: r.keyStr }));
  const updated = recs.filter((r) => count.get(r.token) > 1).map((r) => ({ token: r.token, keyStr: r.keyStr }));
  return { targets: { "insert-only": insertOnly, updated }, earlier: versions[0].records };
}

async function legitimateCheck(run) {
  const out = {};
  for (const name of SYSTEMS) {
    const v = await verify(run.systems[name], run.ctx);
    out[name] = { findings: v.findings.length, checks: v.checks };
  }
  return out;
}

export async function runExperiment({ attackFile = "EXAMPLE_NOT_SEALED.mjs", holders = HOLDERS, onProgress = () => {} } = {}) {
  const af = await loadAttackFile(attackFile);
  const versions = loadAllVersions();
  const base = versions.slice(0, 2);      // V1, V2: state before attacks
  const workload = versions.slice(2);     // V3...: real legitimate corrections after the checking point
  const publisher = new Publisher();
  const rows = [];
  const legit = {};
  const total = holders.length * af.attacks.length * SYSTEMS.length;
  let done = 0;
  const startedAt = new Date().toISOString();

  for (const holder of holders) {
    let run, dump, s0, s1, env, rebuild = false;
    const build = async () => {
      run = await newRun({ holder, publisher });
      s0 = await snapshot();
      for (const v of base) await publishVersion({ ...run, version: v });
      dump = await dumpState();
      s1 = await snapshot();
      env = { ...(await computeTargets(run, versions)), chainControl: { revertToRunStart: async () => { await revertTo(s0); rebuild = true; } } };
    };
    await build();
    legit[holder] = { afterBase: await legitimateCheck(run) };

    for (const attack of af.attacks) {
      for (const name of SYSTEMS) {
        await restoreState(dump);
        await revertTo(s1); s1 = await snapshot();
        const system = run.systems[name];
        const kit = createKit({ system, level: attack.level, holder, ctx: run.ctx, env });
        const before = await system.fingerprint();
        let stopReason = null, error = null;
        try { await attack.run(kit); } catch (e) {
          if (e instanceof Blocked || e instanceof PowerDenied) stopReason = e.reason || e.message;
          else error = e.message || String(e);
        }
        const after = await system.fingerprint();
        let outcome, mechanism = [], detail = [];
        if (error && before === after) { outcome = "error"; detail = [error]; }
        else if (before === after) { outcome = "blocked"; mechanism = [stopReason || "no change possible"]; }
        else {
          const v = await verify(system, run.ctx);
          outcome = v.findings.length ? "detected" : "undetected";
          mechanism = v.checks;
          detail = v.findings.slice(0, 3).map((f) => `${f.check}: ${f.detail}`);
          if (error) detail.unshift(`attack error after a change: ${error}`);
        }
        rows.push({ attackId: attack.id, level: attack.level, type: attack.type, holder, system: name, outcome, mechanism, notes: [...kit.notes, ...(stopReason ? [stopReason] : [])], detail });
        done += 1;
        onProgress({ done, total, current: `${holder} ${attack.id} ${name}` });
        if (rebuild) { rebuild = false; await build(); }
      }
    }

    // Real legitimate corrections (V3...) on the clean state: false alarms
    await restoreState(dump); await revertTo(s1); s1 = await snapshot();
    let legitChanges = 0;
    for (const v of workload) legitChanges += (await publishVersion({ ...run, version: v })).changes.length;
    legit[holder].workload = { versions: workload.map((v) => v.label), changes: legitChanges, result: await legitimateCheck(run) };
  }

  const result = {
    id: `exp-${Date.now()}`,
    startedAt, finishedAt: new Date().toISOString(),
    attackFile: af.file, attackFileSha256: af.sha256, attackMeta: af.meta,
    sealed: !!af.meta.sealed,
    label: af.meta.sealed ? "SEALED ATTACK SET" : "EXAMPLE ATTACKS - NOT EXPERIMENTAL RESULTS",
    holders, levels: LEVELS, types: ATTACK_TYPES, systems: SYSTEMS,
    dataVersions: versions.map((v) => ({ label: v.label, sha256: v.sha256 })),
    rows, legit, summary: summarise(rows, holders)
  };
  await saveResult("experiments", result);
  return result;
}

/** Undetected-success rate = undetected / (detected + undetected), per holder x level x system. */
export function summarise(rows, holders = HOLDERS) {
  const out = [];
  for (const holder of holders) for (const level of LEVELS) for (const system of SYSTEMS) {
    const r = rows.filter((x) => x.holder === holder && x.level === level && x.system === system);
    if (!r.length) continue;
    const c = (o) => r.filter((x) => x.outcome === o).length;
    const succeeded = c("detected") + c("undetected");
    out.push({ holder, level, system, attempts: r.length, blocked: c("blocked"), detected: c("detected"), undetected: c("undetected"), errors: c("error"),
      undetectedSuccessRate: succeeded ? c("undetected") / succeeded : null, blockedRate: c("blocked") / r.length });
  }
  return out;
}

export async function saveResult(kind, result) {
  fs.mkdirSync(config.resultsDir, { recursive: true });
  fs.writeFileSync(path.join(config.resultsDir, `${result.id}.json`), JSON.stringify(result, null, 2));
  if (result.rows) {
    const head = "attack_id,level,type,holder,system,outcome,mechanism,notes";
    const esc = (s) => `"${String(s).replaceAll('"', '""')}"`;
    const csv = [head, ...result.rows.map((r) => [r.attackId, r.level, r.type, r.holder, r.system, r.outcome, esc(r.mechanism.join(" ")), esc(r.notes.join("; "))].join(","))].join("\n");
    fs.writeFileSync(path.join(config.resultsDir, `${result.id}.csv`), csv);
  }
  await dbs().results.collection(kind).insertOne({ ...result });
}

export async function latestResult(kind) {
  const doc = await dbs().results.collection(kind).find({}).sort({ _id: -1 }).limit(1).next();
  if (doc) { delete doc._id; return doc; }
  // fall back to files (results survive a restart of the in-memory database)
  if (!fs.existsSync(config.resultsDir)) return null;
  const prefix = kind === "experiments" ? "exp-" : kind === "timing" ? "timing-" : "privacy-";
  const files = fs.readdirSync(config.resultsDir).filter((f) => f.startsWith(prefix) && f.endsWith(".json")).sort();
  return files.length ? JSON.parse(fs.readFileSync(path.join(config.resultsDir, files.at(-1)), "utf8")) : null;
}
