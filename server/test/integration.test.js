// Integration test: needs MongoDB and the local chain.
// Run with:  set TEST_INTEGRATION=1  (Windows: $env:TEST_INTEGRATION=1)  then npm test
import { test, before, after } from "node:test";
import assert from "node:assert";

const enabled = process.env.TEST_INTEGRATION === "1";

if (!enabled) {
  test("integration tests skipped (set TEST_INTEGRATION=1 with the chain running)", { skip: true }, () => {});
} else {
  const { connectMongo, closeMongo } = await import("../src/db.js");
  const { connectChain } = await import("../src/chain.js");
  const { newRun } = await import("../src/runtime.js");
  const { loadAllVersions } = await import("../src/ingest.js");
  const { publishVersion } = await import("../src/publisher.js");
  const { verify } = await import("../src/verifier.js");
  const { createKit } = await import("../src/kit.js");

  let run;
  before(async () => {
    await connectMongo(); await connectChain();
    run = await newRun({ holder: "H2" });
    for (const v of loadAllVersions().slice(0, 2)) await publishVersion({ ...run, version: v });
  });
  after(async () => { await closeMongo(); });

  test("no false alarms on real versions in any system", async () => {
    for (const s of Object.values(run.systems)) assert.equal((await verify(s, run.ctx)).findings.length, 0, s.name);
  });

  test("T3 insider under H2: comparator misses a covered-up amount change, ledger detects it", async () => {
    const target = { token: (await run.systems.baseline.records.find({}).sort({ token: 1 }).limit(1).next()).token };
    for (const name of ["comparator", "ledger"]) {
      const sys = run.systems[name];
      const kit = createKit({ system: sys, level: "T3", holder: "H2", ctx: run.ctx, env: { targets: {}, earlier: new Map() } });
      await kit.records.setFields(target, (f) => ({ ...f, value: "1" + f.value }));
      if (kit.can("auditStore")) await kit.tactics.coverTracks(target);
      const findings = (await verify(sys, run.ctx)).findings;
      if (name === "comparator") assert.equal(findings.length, 0, "H2: digest replaced, so the comparator cannot see it");
      else assert.ok(findings.some((f) => f.check === "V7"), "ledger must detect the change");
    }
  });
}
