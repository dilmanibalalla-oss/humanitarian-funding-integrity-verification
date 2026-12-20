// Express API for the research prototype. One long job runs at a time,
// because every job uses the same database and chain.
import fs from "node:fs";
import path from "node:path";
import express from "express";
import cors from "cors";
import { config, ROOT } from "./config.js";
import { connectMongo } from "./db.js";
import { connectChain, chain } from "./chain.js";
import { o1, o2 } from "./objectives.js";
import { runDemo, currentRun, clearCurrentRun } from "./demo.js";
import { runExperiment, latestResult } from "./experiment.js";
import { runTiming } from "./measures.js";
import { runPrivacy, readerView } from "./privacy.js";
import { evaluate } from "./evaluate.js";
import { listAttackFiles } from "./attackLoader.js";
import { verify } from "./verifier.js";

const app = express();
app.use(cors());
app.use(express.json());

const jobs = new Map();
let busy = null;
function startJob(kind, fn) {
  if (busy) { const e = new Error(`Another job is running (${busy}). Wait until it finishes.`); e.status = 409; throw e; }
  const id = `${kind}-${Date.now()}`;
  const job = { id, kind, status: "running", progress: { done: 0, total: 1 }, startedAt: new Date().toISOString() };
  jobs.set(id, job);
  busy = id;
  if (kind !== "demo") clearCurrentRun();
  fn((p) => { job.progress = p; })
    .then((r) => { job.status = "done"; job.result = r; })
    .catch((e) => { job.status = "failed"; job.error = e.message; console.error(e); })
    .finally(() => { busy = null; job.finishedAt = new Date().toISOString(); });
  return job;
}
const wrap = (fn) => (req, res) => Promise.resolve(fn(req, res)).catch((e) => res.status(e.status || 500).json({ error: e.message }));

app.get("/api/status", wrap(async (_req, res) => {
  const c = chain();
  res.json({ ok: true, busy, mongo: config.mongoUri === "memory" ? "in-memory" : "external", chain: { rpc: config.rpcUrl, block: await c.provider.getBlockNumber(), contract: c.dep.address, roles: c.dep.roles } });
}));

app.get("/api/o1", wrap(async (_req, res) => res.json(o1())));
app.get("/api/o2", wrap(async (_req, res) => res.json(o2())));

app.post("/api/o3/demo", wrap(async (req, res) => res.json(startJob("demo", (p) => runDemo({ holder: req.body?.holder || "H1", onProgress: p })))));
app.get("/api/o3/latest", wrap(async (_req, res) => res.json(await latestResult("demos"))));
app.get("/api/o3/records", wrap(async (req, res) => {
  const run = currentRun();
  if (!run) return res.json({ records: [], message: "Run the O3 demonstration first (state is cleared when another job runs)." });
  const sys = run.systems[req.query.system || "ledger"];
  if (!sys) return res.status(400).json({ error: "unknown system" });
  const recs = await sys.records.find({}).sort({ "fields.activity_id": 1 }).limit(Number(req.query.limit || 25)).toArray();
  const role = req.query.role || "reader";
  res.json({ system: sys.name, role, records: recs.map((r) => (role === "verifier" ? { token: r.token, version: r.version, fields: r.fields } : readerView(r))) });
}));
app.get("/api/o3/evidence", wrap(async (req, res) => {
  const run = currentRun();
  if (!run) return res.json({ entries: [] });
  const name = req.query.system || "ledger";
  if (name === "ledger") {
    const entries = (await run.systems.ledger.readEntries()).slice(-Number(req.query.limit || 15)).map((e) => ({
      token: e.token, op: Number(e.op), recordVersion: Number(e.recordVersion), recordDigest: e.recordDigest, prevRecordDigest: e.prevRecordDigest, approverRole: Number(e.approverRole)
    }));
    return res.json({ system: name, entries });
  }
  const sys = run.systems[name];
  const entries = await sys.log.find({}, { projection: { _id: 0 } }).sort({ seq: -1 }).limit(Number(req.query.limit || 15)).toArray();
  res.json({ system: name, entries });
}));
app.post("/api/o3/verify", wrap(async (_req, res) => {
  const run = currentRun();
  if (!run) return res.status(400).json({ error: "Run the O3 demonstration first." });
  const out = {};
  for (const [n, s] of Object.entries(run.systems)) out[n] = await verify(s, run.ctx);
  res.json(out);
}));

app.get("/api/attacks", wrap(async (_req, res) => res.json(listAttackFiles())));
app.post("/api/o4/experiment", wrap(async (req, res) => res.json(startJob("experiment", (p) => runExperiment({ attackFile: req.body?.attackFile, holders: req.body?.holders, onProgress: p })))));
app.post("/api/o4/timing", wrap(async (req, res) => res.json(startJob("timing", (p) => runTiming({ runs: Number(req.body?.runs || config.timingRuns), onProgress: p })))));
app.post("/api/o4/privacy", wrap(async (_req, res) => res.json(startJob("privacy", (p) => runPrivacy({ onProgress: p })))));
app.get("/api/o4/latest", wrap(async (_req, res) => res.json({ experiment: await latestResult("experiments"), timing: await latestResult("timing"), privacy: await latestResult("privacy") })));

app.get("/api/o5/evaluate", wrap(async (_req, res) => res.json(evaluate({ experiment: await latestResult("experiments"), timing: await latestResult("timing"), privacy: await latestResult("privacy") }))));

app.get("/api/jobs/:id", (req, res) => {
  const j = jobs.get(req.params.id);
  if (!j) return res.status(404).json({ error: "no such job" });
  res.json(j);
});

// Serve the built React app if it exists (npm run build in client/).
const dist = path.join(ROOT, "client", "dist");
if (fs.existsSync(dist)) {
  app.use(express.static(dist));
  app.get(/^\/(?!api).*/, (_req, res) => res.sendFile(path.join(dist, "index.html")));
}

async function main() {
  await connectMongo();
  await connectChain();
  app.listen(config.port, "127.0.0.1", () => console.log(`API ready on http://localhost:${config.port}`));
}
main().catch((e) => { console.error("\nSERVER COULD NOT START:", e.message, "\n"); process.exit(1); });
