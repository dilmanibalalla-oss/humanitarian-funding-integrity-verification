// MongoDB connection. Separate databases model separate administrators:
//   ep_records        record stores (T2 database administrator)
//   ep_audit          evidence logs and approvals (T3 audit administrator)
//   ep_backups        separately protected backups (T3)
//   ep_verifier       digest and approver key held by the independent verifier (H1)
//   ep_publisher_site digest and approver key on the publisher's own website (H2)
//   ep_results        experiment results (researcher only; not an attack target)
import { MongoClient } from "mongodb";
import { config } from "./config.js";

let client = null;
let memServer = null;
export const STATE_DBS = ["ep_records", "ep_audit", "ep_backups", "ep_verifier", "ep_publisher_site"];

export async function connectMongo() {
  let uri = config.mongoUri;
  if (uri === "memory") {
    const { MongoMemoryServer } = await import("mongodb-memory-server-core");
    console.log("Starting a temporary in-memory MongoDB (first start downloads MongoDB once, please wait)...");
    memServer = await MongoMemoryServer.create();
    uri = memServer.getUri();
  }
  client = new MongoClient(uri, { serverSelectionTimeoutMS: 8000 });
  await client.connect();
  await client.db("admin").command({ ping: 1 });
  console.log(`MongoDB connected (${config.mongoUri === "memory" ? "in-memory" : uri})`);
  return client;
}

export function db(name) {
  if (!client) throw new Error("MongoDB is not connected");
  return client.db(name);
}

export const dbs = () => ({
  records: db("ep_records"),
  audit: db("ep_audit"),
  backups: db("ep_backups"),
  verifier: db("ep_verifier"),
  site: db("ep_publisher_site"),
  results: db("ep_results")
});

/** Delete all experiment state (not results). */
export async function resetState() {
  for (const name of STATE_DBS) await db(name).dropDatabase();
}

/** Copy every state collection into memory (harness only). */
export async function dumpState() {
  const out = {};
  for (const name of STATE_DBS) {
    out[name] = {};
    const cols = await db(name).listCollections().toArray();
    for (const c of cols) out[name][c.name] = await db(name).collection(c.name).find({}).toArray();
  }
  return out;
}

/** Put a dumped state back exactly (harness only). */
export async function restoreState(dump) {
  await resetState();
  for (const [name, cols] of Object.entries(dump)) {
    for (const [col, docs] of Object.entries(cols)) {
      if (docs.length) await db(name).collection(col).insertMany(docs.map((d) => ({ ...d })));
    }
  }
}

export async function closeMongo() {
  if (client) await client.close();
  if (memServer) await memServer.stop();
}
