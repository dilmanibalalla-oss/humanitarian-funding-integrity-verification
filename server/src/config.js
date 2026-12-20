import "dotenv/config";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(here, "..", "..");

export const config = {
  port: Number(process.env.PORT || 5050),
  mongoUri: process.env.MONGO_URI || "memory",
  rpcUrl: process.env.RPC_URL || "http://127.0.0.1:8545",
  timingRuns: Number(process.env.TIMING_RUNS || 5),
  dataDir: path.join(ROOT, "data"),
  attacksDir: path.join(ROOT, "attacks"),
  resultsDir: path.join(ROOT, "server", "results"),
  artifactFile: path.join(ROOT, "blockchain", "artifacts", "EvidenceLedger.json"),
  deploymentFile: path.join(ROOT, "blockchain", "deployments", "localhost.json"),
  scope: "incoming" // incoming-funds entries (IATI transaction type 1), proposal Section 3.2
};
