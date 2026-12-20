// Connection to the local blockchain and the EvidenceLedger contract.
// Each organisation has its own key (derived from Hardhat's PUBLIC test mnemonic).
import fs from "node:fs";
import path from "node:path";
import { JsonRpcProvider, Contract, ContractFactory, HDNodeWallet, Mnemonic } from "ethers";
import { config } from "./config.js";

const MNEMONIC = "test test test test test test test test test test test junk";
export const ROLE_INDEX = { org1: 0, org2: 1, org3: 2, approver: 3, outsider: 4 };
const wallet = (i) => HDNodeWallet.fromMnemonic(Mnemonic.fromPhrase(MNEMONIC), `m/44'/60'/0'/0/${i}`);

let state = null;

export async function connectChain() {
  const provider = new JsonRpcProvider(config.rpcUrl, undefined, { staticNetwork: true, cacheTimeout: -1 });
  provider.pollingInterval = 50;
  try {
    await provider.getBlockNumber();
  } catch {
    throw new Error(`Cannot reach the blockchain at ${config.rpcUrl}. Start it first: open a terminal and run "npm run chain".`);
  }
  const art = JSON.parse(fs.readFileSync(config.artifactFile, "utf8"));
  const wallets = Object.fromEntries(Object.entries(ROLE_INDEX).map(([k, i]) => [k, wallet(i).connect(provider)]));

  let dep = fs.existsSync(config.deploymentFile) ? JSON.parse(fs.readFileSync(config.deploymentFile, "utf8")) : null;
  const code = dep ? await provider.getCode(dep.address) : "0x";
  if (!dep || code === "0x") {
    // Chain was restarted (Hardhat keeps no data) -> deploy again automatically.
    console.log("EvidenceLedger not found on the chain; deploying it now...");
    const factory = new ContractFactory(art.abi, art.bytecode, wallets.org1);
    const c = await factory.deploy(wallets.org1.address, wallets.org2.address, wallets.org3.address, wallets.approver.address, 1);
    await c.waitForDeployment();
    dep = {
      network: "localhost", chainId: Number((await provider.getNetwork()).chainId), rpcUrl: config.rpcUrl,
      address: await c.getAddress(), deployedAt: new Date().toISOString(),
      roles: { org1Publisher: wallets.org1.address, org2DonorAudit: wallets.org2.address, org3Verifier: wallets.org3.address, approver: wallets.approver.address }
    };
    fs.mkdirSync(path.dirname(config.deploymentFile), { recursive: true });
    fs.writeFileSync(config.deploymentFile, JSON.stringify(dep, null, 2));
  }
  const reader = new Contract(dep.address, art.abi, provider);
  state = { provider, art, wallets, dep, reader, as: (w) => new Contract(dep.address, art.abi, w) };
  console.log(`Blockchain connected: EvidenceLedger at ${dep.address}`);
  return state;
}

export function chain() {
  if (!state) throw new Error("Blockchain is not connected");
  return state;
}

export const snapshot = () => chain().provider.send("evm_snapshot", []);
export const revertTo = (id) => chain().provider.send("evm_revert", [id]);

// Fixed gas settings for the local development chain: skips a gas estimate
// and fee lookup for every transaction (about 3x faster). Reverts are still
// reported with their reason because Hardhat rejects failing transactions.
export const txOverrides = () => ({ gasLimit: 1_000_000n, maxFeePerGas: 10_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n });


/** Turn a contract revert into a short reason name (e.g. NotApprover). */
export function revertReason(err) {
  const c = chain();
  // Revert data can sit in several places depending on how the call failed.
  const cands = [err?.data, err?.info?.error?.data, err?.error?.data, err?.error?.data?.data, err?.info?.error?.data?.data];
  const msg = err?.error?.message || err?.message || "";
  const m = /return data: (0x[0-9a-fA-F]+)/.exec(msg);
  if (m) cands.push(m[1]);
  const data = cands.find((d) => typeof d === "string" && d.startsWith("0x"));
  if (data && typeof data === "string" && data.length >= 10) {
    try { return c.reader.interface.parseError(data)?.name || err.shortMessage; } catch { /* fall through */ }
  }
  if (err?.revert?.name) return err.revert.name;
  return err?.shortMessage || err?.message || String(err);
}
