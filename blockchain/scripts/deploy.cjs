// Deploys EvidenceLedger to the local chain and writes deployments/localhost.json.
const fs = require("fs");
const path = require("path");
const { JsonRpcProvider, ContractFactory } = require("ethers");
const { ROLE_INDEX, wallet } = require("./accounts.cjs");

async function main() {
  const rpc = process.env.RPC_URL || "http://127.0.0.1:8545";
  const provider = new JsonRpcProvider(rpc, undefined, { cacheTimeout: -1 });
  provider.pollingInterval = 100;
  const net = await provider.getNetwork().catch(() => {
    throw new Error(`Cannot reach the blockchain at ${rpc}. Start it first with: npm run chain`);
  });
  const art = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "artifacts", "EvidenceLedger.json"), "utf8"));
  const org1 = wallet(ROLE_INDEX.org1).connect(provider);
  const org2 = wallet(ROLE_INDEX.org2);
  const org3 = wallet(ROLE_INDEX.org3);
  const approver = wallet(ROLE_INDEX.approver);
  const factory = new ContractFactory(art.abi, art.bytecode, org1);
  // Approver role code 1 = "publisher correction approver".
  const contract = await factory.deploy(org1.address, org2.address, org3.address, approver.address, 1);
  await contract.waitForDeployment();
  const address = await contract.getAddress();
  const out = {
    network: "localhost",
    chainId: Number(net.chainId),
    rpcUrl: rpc,
    address,
    deployedAt: new Date().toISOString(),
    roles: {
      org1Publisher: org1.address,
      org2DonorAudit: org2.address,
      org3Verifier: org3.address,
      approver: approver.address
    }
  };
  const dir = path.join(__dirname, "..", "deployments");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "localhost.json"), JSON.stringify(out, null, 2));
  console.log(`EvidenceLedger deployed at ${address} (chain ${out.chainId})`);
}
main().catch((e) => { console.error(e.message || e); process.exit(1); });
