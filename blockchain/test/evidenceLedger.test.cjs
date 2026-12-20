// Contract tests. Needs the local chain running: npm run chain (in another terminal).
const { test, before } = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { JsonRpcProvider, ContractFactory, Contract, solidityPackedKeccak256, getBytes, randomBytes, hexlify, encodeBytes32String, ZeroHash } = require("ethers");
const { ROLE_INDEX, wallet } = require("../scripts/accounts.cjs");

const art = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "artifacts", "EvidenceLedger.json"), "utf8"));
const provider = new JsonRpcProvider(process.env.RPC_URL || "http://127.0.0.1:8545", undefined, { cacheTimeout: -1 });
const w = Object.fromEntries(Object.entries(ROLE_INDEX).map(([k, i]) => [k, wallet(i).connect(provider)]));
let c, addr;
const run = hexlify(randomBytes(32));
const b = () => hexlify(randomBytes(32));
const R = encodeBytes32String("NEW_ENTRY"), U = encodeBytes32String("REPUBLICATION_UPDATE"), V = encodeBytes32String("V1");
const as = (wl) => new Contract(addr, art.abi, wl);
async function sign(signer, token, op, prev, next, id) {
  const h = solidityPackedKeccak256(["address", "bytes32", "bytes32", "uint8", "bytes32", "bytes32", "bytes32"], [addr, run, token, op, prev, next, id]);
  return signer.signMessage(getBytes(h));
}
async function reverts(p, name) {
  await assert.rejects(p, (e) => { const d = e.data || e.info?.error?.data; return c.interface.parseError(d)?.name === name; });
}

before(async () => {
  const f = new ContractFactory(art.abi, art.bytecode, w.org1);
  c = await f.deploy(w.org1.address, w.org2.address, w.org3.address, w.approver.address, 1);
  await c.waitForDeployment();
  addr = await c.getAddress();
});

test("only the publisher (Org1) can append", async () => {
  await reverts(as(w.org2).appendEntry(run, b(), 1, b(), ZeroHash, R, V, ZeroHash, "0x"), "NotPublisher");
  await reverts(as(w.outsider).appendEntry(run, b(), 1, b(), ZeroHash, R, V, ZeroHash, "0x"), "NotPublisher");
});

test("insert, then approved update with version link", async () => {
  const token = b(), d1 = b(), d2 = b(), id = b();
  await (await as(w.org1).appendEntry(run, token, 1, d1, ZeroHash, R, V, ZeroHash, "0x")).wait();
  const sig = await sign(w.approver, token, 2, d1, d2, id);
  await (await as(w.org1).appendEntry(run, token, 2, d2, d1, U, V, id, sig)).wait();
  const e = await c.getEntry(run, Number(await c.latestIndex(run, token)) - 1);
  assert.equal(Number(e.recordVersion), 2);
  assert.equal(e.prevRecordDigest, d1);
  // the same approval cannot be used again
  await reverts(as(w.org1).appendEntry(run, token, 2, b(), d2, U, V, id, sig), "ApprovalReused");
});

test("update without a registered approver or with a wrong link is refused", async () => {
  const token = b(), d1 = b(), d2 = b();
  await (await as(w.org1).appendEntry(run, token, 1, d1, ZeroHash, R, V, ZeroHash, "0x")).wait();
  const id = b();
  await reverts(as(w.org1).appendEntry(run, token, 2, d2, d1, U, V, id, await sign(w.outsider, token, 2, d1, d2, id)), "NotApprover");
  await reverts(as(w.org1).appendEntry(run, token, 2, d2, b(), U, V, id, await sign(w.approver, token, 2, d1, d2, id)), "VersionLinkMismatch");
});

test("approver registry needs all three organisations", async () => {
  await (await as(w.org1).proposeApprover(w.outsider.address, true, 1)).wait();
  const id = Number(await c.proposalCount()) - 1;
  await (await as(w.org2).voteApprover(id)).wait();
  assert.equal(Number(await c.approverRoleOf(w.outsider.address)), 0, "2 of 3 votes must not be enough");
  await reverts(as(w.org2).voteApprover(id), "AlreadyVoted");
  await (await as(w.org3).voteApprover(id)).wait();
  assert.equal(Number(await c.approverRoleOf(w.outsider.address)), 1);
});
