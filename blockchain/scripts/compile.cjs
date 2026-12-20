// Compiles contracts/EvidenceLedger.sol with solc-js and writes
// artifacts/EvidenceLedger.json (abi + bytecode).
const fs = require("fs");
const path = require("path");
const solc = require("solc");

const src = path.join(__dirname, "..", "contracts", "EvidenceLedger.sol");
const input = {
  language: "Solidity",
  sources: { "EvidenceLedger.sol": { content: fs.readFileSync(src, "utf8") } },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    viaIR: true,
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "storageLayout"] } }
  }
};
const out = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (out.errors || []).filter((e) => e.severity === "error");
(out.errors || []).filter((e) => e.severity !== "error").forEach((e) => console.warn(e.formattedMessage));
if (errors.length) {
  errors.forEach((e) => console.error(e.formattedMessage));
  process.exit(1);
}
const c = out.contracts["EvidenceLedger.sol"].EvidenceLedger;
const dir = path.join(__dirname, "..", "artifacts");
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(path.join(dir, "EvidenceLedger.json"), JSON.stringify({
  contractName: "EvidenceLedger",
  compiler: "solc " + solc.version(),
  abi: c.abi,
  bytecode: "0x" + c.evm.bytecode.object,
  storageLayout: c.storageLayout
}, null, 2));
console.log("Compiled EvidenceLedger with solc " + solc.version());
