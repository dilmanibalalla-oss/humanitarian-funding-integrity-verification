// Hardhat is used ONLY to run a local development chain (`npm run node`).
// The contract is compiled with the solc npm package (scripts/compile.cjs),
// so no compiler download is needed.
module.exports = {
  solidity: "0.8.28",
  networks: {
    hardhat: {
      chainId: 31337,
      // Fixed, public test mnemonic. NEVER use these keys on a real network.
      accounts: { mnemonic: "test test test test test test test test test test test junk", count: 10 },
      mining: { auto: true, interval: 0 }
    }
  }
};
