// Role accounts derived from Hardhat's public test mnemonic.
// Each organisation has its own key, as in the proposal (Section 3.3).
// These keys are PUBLIC test keys. Never use them on a real network.
const { HDNodeWallet, Mnemonic } = require("ethers");
const MNEMONIC = "test test test test test test test test test test test junk";
const ROLE_INDEX = { org1: 0, org2: 1, org3: 2, approver: 3, outsider: 4 }; // Org1 publisher, Org2 donor audit, Org3 verifier
function wallet(index) {
  return HDNodeWallet.fromMnemonic(Mnemonic.fromPhrase(MNEMONIC), `m/44'/60'/0'/0/${index}`);
}
module.exports = { MNEMONIC, ROLE_INDEX, wallet };
