// Builds one experimental "run": fresh stores, a new ledger namespace (DC-13),
// the three systems and a publisher.
import { resetState } from "./db.js";
import { chain } from "./chain.js";
import { newId } from "./crypto.js";
import { createSystems } from "./systems.js";
import { Publisher } from "./publisher.js";

export async function newRun({ holder = "H1", publisher = null } = {}) {
  await resetState();
  const ctx = { runId: newId(), domain: chain().dep.address, holder, approverAddress: chain().wallets.approver.address };
  const systems = createSystems(ctx);
  await systems.comparator.installApproverKey();
  const pub = publisher || new Publisher();
  pub.resetState();
  return { ctx, systems, publisher: pub };
}
