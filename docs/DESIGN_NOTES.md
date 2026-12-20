# Design notes, decisions and limitations

**Status of every item below: PROPOSED** (built into the code; not supervisor-approved). Items marked *needs supervisor confirmation* change wording in the working proposal if adopted.

## 1. Technology stack (needs supervisor confirmation)

| Element | Working Proposal v1.2 (O2, O3, §1.5, §3.3) | This build | Effect |
|---|---|---|---|
| Ledger | Hyperledger Fabric, 3 peer organisations, Go chaincode | Solidity contract on a local Hardhat (EVM) chain; 3 organisations = 3 keys; permissioning enforced **inside the contract** | Hardhat is a single-node development chain, **not** a permissioned multi-node network. Node-level independence (each organisation running its own node) is simulated, not real. The same contract could run on a permissioned EVM network (for example Hyperledger Besu with node permissioning); that is not built or tested here. |
| Comparator and baseline | PostgreSQL | MongoDB | The comparator mechanism (hash chain + external digest + signed approvals) is database-independent. MongoDB user roles are **not** configured: administrator separation (T2 vs T3) is modelled by separate databases and by the attack harness's power checks, not by database permissions. |
| Loading, verification, experiments | Python | Node.js (JavaScript) | Token and digest are byte-identical to the Python prototype (automated test). |

**Why this stack was used:** the student asked for MERN plus blockchain and step-by-step running in VS Code on Windows. It installs with Node.js only (no Docker, WSL, Go or Fabric images).
**Alternative:** the existing `prototype/` (Python + PostgreSQL + Hyperledger Fabric) matches the proposal wording exactly but needs Docker and WSL on Windows.
**Decision needed:** either (a) keep the proposal wording and use this app as a companion/demonstrator, or (b) change O2/O3 and §1.5/§3.3 to the EVM + MongoDB stack and justify why a contract-permissioned EVM chain is an acceptable "permissioned blockchain" (Wüst & Gervais, 2018, define the category by who may write and validate, which a single Hardhat node does not show).

## 2. Design choices carried over from the Python prototype (DC-1 … DC-19)

Same evidence content in comparator and ledger (DC-1); baseline without chain, digest or signatures (DC-2); re-dated entries are REMOVE + INSERT (DC-4); humanitarian marking in the record (DC-5); signed approvals in comparator and ledger (DC-6); anchoring after each version (DC-7); random salt per record kept across updates (DC-8); currency restricted (DC-9); approval signs old digest → new digest, single use (DC-11); approver public key kept by the digest holder (DC-12); one namespace (run id) per run on the ledger (DC-13); approver registry needs all 3 organisations (DC-16, here: contract votes); off-chain record written after the ledger commit (DC-17); backups after each version (DC-19).

## 3. New or changed choices in this build

| ID | Choice | Reason / effect |
|---|---|---|
| M-1 | T4 levels are **one {Org1}, majority {Org1, Org2}, all {Org1, Org2, Org3}** | DC-15 was OPEN: with three organisations "one" and "minority" are the same size. Still needs the student's decision. |
| M-2 | T4-all on the ledger is modelled by **rebuilding the chain history** (revert to the start of the run and replay a changed history, reusing valid approval signatures) | Models operators who hold every copy of the ledger. On one Hardhat node this is a simulation of collusion, not a consensus attack. |
| M-3 | T4 sets that include Org1 have T3 powers in the database systems; sets that include Org3 under H1 can change the verifier's digest | Same as DC-15 in the Python design. |
| M-4 | "Blocked" = nothing the system relies on changed (fingerprint of records, evidence, approvals, digest or chain entries is identical before and after the attack) | Objective, automatic judgement. |
| M-5 | Ledger storage = on-chain state estimated from the contract's storage layout + event-log bytes; database storage = logical BSON size | Hardhat runs in memory, so file sizes cannot be measured. Report the method with the numbers. |
| M-6 | Fixed gas settings for local transactions | About 2× faster; reverts are still reported with their reason. Affects absolute ledger timing. |
| M-7 | V8 for the ledger = contract state agrees with the emitted event history (replaces Fabric's "peers agree") | With one node there are no peers to compare. |

## 4. Finding while building: the cost part of the failure condition

The failure condition (§3.5) says the overall claim fails if every combination with an advantage "needs more than twice the comparator's median processing time or storage per record". In this build the ledger needs about **18×** the comparator's processing time per change (≈ 41 ms vs ≈ 2.3 ms); the Python/Fabric prototype recorded about **400×** (≈ 266 ms vs ≈ 0.7 ms). Any blockchain commit is slower than a database insert by more than 2×, so **the claim will fail on cost almost regardless of the security results**.

The justification in §3.5 is about time scale ("verification of a full version must finish well within a day", because IATI data can change within 24 hours). That suggests an **absolute** limit (for example "processing and verification of one full version finish within N hours") would match the stated reason better than a relative ×2 limit.
This is an inference by the assistant, **not** supervisor feedback. The condition has **not** been changed in the code. Discuss with the supervisor before any change, because changing a predefined failure condition after seeing results would weaken the study.

## 5. Other limitations

* Single machine, one researcher, ~100 records per version (as in proposal §1.7).
* The example attack file is developer-written; it must not be reported.
* Memory-mode MongoDB (default for students) could not be tested in the build environment because its download host was blocked there; the build was tested with a MongoDB 7 server.
* Not tested on Windows by the developer. The run guide is written for Windows but follows standard Node.js behaviour.
