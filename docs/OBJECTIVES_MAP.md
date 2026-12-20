# Objectives → code map

**Source of objectives:** Working Proposal v1.2 (16 Dec 2026), Section 1.3. The v1.2 objective wording is itself still awaiting the student's confirmation (see the box at the top of the proposal).
**Labels:** BUILT = code exists · TESTED = automated test or recorded run passed in the build environment · VALIDATED = used with the sealed attack set (**nothing is validated yet**).

| Objective | Research question | What the prototype provides | Main files | Status |
|---|---|---|---|---|
| **O1 Identify** integrity requirements, threat model, comparator | RQ1 | Requirements IR1–IR7 derived from the proposal; threat model as data (T1–T4, six attack types, H1/H2) with the exact powers each level gets; comparator options (a)–(c); live analysis of the real versions (counts, humanitarian subset, negatives, date range, SHA-256, field-level differences) | `server/src/objectives.js`, `server/src/threatModel.js`, `server/src/ingest.js`, `client/src/pages/O1.jsx` | BUILT, TESTED (counts 58/101/106; V1→V2 43/2/0; V2→V3 48/0/43). The literature review itself is thesis work, not code. |
| **O2 Design** privacy-preserving ledger + comparator | RQ2 | Evidence schema (token, salted digest, version link, reason, approver role, approval id); on-chain vs off-chain split; permissioned roles; approval signing scheme; approver registry needing all three organisations; comparator hash chain and external digest; worked example on a real record | `blockchain/contracts/EvidenceLedger.sol`, `server/src/crypto.js`, `server/src/approvals.js`, `client/src/pages/O2.jsx` | BUILT, TESTED (4 contract tests) |
| **O3 Develop** ledger, comparator, plain baseline on the same records, roles and checking schedule | RQ3 | Three systems with one shared publisher, one approval rule, one verifier (V1–V8), separately protected backups; demonstration that loads V1→V3 in date order and verifies after each version | `server/src/systems.js`, `server/src/publisher.js`, `server/src/verifier.js`, `server/src/demo.js`, `client/src/pages/O3.jsx` | BUILT, TESTED (0 false alarms in all systems on V1–V3) |
| **O4 Test** attacks × levels × holders + real corrections; measures | RQ4 | Attack harness (loads an attack file, records its SHA-256, runs each attack on each system under H1 and H2 from the same clean state, judges blocked / detected / undetected with the responsible check); legitimate workload = real V3 changes; timing harness (repeated runs, median/min/max, storage per record, gas); privacy checks P1–P5 | `server/src/experiment.js`, `server/src/kit.js`, `server/src/measures.js`, `server/src/privacy.js`, `attacks/`, `client/src/pages/O4.jsx` | BUILT, TESTED with the **developer example file only** (216 trials). Sealed attack set: NOT YET RUN |
| **O5 Evaluate** against the predefined failure condition | RQ5 | Applies Section 3.5 per level × holder and overall, including the cost (×2) and false-alarm parts, and reports whether restricted fields stayed off the ledger (P1) | `server/src/evaluate.js`, `client/src/pages/O5.jsx` | BUILT, TESTED on example results only |

## Recorded test run (build environment, 19 Dec 2026) — NOT results

Environment: Linux container, Node 22, MongoDB 7 (external server, not memory mode), Hardhat 2.30 local node. Attack file: `EXAMPLE_NOT_SEALED.mjs` (developer-written).

* False alarms on the real V3 workload (91 changes): 0 in every system, under H1 and H2.
* Example detection pattern (matches the threat-model prediction): T1 blocked everywhere; T2 detected everywhere (V7); T3, T4-one and T4-majority — baseline undetected, comparator **detected under H1 (V4)** but **undetected under H2**, ledger detected (V7) or blocked; T4-all — undetected in every system.
* Timing, 5 runs (the proposal requires 30): processing per change ≈ 2.3 ms (comparator) vs ≈ 41 ms (ledger) → ratio ≈ ×18; evidence storage per record ratio ≈ ×0.9.
* Privacy: P1, P2, P3, P5 pass; P4 is a design table.
* O5 on these example results: "CLAIM FAILS (cost)" — see DESIGN_NOTES.md §4.
