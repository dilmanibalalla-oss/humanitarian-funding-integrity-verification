# Funding Record Evidence Lab

A research prototype for the final-year project:

> *Under which attacker and digest-holder conditions does a permissioned blockchain evidence layer reveal unauthorised changes to published funding records that the strongest simple conventional database method does not, and at what cost?* (Working Proposal v1.2)

It covers **all five objectives (O1 to O5)** in one web app:

| Part | Technology | Folder |
|---|---|---|
| Web dashboard (one page per objective) | **R**eact 19 + Vite | `client/` |
| API, three systems, verifier, attack harness | **E**xpress 5 on **N**ode.js | `server/` |
| Record stores, audit logs, digest holders, results | **M**ongoDB | (database) |
| Evidence ledger (smart contract) | Solidity 0.8.28 on a local **Hardhat** chain | `blockchain/` |
| Real data | UNDP Sri Lanka IATI files V1, V2, V3 (SHA-256 checked) | `data/` |
| Attack files | JavaScript modules | `attacks/` |

See [docs/OBJECTIVES_MAP.md](docs/OBJECTIVES_MAP.md) for exactly where each objective is covered, and [docs/DESIGN_NOTES.md](docs/DESIGN_NOTES.md) for the design choices and limitations.

---

## Part A. Install the tools (one time only)

You need three programs. Install them in this order.

1. **Node.js 22 LTS** (this build was tested with Node 22).
   * Go to https://nodejs.org → download the **LTS** Windows installer (`.msi`) → run it → keep all default options.
   * Check: open *Command Prompt* and type `node -v`. You should see `v22...` (or newer).
2. **Visual Studio Code** from https://code.visualstudio.com (default options).
3. **MongoDB — optional.** You do **not** need to install MongoDB at the start. The server can start a temporary MongoDB by itself ("memory mode"). Install MongoDB Community Server later only if memory mode does not work on your PC, or if you want data to stay after a restart (see Part E).

You do **not** need Docker, Go, Python or WSL for this prototype.

## Part B. Open the project in VS Code

1. Unzip `funding-record-evidence-lab.zip` to a simple folder, for example `C:\research\evidence-lab`.
   *Tip: avoid folders inside OneDrive; syncing can lock files during install.*
2. Open VS Code → **File → Open Folder…** → choose the `evidence-lab` folder → click **Yes, I trust the authors**.
3. Open a terminal inside VS Code: menu **Terminal → New Terminal**. A terminal appears at the bottom.

> **Important for Windows:** if you see the error *"running scripts is disabled on this system"*, VS Code opened PowerShell with a strict policy. Fix it in one of two ways:
> * Click the small **˅** next to the **+** in the terminal panel → **Command Prompt**, and use that terminal; **or**
> * In PowerShell run once: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` and answer `Y`.

## Part C. Install the project (one time only)

In the VS Code terminal, type:

```
npm run setup
```

This installs the packages for the root, `blockchain`, `server` and `client`, and compiles the smart contract. It takes 1 to 3 minutes. Warnings (`npm warn ...`) are normal. At the end you should see `Compiled EvidenceLedger with solc 0.8.28`.

Then create the server settings file:

```
copy server\.env.example server\.env
```

(The default settings use memory mode for MongoDB. You do not need to change anything.)

## Part D. Start everything

```
npm run dev
```

This one command starts three programs in the same terminal, each with a coloured name:

| Name | What it is | Address |
|---|---|---|
| `[chain]` | Local blockchain (Hardhat) | http://127.0.0.1:8545 |
| `[server]` | Deploys the contract, then starts the API | http://localhost:5050 |
| `[client]` | React dashboard | **http://localhost:5173** |

Wait until you see `API ready on http://localhost:5050` and `Local: http://localhost:5173/`.
**The first start in memory mode downloads MongoDB once** (a large download); this can take several minutes. Later starts are fast.

Now open **http://localhost:5173** in your browser (Ctrl + click the link in the terminal).

To stop everything: click in the terminal and press **Ctrl + C** (answer `Y` if asked).

### Alternative: three separate terminals

If you prefer to see each program separately, open three terminals (**Terminal → New Terminal**, three times) and run one command in each, in this order:

```
npm run chain        (terminal 1: wait for "Started HTTP and WebSocket JSON-RPC server")
npm run server       (terminal 2: wait for "API ready")
npm run client       (terminal 3: then open http://localhost:5173)
```

The server deploys the contract by itself if it is missing.

## Part E. Use the dashboard (follow the objectives in order)

| Tab | What to do | What you get |
|---|---|---|
| **O1 Identify** | Just read it | Integrity requirements, threat model (T1 to T4, six attack types, H1/H2), comparator choice, live analysis of the real data versions |
| **O2 Design** | Just read it | What is on-chain vs off-chain, roles and keys, contract rules, comparator design, a worked example with a real record |
| **O3 Develop** | Click **Run demonstration** | V1 → V2 → V3 loaded into baseline, comparator and ledger; verifier findings after each version (should be 0) |
| **O4 Test** | Click **Run experiment** (about 3 minutes), **Run timing** (set Runs to 30 for real results, about 4 to 6 minutes) and **Run privacy checks** | Detection matrix, undetected-success rates, false alarms, time, storage, P1 to P5 |
| **O5 Evaluate** | Just read it | The proposal's failure condition applied to the latest results |

Results are also saved as files in `server/results/` (`exp-*.json`, `exp-*.csv`, `timing-*.json`, `privacy-*.json`), so you can put them in your thesis appendix.

**Only one job can run at a time** (they share the same database and chain). Running a new job clears the O3 demonstration data used by the "Browse" table; run O3 again to browse.

## Part F. Run the automated tests

With the chain running (`npm run chain` in another terminal):

```
npm test
```

* `server`: 5 unit tests (real data counts, version differences, number format, digest and token identical to the Python prototype, salting).
* `blockchain`: 4 contract tests (only Org1 writes, approved update with version link, no reuse of approvals, unregistered approver refused, registry needs all three organisations).
* Optional server integration test (needs MongoDB and the chain): in Command Prompt `set TEST_INTEGRATION=1` then `npm test --prefix server` (PowerShell: `$env:TEST_INTEGRATION=1`).

## Part G. Use MongoDB Community Server instead of memory mode (optional)

1. Install **MongoDB Community Server** from https://www.mongodb.com/try/download/community (choose "Install MongoDB as a Service").
2. Open `server\.env` and change the line to: `MONGO_URI=mongodb://127.0.0.1:27017`
3. Start again with `npm run dev`.

## Part H. Adding the sealed attack set (Objective 4)

The file `attacks/EXAMPLE_NOT_SEALED.mjs` was written by the developer. **Its results are not experimental results.** The proposal requires an independent fellow student to write the attacks from the threat model and keep them sealed.

1. Give the attack writer `attacks/README.md` (file format and the attacker `kit`) and the threat model (O1 page).
2. Ask them to fill `attacks/EXPECTED_TEMPLATE.json` **before** the run.
3. Put their file in `attacks/` (for example `SEALED_ATTACKS.mjs`, with `sealed: true` in `meta`), choose it on the O4 page and run. The harness records the file's SHA-256 with the results.

## Troubleshooting

| Problem | What to do |
|---|---|
| `'npm' is not recognized` | Node.js is not installed or VS Code was open during install. Close and reopen VS Code. |
| `running scripts is disabled` | See the note in Part B. |
| `Cannot reach the blockchain at http://127.0.0.1:8545` | Start the chain first (`npm run chain`), or use `npm run dev`. |
| `EADDRINUSE` / port already in use | An old copy is still running. Close all terminals (trash-can icon) and start again. |
| Memory mode hangs or fails while downloading MongoDB | Your network or antivirus blocks the download. Use Part G (install MongoDB). |
| Dashboard shows "API not reachable" | The server stopped. Look for a red `SERVER COULD NOT START` message in the terminal. |
| The chain was restarted | Hardhat keeps no data. Restart the server too; it redeploys the contract. Old results files stay in `server/results/`. |

---

**Security note.** The blockchain keys come from Hardhat's public test mnemonic. They are for this local research environment only. Never use them on a real network. All attacks run only against this local prototype.
