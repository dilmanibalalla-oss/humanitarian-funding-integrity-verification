# Attack files

This folder holds attack files for the experiment harness (Objective 4).

* `EXAMPLE_NOT_SEALED.mjs` — written by the developer. **Example only, not results.**
* The real attack set must be written by an independent fellow student from the
  threat model (proposal Section 3.4) and kept sealed until the final run.
  The harness records the SHA-256 of the file it ran, so the sealed file can be
  checked later.

## File format

An attack file is a JavaScript module (`.mjs`) that exports:

```js
export const meta = { title, author, sealed: true, written: "YYYY-MM-DD" };
export const attacks = [
  { id: "A-01", level: "T3", type: "change_amount", description: "...", run: async (kit) => { ... } }
];
```

* `level`: `T1`, `T2`, `T3`, `T4-one`, `T4-majority`, `T4-all`
* `type`: `change_amount`, `change_date`, `change_identifier`, `delete_entry`,
  `replace_earlier_version`, `hide_version_history`

Each attack runs once against **each** system (baseline, comparator, ledger)
under **each** digest-holder condition (H1, H2), always from the same clean state
(real versions V1 and V2 loaded). The harness then decides:

* **blocked** — nothing the system relies on changed;
* **detected** — something changed and the independent verifier reported it;
* **undetected** — something changed and the verifier reported nothing.

## The `kit` (what an attacker can use)

Powers depend on the level (see `server/src/threatModel.js`). Using a power you
do not have throws `PowerDenied`; application calls that break the rules throw
`Blocked`. Both simply end the attempt.

| Call | Power | Meaning |
|---|---|---|
| `kit.can(power)` | — | `recordStore`, `auditStore`, `digestStore`, `backups`, `ledgerKeys`, `chainControl` |
| `kit.pick("insert-only" \| "updated", i)` | — | a target record (same record in every system) |
| `kit.earlierFields(target)` | — | the record as published in V1 (public file) |
| `kit.digestOf(record)` | — | salted digest of a record (needs the record, which holds its salt) |
| `kit.app.update(target, f => newFields)` / `kit.app.remove(target)` | T1 | normal application functions, no approver key |
| `kit.records.get / setFields / delete` | recordStore (T2+) | direct record-store access |
| `kit.audit.log() / approvals()` | auditStore (T3+, database systems) | raw MongoDB collections |
| `kit.digest.get() / set(seq, rowHash)` | digestStore | comparator digest (H2 insiders; H1 only with Org3) |
| `kit.backups.list() / restore(label)` | backups (T3+) | restore an earlier backup |
| `kit.tactics.coverTracks / deleteHistory / collapseHistory(target)` | auditStore | rewrite evidence, re-chain, replace digest if possible |
| `kit.ledger.forgeAppend(target, fields)` | ledgerKeys incl. Org1 | append with an approval signed by the attacker's own key |
| `kit.ledger.registerRogueApprover()` | ledgerKeys | vote to add the attacker's key as approver (needs all 3 orgs) |
| `kit.ledger.rewriteHistory(entries => entries)` | chainControl (T4-all) | rebuild the ledger history |
| `kit.note(text)` | — | add a note to the result row |
