# P2B: witnessed pre-effect admission on the PgStore state (offline)

`acc/pgwitness.py` joins the existing `witness/protocol.py` (entry_hash, check_consistency, LocalWitness
shape) to the actual `PgStore` / `DurableLedger` state. There is no second coordinator: witness log rows
(`wlog`) and the integrity halt flag (`whalt`) live in the same database and the same transactions as the
claim, reservation and attempt rows.

## What it does
- `attempt` = durable reservation + `attempt` wlog row (PENDING_WITNESS) in one transaction, one witness
  append and read-back, then a second witnessed `start` entry. The call returns only after the effect start
  is witnessed. One append try each; no retry.
- Every gated transaction first reads the witness and runs `check_consistency` against the ledger rows.
- `WitnessedLedger` requires the same admission before consume, PR attempted and gate ATTEMPTED.
- `start()` is mandatory after construction. Unresolved entries at restart are marked AMBIGUOUS and halt
  permanently (`UNRESOLVED_AT_RESTART`): no resume, no replay. This is single-coordinator behaviour.

## Revision (review 6429868394)
- Cancel, lease takeover (new epoch) and unknown/over-reserve or ambiguous settlement are each bound to the next witnessed
  entry (`cancel`, `acquire`, `settle`), so restoring an older database with the same witness head is witness-ahead and halts.
  Cancel and settlement stay available when the witness fails: the durable stop is written first, then the store latches
  (denied until reconciled). Takeover is gated and refused if it cannot be witnessed.
- The final ledger transition (consume, PR attempted, gate ATTEMPTED) runs the integrity gate and the exact-admission check in the
  same transaction as the state change, with the base fence, stop and authorization checks.
- Admissions are settled with the proven outcome in the transition that proves it (WRITTEN with proof, gate PUBLISHED, FAILED,
  AMBIGUOUS). A refused final transition settles its admission as DENIED_BEFORE_EFFECT. An unproven one stays unresolved: it halts
  the store at the next start and is never replayed.

## Revision 2 (review 6429898006)
- **Impossibility, documented.** If a cancel or halt is written while the witness is failing, the witness never learns of it. A
  restore of the pre-cancel database then looks identical to the live one (same rows, same witness head), so no code here can
  detect it. `start()` therefore denies by default (`PROVENANCE_UNATTESTED`, store not started, nothing written) unless the caller
  passes `provenance_attested=True`. That is an independent operator statement, backed by recovery or quarantine evidence, that this
  database was not restored. The code only requires it; it cannot verify it. This is an external prerequisite before any live use.
- **AMBIGUOUS is unresolved.** Only DONE is settled. Restart halts on any AMBIGUOUS or EFFECT_STARTED entry
  (`UNRESOLVED_AT_RESTART`). An ambiguous write that a reconcile actually proves (WRITTEN with proof) is settled DONE.

## Fail closed
Witness unavailable / rejected / read-back mismatch, ambiguous commit, crash between attempt and start,
restored older database with identical provenance (`WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK`), tampered row
(`CHAIN_BROKEN`), stale lease or lost race (base store fences), operator halt. Integrity failures latch a
durable flag that code cannot clear. Cancel, finish and takeover stay ungated so stops still work.

## Not done / still to verify
- Only a mock witness is accepted (`REAL_WITNESS_NOT_ENABLED`); no real GitHub witness wiring, no authority.
- The production `EffectGate` still denies unconditionally; this module never imports it.
- Real driver and its idle-transaction status; hosting and cost (workspace ceiling $200 shared, Railway
  Agent $20 limit reached; not a verified isolated cap); protected gate/bootstrap; trusted transport;
  old trigger retirement.
- Tests use a disposable local PostgreSQL via a test-only psql shim; if unavailable they skip (UNRUN).
