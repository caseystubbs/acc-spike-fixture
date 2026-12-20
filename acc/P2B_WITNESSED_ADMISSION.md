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
