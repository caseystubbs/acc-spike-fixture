# P2C: authenticated read-source evidence (offline, mock only)

`integration/evidence.py` adds the smallest trusted-evidence path on the existing read-only interface (`integration/http.py`,
GET only, allowlisted paths) and the existing verifiers (`preflight.check_installation`, `receipt.read_receipts`,
`authority.evaluate`).

## What is bound
`collect` reads, completely and fresh, and returns a sealed `Evidence` only if all of these agree for one subject:
repository; App and installation (id, permissions, repository scope, not suspended); the head commit; the receipt for the PR (attested
connector app, owner account, unedited, exact head and artifact diff digest); the live AUTH-V1 authority for the job and head (not
revoked, not halted, not expired); exactly one completed successful `acc/gate` check run on that head from the pinned App.
`check` binds it to the caller's expectation (every binding must be named) and enforces freshness (`MAX_AGE` 120 s, never future).

## What is not trusted
A boolean, dict, copied or edited object is `NOT_EVIDENCE` (the seal is a process-private HMAC). Evidence collected through an
injected opener is source `MOCK` and `verify` refuses it (`MOCK_EVIDENCE`). `WitnessedPgStore.start` accepts only the literal `True`
and never evidence.

## Recovery: still unavailable
Nothing readable from GitHub says whether the coordinator database was restored from a backup. So `recovery_decision` can never
allow a real recovery: even authentic, fresh, exactly bound evidence returns `RECOVERY_AUTHORITY_UNAVAILABLE`. The P2B
attestation stays a mock-only operator statement. No simulated gate and no mock readiness is promoted; `live_status` stays disabled and
lists `recovery_authority_unavailable` and `real_evidence_unexercised` as blockers.

## Still external or unverified
- An independent authority for database recovery or quarantine evidence (does not exist yet).
- A real read: no network request was made here; the real transport path and real App/installation data are unexercised.
- App JWT signing for `/app/installations/{id}` (blocked: stdlib only, no new dependency).
- Real witness wiring, protected gate and bootstrap, hosting and cost, real driver idle-transaction status.
Production `EffectGate` still denies unconditionally; this module never imports it and issues no write.
