# P2C: authenticated read-source evidence (offline, mock only)

`integration/evidence.py` adds the smallest trusted-evidence path on the existing read-only interface (`integration/http.py`,
GET only, allowlisted paths) and the existing verifiers (`preflight.check_installation`, `receipt.read_receipts`,
`authority.evaluate`).

## What is bound
`collect` reads, completely and fresh, and returns a sealed `Evidence` only if all of these agree for one subject: repository; App and
installation (id, permissions, repository scope, not suspended); the head commit; the CURRENT open PR, the current main base and the
actual raw diff, through the existing gate verifier (`shadow.shadow_decide`, which re-reads and compares the diff digest, files and
class with the receipt); the attested receipt (exact id, comment id, head and artifact digest); the live AUTH-V1 authority for the job
and head (not revoked, not halted, not expired; its expiry is sealed); exactly one completed successful `acc/gate` check run on that
head from the pinned App. `check` requires the caller to name every binding (including base, receipt id, receipt comment id and check
run id), enforces freshness (the 120 s cap can only be tightened) and the authority's own expiry.

## What is not trusted
A boolean, dict, copied or edited object is `NOT_EVIDENCE` (the seal is a process-private HMAC). No marker on a reader or transport
can prove the reads came from the real network, so there is none: `verify` explicitly denies real verification
(`REAL_VERIFICATION_UNAVAILABLE`) until an external trusted assembly of readers and credentials exists. `check` says only that the data
is consistent, sealed, bound and fresh, never where it came from. `WitnessedPgStore.start` accepts only the literal `True`, never evidence.

## Recovery: still unavailable
Nothing readable from GitHub says whether the coordinator database was restored from a backup. So `recovery_decision` can never
allow a real recovery: even fresh, exactly bound evidence returns `RECOVERY_AUTHORITY_UNAVAILABLE`. The P2B
attestation stays a mock-only operator statement. No simulated gate and no mock readiness is promoted; `live_status` stays disabled and
lists `recovery_authority_unavailable` and `real_evidence_unexercised` as blockers.

## Still external or unverified
- An independent authority for database recovery or quarantine evidence (does not exist yet).
- A real read: no network request was made here; the real transport path and real App/installation data are unexercised.
- App JWT signing for `/app/installations/{id}` (blocked: stdlib only, no new dependency).
- Real witness wiring, protected gate and bootstrap, hosting and cost, real driver idle-transaction status.
Production `EffectGate` still denies unconditionally; this module never imports it and issues no write.
