# P1K: persistent shared ledger prerequisites (design note; nothing is provisioned or approved)

The coordinator ledger is SQLite on the process's own disk. A restarted Railway container starts with an empty ledger while the
witness is ahead, so it halts by design (tested). Two ways to give it durable state. Every cost and limit below is UNKNOWN until
verified on the actual account; no approval is assumed and nothing is created by this change.

| | Single-coordinator volume | Postgres service |
|---|---|---|
| What | One Railway service with a volume holding the SQLite file; exactly one replica, restart policy that never runs two copies | A separate database service; coordinator and gate connect over private networking |
| Needs | A volume on the coordinator service; proof that deploys never run two instances at once (no overlapping deploy, no second replica); backup and restore stance | A database service, its secret, a driver (`psycopg`, hash-pinned), schema, roles, backups, the advisory-lock transaction design from the memo |
| Cost | Volume price per GB-month (memo: $0.15/GB-month, a published unit price, not verified on this account) | Memo estimate $5.00 to about $6.85 a month all in, an estimate only; the existing plan's incremental cost and any usage limit behaviour are unverified |
| Lease | Not a real lease: it relies on never running two processes; a restored volume snapshot is detected only by the witness-ahead and witness-mismatch checks | A real shared transaction and lock; still needs the witness for rollback detection |
| Risk | Redeploy overlap, volume snapshot restore, one disk for state | New service in the customer-adjacent plan; secret handling; cost |

Either way the GitHub witness stays the independent rollback detector. A restored or rolled-back ledger is caught by the
witness-ahead and mismatch halts, and every halt is now also a witnessed entry (see `Coordinator._durable_halt`). Required before
choosing: Casey's decision and cost approval, a verified per-service resource and usage limit, and a negative test for the chosen
design's restore and overlap cases. Until then live use stays blocked and the ledger stays a local mock.

## Residual limits (unchanged by any choice above)

- Candidate and authorization reads happen just before the effect (two full snapshots around one bounded diff read, then a second fresh authorization read). This is not atomic across GitHub and the provider: state can change after the last read.
- Preflight "consistent chain" and "ledger_ready" are separate. Readiness denies on any halt row or unfinished entry. Where the ledger rows came from (provenance) is not proven by code and stays a prerequisite.
