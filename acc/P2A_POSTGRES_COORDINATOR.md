# P2A (offline): PostgreSQL coordinator adapter

`acc/pgstore.py` is `acc.store.Store` on PostgreSQL: the same claim, attempt, reservation, fenced lease/takeover, sticky halt, cancellation
and clock rules, with one transaction-scoped advisory lock taken first in every write transaction (cross-process serialization equal to
SQLite's writer lock). `read_provenance` is a read-only reader whose `digest` is stable across activity and restart and is the value an
owner can pin as storage provenance evidence.

Conformance was RUN against a disposable local PostgreSQL 16 (unix socket, no network, no service, fsync off) through a test-only `psql`
shim, including two-process races (claim, reservation, takeover) and the unchanged Runner over `PgStore`. If a local server cannot be
started the tests skip, which means UNRUN. No production driver is imported or pinned.

Outstanding, not done here: choosing and hash-pinning a driver (a dependency decision); provisioning the approved isolated PostgreSQL and
verifying its real cost and limits (not a verified isolated cap today); a coordinator-only role and network path; backups and restore
policy. Rollback of a restored database is not detectable from the database alone (the provenance digest is unchanged by a restore): the
GitHub witness remains the rollback detector, and joining `PgStore` to the witness is still to do. Production effects stay denied
(`acc/pgstore.py` does not touch the effect gate).

## Revision after review 6429797477
- Sums and counts reach callers as exact integers: a driver `Decimal` that is integral is converted losslessly, anything else (non-integral, NaN, float) fails closed (`INEXACT_NUMBER`).
- Every transaction starts `BEGIN ISOLATION LEVEL READ COMMITTED` before any snapshot, including initialization, then verifies the level and that no earlier transaction is open; the advisory lock is taken after that. The connection must report `autocommit` True. A hostile session default (repeatable read) is overridden and tested.
- Any driver failure discards the connection (never retried, never reused); a failed commit is `COMMIT_UNCERTAIN` and the connection is gone. A new connection must read the truth.
- Still separate and unproven: a real driver and hosting, the provenance/rollback witness join, and the live outcome of a lost commit.
