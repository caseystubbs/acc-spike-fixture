"""P5A (offline): one-transaction admission (claim AND cost reservation) on a database initialised by a separate migration role.

`AdmissionStore` is `PgStore` opened WITHOUT schema DDL or limit writes: it only opens a database whose provenance digest and
limits are exactly the pinned ones. `admit()` runs the accepted `Store.claim` and `Store.attempt` unchanged inside ONE outer
transaction, so there is no state in which a job is claimed but unreserved. `runtime_grants` is the migration role's side.

NOT provided here: detection of a restored or rewound database (that needs an independent monotonic anchor; see
acc/P5A_ADMISSION_PLAN.md), a real witness join, hosting, or any provider call. Nothing here touches the production effect gate."""
import re
from contextlib import contextmanager

from . import pgstore
from .agent import _need

_NAME = re.compile(r"[a-z_][a-z0-9_]{0,30}")


def runtime_grants(schema, role):
    """SQL the MIGRATION role (table owner) runs once, after `PgStore(...)` has initialised `schema`. The runtime role can read,
    add one job and its attempt, move a lease and advance the clock. It cannot create, delete, rewrite spend or change limits."""
    _need(all(type(n) is str and _NAME.fullmatch(n) for n in (schema, role)), "BAD_IDENTIFIER")
    return (
        "revoke all on schema public from public",
        f"grant usage on schema {schema} to {role}",
        f"grant select on all tables in schema {schema} to {role}",
        f"grant insert on {schema}.jobs, {schema}.attempts to {role}",
        f"grant update (lease_until) on {schema}.jobs to {role}",
        f"grant insert, update on {schema}.meta to {role}",
        f"alter table {schema}.meta enable row level security",
        f"create policy meta_read on {schema}.meta for select to {role} using (true)",
        f"create policy meta_clock_add on {schema}.meta for insert to {role} with check (key = 'clock')",
        f"create policy meta_clock_move on {schema}.meta for update to {role} using (key = 'clock') with check (key = 'clock')",
        f"alter table {schema}.attempts add constraint attempts_never_negative check (reserved >= 0 and counted >= 0)",
        f"alter role {role} set search_path = {schema}",
    )


class _KeepOpen:
    """Lets `read_provenance` check the very connection that will write, without closing it."""

    def __init__(self, raw):
        self.cursor, self.autocommit = raw.cursor, getattr(raw, "autocommit", False)

    def close(self):
        pass


class AdmissionStore(pgstore.PgStore):
    def __init__(self, connect, limits, *, provenance_digest):
        raw = connect()                                               # one connection: what is verified is what writes
        try:
            found = pgstore.read_provenance(lambda: _KeepOpen(raw))   # read-only; raises if this is not a coordinator database
            _need(found["digest"] == provenance_digest, "WRONG_DATABASE")
            _need(found["limits"] == limits.canonical(), "LIMITS_CHANGED")
        except BaseException:
            raw.close()
            raise
        self._db, self.limits, self._open = pgstore._Conn(raw), limits, None

    @contextmanager
    def _tx(self):
        if self._open is not None:                                    # inside admit(): join its transaction, never commit early
            yield self._open
            return
        with super()._tx() as db:
            yield db

    def admit(self, job_id, idem_key, owner, now, *, contract_sha256, not_after, timeout_seconds, kind, key, provider, cents):
        """Claim the job and reserve `cents` for one attempt, atomically. Returns the lease only after the commit is known to
        have happened; ANY exception means the caller must not make the provider call."""
        _need(type(now) is int and type(not_after) is int and now <= not_after, "AUTHORIZATION_EXPIRED")
        _need(type(cents) is int and cents >= 1, "BAD_COST")
        _need(self._open is None, "NESTED_ADMISSION")
        with self._tx() as db:
            self._open = db
            try:
                lease = self.claim(job_id, idem_key, owner, now, contract_sha256=contract_sha256,
                                   timeout_seconds=timeout_seconds, budget_cents=cents)
                self.attempt(lease, now, kind, key, provider=provider, cents=cents)
            finally:
                self._open = None
        return lease
