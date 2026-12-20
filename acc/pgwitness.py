"""P2B (offline): the PostgreSQL coordinator state joined to the existing independent witness protocol. There is ONE coordinator state:
`PgStore`/`DurableLedger` (P2A). `WitnessedPgStore` adds the `wlog` table in the same database and the same transactions, so a claim,
a reservation plus attempt record, and its ledger row commit atomically; then the entry's chained hash (witness.protocol.entry_hash)
is appended to the independent witness, read back, and only then is a SECOND witnessed generation ("start") bound to it written, read
back and marked before `attempt()` returns, i.e. before the caller may start the effect. The consistency rule is the protocol's own
(`witness.protocol.check_consistency`), run inside every gated write transaction under the writer lock.

Fail closed, with a durable sticky flag (`whalt`) and no retry, replay or automatic recovery: witness unreachable, rejected, read-back
mismatch, chain broken, witness AHEAD of the database (rollback or a restore with the same provenance digest), unwitnessed or
unresolved entries, a restart that finds unresolved entries, a recorded halt row, a stale lease (base fencing), an uncertain commit
(base: the connection is discarded). Only the local MOCK witness is accepted here; a real witness needs its own reviewed wiring. This
module issues no external effect and does not touch the production effect gate."""
from contextlib import contextmanager
from dataclasses import dataclass

from witness import protocol as wp

from . import pgstore, store
from .agent import AdapterDenied, _need

_WSCHEMA = """
create table if not exists wlog(gen bigint primary key, kind text not null, job text not null, key text not null, cents bigint not null,
  prev text not null, hash text not null, state text not null, session text not null, unique(kind, key));
create table if not exists whalt(id bigint primary key check(id=1), code text not null);
"""
INTEGRITY = frozenset({"WITNESS_UNAVAILABLE", "WITNESS_REJECTED", "WITNESS_READBACK_MISMATCH", "CHAIN_BROKEN",
                       "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK", "WITNESS_MISMATCH", "LEDGER_UNWITNESSED", "TOKEN_MISMATCH",
                       "MARK_FAILED", "TOKEN_OR_START_RECORD_MISMATCH"})
OPEN = ("DONE", "AMBIGUOUS")


@dataclass(frozen=True)
class Tok:
    gen: int
    digest: str
    kind: str
    job: str
    key: str
    cents: int
    session: str


class WitnessedPgStore(pgstore.PgStore):
    def __init__(self, connect, limits, witness):
        if getattr(witness, "MOCK", False) is not True:
            raise AdapterDenied("REAL_WITNESS_NOT_ENABLED")        # only the local mock transport is accepted in this change
        self._w, self._wready, self._after, self._gated, self._started, self._pending = witness, False, None, False, False, None
        super().__init__(connect, limits)
        try:
            with self._tx() as db:
                db.executescript(_WSCHEMA)
        except BaseException:
            self._db.close()
            raise
        self._wready = True

    # -- transaction hooks ---------------------------------------------------------------------------------------------

    @contextmanager
    def _tx(self):
        with super()._tx() as db:
            if self._wready and self._gated:
                self._gate(db)                                   # integrity first, under the writer lock
            yield db
            if self._after is not None:
                after, self._after = self._after, None
                after(db)                                        # same transaction, before the commit

    @contextmanager
    def _gating(self, after=None, gated=True):
        self._gated, self._after, self._pending = gated, after, None
        try:
            yield
        finally:
            self._gated, self._after = False, None

    @staticmethod
    def _rows(db):
        return [tuple(r.values()) for r in db.execute(
            "select gen, kind, job, key, cents, prev, hash, state, session from wlog order by gen").fetchall()]

    def _gate(self, db):
        _need(self._started, "NOT_STARTED")
        f = db.execute("select code from whalt").fetchone()
        if f:
            raise AdapterDenied(f["code"])
        rows = self._rows(db)
        _need(not any(r[1] == "halt" for r in rows), "DURABLE_HALT_RECORDED")
        try:
            w = self._w.read_all()
        except wp.WitnessUnavailable:
            w = None
        code = wp.check_consistency(rows, w)
        _need(code != "BUSY", "WITNESS_BUSY")                      # another entry is mid-witness: denied, not halted
        _need(code is None, code)

    def _latch(self, code):
        """Durable, sticky and never cleared by code. Own transaction (the failed one has rolled back)."""
        with pgstore.PgStore._tx(self) as db:
            db.execute("insert into whalt values(1, %s) on conflict do nothing" % ("'" + code + "'",))

    def _guarded(self, fn, *a, **k):
        try:
            return fn(*a, **k)
        except AdapterDenied as d:
            if d.code in INTEGRITY:
                self._latch(d.code)
            raise

    def _pend(self, db, kind, job, key, cents, session):
        rows = self._rows(db)
        gen = len(rows) + 1
        prev = rows[-1][6] if rows else wp.GENESIS
        digest = wp.entry_hash(prev, gen, kind, job, key, cents, session)
        db.execute("insert into wlog values (?,?,?,?,?,?,?,'PENDING_WITNESS',?)", (gen, kind, job, key, cents, prev, digest, session))
        self._pending = Tok(gen, digest, kind, job, key, cents, session)

    def _witness_it(self, tok, final_state):
        """Append, READ BACK, then mark. One attempt only: any failure is a durable halt."""
        try:
            self._w.append(tok.gen, tok.digest)
            back = self._w.read_all()
        except wp.WitnessUnavailable:
            self._latch("WITNESS_UNAVAILABLE")
            raise AdapterDenied("WITNESS_UNAVAILABLE") from None
        except wp.WitnessRejected:
            self._latch("WITNESS_REJECTED")
            raise AdapterDenied("WITNESS_REJECTED") from None
        if not back or back[-1] != (tok.gen, tok.digest) or len(back) != tok.gen:
            self._latch("WITNESS_READBACK_MISMATCH")
            raise AdapterDenied("WITNESS_READBACK_MISMATCH")
        with pgstore.PgStore._tx(self) as db:
            moved = db.execute("update wlog set state=? where gen=? and state='PENDING_WITNESS'", (final_state, tok.gen)).rowcount
        if moved != 1:
            self._latch("MARK_FAILED")                             # fenced or changed while the witness was written
            raise AdapterDenied("MARK_FAILED")

    # -- restart, halt ---------------------------------------------------------------------------------------------------

    def start(self):
        """Mandatory before any claim or attempt. Verifies the database against the witness; every unresolved entry becomes
        AMBIGUOUS and the store halts (a restart never resumes or replays); a recorded halt is re-derived."""
        with pgstore.PgStore._tx(self) as db:
            rows = self._rows(db)
            try:
                w = self._w.read_all()
            except wp.WitnessUnavailable:
                w = None
            code = wp.check_consistency(rows, w)
            flag = db.execute("select code from whalt").fetchone()
            halt = flag["code"] if flag else None
            if halt is None and code and code != "BUSY":
                halt = code
            if halt is None and any(r[1] == "halt" for r in rows):
                halt = "DURABLE_HALT_RECORDED"
            unresolved = code == "BUSY" or any(r[7] not in OPEN for r in rows)
            if unresolved:
                db.execute("update wlog set state='AMBIGUOUS' where state not in ('DONE','AMBIGUOUS')")
                halt = halt or "UNRESOLVED_AT_RESTART"
            if halt and not flag:
                db.execute("insert into whalt values(1, %s) on conflict do nothing" % ("'" + halt + "'",))
        self._started = True
        return halt

    def halt(self, code, job="-"):
        """Operator or supervisor halt: the sticky flag and a halt row commit together, then the row is witnessed (no retry), so a
        restored database cannot erase it undetected. No un-halt exists."""
        _need(self._started and isinstance(code, str) and code.isidentifier(), "BAD_ARGUMENTS")
        with pgstore.PgStore._tx(self) as db:
            db.execute("insert into whalt values(1, %s) on conflict do nothing" % ("'OPERATOR_" + code + "'",))
            self._pend(db, "halt", job, f"halt:{code}", 0, "-")
        try:
            self._witness_it(self._pending, "DONE")
        except AdapterDenied:
            pass
        raise AdapterDenied("OPERATOR_" + code)

    def integrity_halt(self):
        r = self._db.execute("select code from whalt").fetchone()
        return r["code"] if r else None

    # -- the witnessed pre-effect operations --------------------------------------------------------------------------

    def claim(self, job_id, idem_key, owner, now, **kw):
        sess = f"{owner}:1"
        with self._gating(lambda db: self._pend(db, "claim", job_id, job_id, 0, sess)):
            lease = self._guarded(super().claim, job_id, idem_key, owner, now, **kw)
        self._guarded(self._witness_it, self._pending, "DONE")
        return lease

    def attempt(self, lease, now, kind, key, *, provider, cents, stop=True):
        return self._guarded(self._attempt, lease, now, kind, key, provider, cents, stop)

    def _attempt(self, lease, now, kind, key, provider, cents, stop):
        """Reserve, record and WITNESS the attempt, then witness its effect start, all before returning. If this raises, the effect
        must not run. The reservation stays counted whatever happens."""
        job, akey, sess = lease.job_id, f"{lease.job_id}:{kind}:{key}", f"{lease.owner}:{lease.epoch}"
        with self._gating(lambda db: self._pend(db, "attempt", job, akey, cents, sess)):
            super().attempt(lease, now, kind, key, provider=provider, cents=cents, stop=stop)
        tok = self._pending
        self._witness_it(tok, "WITNESSED")
        with self._gating(lambda db: self._pend(db, "start", job, f"start:{tok.gen}", 0, sess)):
            with self._tx() as db:                                  # gated; fenced again; the token must still be exactly witnessed
                self._tick(db, now)
                self._fence(db, lease, now, stop=stop)
                r = db.execute("select state, hash from wlog where gen=?", (tok.gen,)).fetchone()
                _need(r is not None and r["state"] == "WITNESSED" and r["hash"] == tok.digest, "TOKEN_MISMATCH")
        start = self._pending
        self._witness_it(start, "DONE")
        with self._gating():
            with self._tx() as db:                                  # re-verified after the second append
                self._fence(db, lease, now, stop=stop)
                moved = db.execute("update wlog set state='EFFECT_STARTED' where gen=? and state='WITNESSED'", (tok.gen,)).rowcount
                _need(moved == 1, "TOKEN_OR_START_RECORD_MISMATCH")

    def _after_attempt(self, lease, kind, key, state):
        akey = f"{lease.job_id}:{kind}:{key}"
        return lambda db: db.execute("update wlog set state=? where kind='attempt' and key=? and state='EFFECT_STARTED'", (state, akey))

    def finish_attempt(self, lease, now, kind, key, *, result, actual_cents):
        with self._gating(self._after_attempt(lease, kind, key, "DONE"), gated=False):   # a started effect must still be recorded
            return super().finish_attempt(lease, now, kind, key, result=result, actual_cents=actual_cents)

    def mark_ambiguous(self, lease, now, kind, key):
        with self._gating(self._after_attempt(lease, kind, key, "AMBIGUOUS"), gated=False):
            return super().mark_ambiguous(lease, now, kind, key)

    def acquire(self, job_id, owner, now, contract_sha256):
        def after(db):
            db.execute("update wlog set state='AMBIGUOUS' where job=? and kind in ('attempt','start') "
                       "and state not in ('DONE','AMBIGUOUS')", (job_id,))
        with self._gating(after, gated=False):
            return super().acquire(job_id, owner, now, contract_sha256)


class WitnessedLedger(store.DurableLedger):
    """The broker's ledger. Each transition that starts a branch write, a PR request or a gate publication first needs a witnessed
    admission on the same store, then the normal fenced transition runs. A halted or inconsistent store denies it."""

    def _admit(self, kind, key):
        self._s.attempt(self._lease, max(self._clock.now(), 0), kind, key, provider="none", cents=0)

    def consume(self, auth, now):
        self._admit("write", f"consume:{auth['auth_id']}")
        super().consume(auth, now)

    def set(self, auth_id, state, **kw):
        if kw.get("pr_attempted") is True:
            self._admit("pr", f"set:{auth_id}")
        if kw.get("gate") == "ATTEMPTED":
            self._admit("check", f"set:{auth_id}")
        super().set(auth_id, state, **kw)
