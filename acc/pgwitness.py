"""P2B (offline): the PostgreSQL coordinator state joined to the existing independent witness protocol. There is ONE coordinator state:
`PgStore`/`DurableLedger` (P2A). `WitnessedPgStore` adds the `wlog` table in the same database and the same transactions, so a claim,
a reservation plus attempt record, and its ledger row commit atomically; then the entry's chained hash (witness.protocol.entry_hash)
is appended to the independent witness, read back, and only then is a SECOND witnessed generation ("start") bound to it written, read
back and marked before `attempt()` returns, i.e. before the caller may start the effect. The consistency rule is the protocol's own
(`witness.protocol.check_consistency`), run inside every gated write transaction under the writer lock.

Fail closed, with a durable sticky flag (`whalt`) and no retry, replay or automatic recovery: witness unreachable, rejected, read-back
mismatch, chain broken, witness AHEAD of the database (rollback or a restore with the same provenance digest), unwitnessed or
unresolved entries, a restart that finds unresolved entries, a recorded halt row, a stale lease (base fencing), an uncertain commit
(base: the connection is discarded).

"recover" (the witness service accepted a recovery grant for an unsealed but fully resolved session). Adoption (`adopt`) puts an
existing ledger's own hashes on the empty chain before its "bind"; nothing is reset or renumbered. A stop that is not on the chain
is reported STOP_NOT_DURABLE, never as done. A hold (`witness.wire.hold_digest`) is written to the chain by the witness service,
past the ledger: so no gated write can pass it, `check` looks for it between steps, and no grant passes it.

Admission after a start: a test mock accepts the caller's attestation. Anything else is admitted only through
`witness.recovery.RecoveryWitness`; `acc.anchor.VolumeAnchor` alone never admits. The chain carries, besides the entries above,
"bind" (commits the chain to the database's provenance), "open" (a session begins) and "seal" (it ended with nothing
unresolved and nothing unwitnessed). A state whose last of bind/open/seal/recover is "open" is not resumed. This
module issues no external effect and does not touch the production effect gate."""
import re
from contextlib import contextmanager
from dataclasses import dataclass

from witness import protocol as wp
from witness import recovery, wire

from . import pgstore, store
from .agent import AdapterDenied, _need

_WSCHEMA = """
create table if not exists wlog(gen bigint primary key, kind text not null, job text not null, key text not null, cents bigint not null,
  prev text not null, hash text not null, state text not null, session text not null, unique(kind, key));
create table if not exists whalt(id bigint primary key check(id=1), code text not null);
"""
INTEGRITY = frozenset({"WITNESS_UNAVAILABLE", "WITNESS_REJECTED", "WITNESS_READBACK_MISMATCH", "CHAIN_BROKEN",
                       "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK", "WITNESS_MISMATCH", "LEDGER_UNWITNESSED", "TOKEN_MISMATCH",
                       "MARK_FAILED", "TOKEN_OR_START_RECORD_MISMATCH", "OPERATOR_HOLD"})
OPEN = ("DONE",)            # only an actually reconciled terminal outcome is settled; AMBIGUOUS is unresolved and halts a restart


@dataclass(frozen=True)
class Tok:
    gen: int
    digest: str
    kind: str
    job: str
    key: str
    cents: int
    session: str


_NAME = re.compile(r"[a-z_][a-z0-9_]{0,30}")
_UPDATABLE = (("jobs", "owner, epoch, lease_until, state, data, report, halt"), ("attempts", "state, result, actual, counted, uncertain"),
              ("auths", "state, reconciles, proof_sha256, branch_attempted, pr_attempted, gate"), ("wlog", "state"))


def migrate(connect, limits):
    """MIGRATION role only: create the coordinator and witness-log tables in the connection's schema."""
    pgstore.PgStore(connect, limits).close()
    db = pgstore._Conn(connect())
    try:
        db.begin()
        db.executescript(_WSCHEMA)
        db.execute("commit")
    finally:
        db.close()


def runtime_grants(schema, role):
    """SQL the MIGRATION role runs once after `migrate`. The runtime role cannot create, delete or truncate anything, change the
    limits or provenance id, rewrite a reservation, or clear the witness halt flag."""
    _need(all(type(n) is str and _NAME.fullmatch(n) for n in (schema, role)), "BAD_IDENTIFIER")
    return (
        "revoke all on schema public from public",
        f"grant usage on schema {schema} to {role}",
        f"grant select on all tables in schema {schema} to {role}",
        f"grant insert on {schema}.jobs, {schema}.attempts, {schema}.auths, {schema}.cancels, {schema}.wlog, {schema}.whalt, {schema}.meta to {role}",
        *(f"grant update ({cols}) on {schema}.{table} to {role}" for table, cols in _UPDATABLE),
        f"grant update (value) on {schema}.meta to {role}",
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


class WitnessedPgStore(pgstore.PgStore):
    def __init__(self, connect, limits, witness, *, provenance_digest=None):
        """With `provenance_digest` the store opens an already migrated database and runs no DDL and writes no limits."""
        if getattr(witness, "MOCK", False) is not True and getattr(witness, "ANCHOR", False) is not True \
                and type(witness) is not recovery.RecoveryWitness:
            raise AdapterDenied("REAL_WITNESS_NOT_ENABLED")
        self._w, self._wready, self._after, self._gated, self._started, self._pending = witness, False, None, False, False, None
        self._verify, self._provenance, self._session_gen, self.head = None, provenance_digest, None, None
        if provenance_digest is not None:
            raw = connect()                                          # one connection: what is verified is what writes
            try:
                found = pgstore.read_provenance(lambda: _KeepOpen(raw))
                _need(found["digest"] == provenance_digest, "WRONG_DATABASE")
                _need(found["limits"] == limits.canonical(), "LIMITS_CHANGED")
            except BaseException:
                raw.close()
                raise
            self._db, self.limits, self._wready = pgstore._Conn(raw), limits, True
            return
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
                if self._verify is not None:
                    self._verify(db)                             # and the exact admission, in the SAME transaction as the transition
            yield db
            if self._after is not None:
                after, self._after = self._after, None
                after(db)                                        # same transaction, before the commit

    @contextmanager
    def _gating(self, after=None, gated=True, verify=None):
        self._gated, self._after, self._pending, self._verify = gated, after, None, verify
        try:
            yield
        finally:
            self._gated, self._after, self._verify = False, None, None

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
        if self._session_gen is not None:                          # a recovered successor fences the session it replaced
            _need(self._marker(rows) == ("open", self._session_gen), "SESSION_SUPERSEDED")
        try:
            w = self._w.read_all()
        except wp.WitnessUnavailable:
            w = None
        code = wp.check_consistency(rows, w)
        _need(code != "BUSY", "WITNESS_BUSY")                      # another entry is mid-witness: denied, not halted
        if code and type(self._w) is recovery.RecoveryWitness:     # a hold puts the chain past the ledger: say which it is
            try:
                _need(not self._w.held(), "OPERATOR_HOLD")
            except wp.WitnessUnavailable:
                pass
        _need(code is None, code)

    def check(self, lease, now):
        """The stop check between steps of a running job. With a real witness it also asks for a hold, so that running work is
        stopped, and interrupted by the runner, without waiting for its next write."""
        code = super().check(lease, now)
        if code is None and type(self._w) is recovery.RecoveryWitness:
            try:
                if self._w.held():
                    self._latch("OPERATOR_HOLD")
                    return "OPERATOR_HOLD"
            except wp.WitnessUnavailable:
                return "WITNESS_UNAVAILABLE"                       # no independent answer: not clear to continue
        return code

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

    def _pend(self, db, kind, job, key, cents, session, *, stop=False):
        """One entry at a time until it is MARKED (not merely witnessed): its writer must still read it back as the tail, so
        another writer is refused, retryably and with nothing reserved. A stop fact (`stop`) is never refused; if it lands
        inside another write, that writer fails closed."""
        rows = self._rows(db)
        _need(stop or not any(r[7] == "PENDING_WITNESS" for r in rows), "WITNESS_BUSY")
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

    @staticmethod
    def _marker(rows):
        """(kind, generation) of the last session marker."""
        return next(((r[1], r[0]) for r in reversed(rows) if r[1] in ("bind", "open", "seal", "recover")), (None, 0))

    def start(self, provenance_attested=False, grant=None):
        """Mandatory before any claim or attempt. Returns None when admitted, else the code that denies.

        With a `RecoveryWitness` the argument is ignored and the store proves it itself (`_recover`). With any other witness that
        is not a test mock nothing is ever admitted: a local anchor and a pinned digest are restorable together with the database.
        With a test mock, `provenance_attested=True` stands in for that proof; every unresolved entry becomes AMBIGUOUS and the
        store halts (a restart never resumes or replays); a recorded halt is re-derived."""
        if type(self._w) is recovery.RecoveryWitness:
            code = self._recover()
            if code == "UNSEALED_SESSION" and grant:
                try:
                    self._w.recover(grant)                          # the service checks key, expiry and the exact head
                except (wp.WitnessRejected, wp.WitnessUnavailable):
                    return "RECOVERY_REFUSED"
                code = self._recover()
            return code
        if provenance_attested is not True or getattr(self._w, "MOCK", False) is not True:
            return "PROVENANCE_UNATTESTED"                      # not started, nothing written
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

    def _recover(self):
        """Current independent proof, or nothing. The checks write only a proven mismatch; the proof itself is the "open" entry,
        which the independent witness accepts only on its live head, read back before the store is started."""
        try:
            self._w.attest()
        except wp.WitnessUnavailable:
            return "WITNESS_NOT_ATTESTED"
        with pgstore.PgStore._tx(self) as db:                   # one writer lock: checks and the pending "open" entry
            rows = self._rows(db)
            flag = db.execute("select code from whalt").fetchone()
            if flag:
                return flag["code"]
            try:
                w = self._w.independent()
            except wp.WitnessUnavailable:
                return "WITNESS_UNAVAILABLE"                    # not evidence of anything: denied now, may be read later
            bound = [r for r in rows if r[1] == "bind" and r[3] == f"bind:{self._provenance}"]
            if not bound:
                return "WITNESS_NOT_BOUND"                      # nothing written: adoption may still be in progress
            if bound[0][7] != "DONE":
                return "ADOPTION_UNFINISHED"                    # nothing written: only `adopt` may reconcile it
            if wire.held(w):
                db.execute("insert into whalt values(1, 'OPERATOR_HOLD') on conflict do nothing")
                return "OPERATOR_HOLD"
            self.head = w[-1] if w else None                    # what a recovery authority has to name
            gen = len(rows)
            if len(w) == gen + 1 and w[-1] == (gen + 1, wire.recover_digest(gen, rows[-1][6])):
                self._pend(db, "recover", "-", f"recover:{gen}", 0, "-")        # only the service can have added this
                db.execute("update wlog set state='DONE' where gen=?", (gen + 1,))
                self._w.catch_up()
                rows = self._rows(db)
            code = wp.check_consistency(rows, w)
            unresolved = any(r[7] != "DONE" for r in rows)
            if self._marker(rows)[0] == "open" and code in (None, "BUSY"):
                # nothing written: a session that is still alive is not disturbed. A grant cannot settle an unknown outcome
                return "UNRESOLVED_AT_RESTART" if unresolved else "UNSEALED_SESSION"
            if code is None and any(r[1] == "halt" for r in rows):
                code = "DURABLE_HALT_RECORDED"
            if code is None and unresolved:
                code = "UNRESOLVED_AT_RESTART"
            if code:
                db.execute("insert into whalt values(1, %s) on conflict do nothing" % ("'" + code + "'",))
                return code
            try:
                self._w.read_all()
            except wp.WitnessUnavailable:
                return "ANCHOR_DISAGREES"                       # the local copy is behind, ahead, damaged or missing
            self._pend(db, "open", "-", f"open:{len(rows)}", 0, "-")
        tok = self._pending
        try:
            self._guarded(self._witness_it, tok, "DONE")
        except AdapterDenied as d:
            return d.code
        self._session_gen, self._started = tok.gen, True
        return None

    def adopt(self):
        """Once per database, by an operator: put this ledger's own entries on the empty independent chain, then "bind" it to the
        database's provenance. Nothing is deleted, renumbered or reset, so every reservation, cancellation and finished job
        stays. Run it again after any interruption: it continues from what the independent chain shows. It trusts the database as
        it is now: that it has not been restored before this moment has to be checked from outside."""
        _need(type(self._w) is recovery.RecoveryWitness and self._provenance, "REAL_WITNESS_NOT_ENABLED")
        with pgstore.PgStore._tx(self) as db:                   # the writer lock is held throughout
            rows = self._rows(db)
            bound = [r for r in rows if r[1] == "bind"]
            _need(not bound or bound[0][7] == "PENDING_WITNESS", "ALREADY_ADOPTED")
            if not bound:
                self._clean(db, rows)
                try:
                    self._w.attest()
                    local, have = self._w.anchored(), self._w.independent()
                    _need(wp.check_consistency(rows, local) is None, "ANCHOR_DISAGREES")
                    _need(have == local[:len(have)], "WITNESS_NOT_EMPTY")
                    for gen, digest in local[len(have):]:
                        self._w.mirror(gen, digest)
                except (wp.WitnessUnavailable, wp.WitnessRejected):
                    raise AdapterDenied("WITNESS_UNAVAILABLE") from None
                self._pend(db, "bind", "-", f"bind:{self._provenance}", 0, "-")       # committed before it is sent
        self._finish_adoption()

    def _clean(self, db, rows):
        _need(db.execute("select 1 from whalt").fetchone() is None and all(r[7] == "DONE" for r in rows), "LEDGER_NOT_CLEAN")
        _need(db.execute("select count(*) as n from cancels").fetchone()["n"] == sum(r[1] == "cancel" for r in rows),
              "LEDGER_NOT_CLEAN")

    def _finish_adoption(self):
        """The one adoption write whose outcome the database already counts on. The independent chain is read first: the entry
        is sent only if it is absent, at most once per run, as a compare-and-swap on its own generation, so it cannot land twice
        or anywhere else. The row is marked only once the chain reads back exactly equal to the ledger. Nothing is latched: an
        unfinished adoption admits nothing, and the writer lock keeps a second run waiting."""
        with pgstore.PgStore._tx(self) as db:
            rows = self._rows(db)
            last = rows[-1]
            _need(not any(r[1] == "bind" and r[7] == "DONE" for r in rows), "ALREADY_ADOPTED")     # another run finished it
            _need(last[1] == "bind" and last[3] == f"bind:{self._provenance}" and last[7] == "PENDING_WITNESS", "LEDGER_NOT_CLEAN")
            self._clean(db, rows[:-1])
            gen, digest = last[0], last[6]
            try:
                self._w.attest()
                have = self._w.independent()
                code = wp.check_consistency(rows, have)
                _need(code in (None, "BUSY"), "ADOPTION_CONFLICT")      # not this ledger's chain: nothing is sent
                if code == "BUSY":
                    try:
                        self._w.mirror(gen, digest)
                    except (wp.WitnessUnavailable, wp.WitnessRejected):
                        pass                                             # unknown: only the next read decides
                    have = self._w.independent()
                _need(wp.check_consistency(rows, have) is None, "ADOPTION_UNFINISHED")
                local = self._w.anchored()
                if local == have[:-1]:
                    self._w.note(gen, digest)
                else:
                    _need(local == have, "ANCHOR_DISAGREES")
            except (wp.WitnessUnavailable, wp.WitnessRejected):
                raise AdapterDenied("ADOPTION_UNFINISHED") from None
            db.execute("update wlog set state='DONE' where gen=? and state='PENDING_WITNESS'", (gen,))

    def seal(self):
        """Clean end of a session, so that the next start may be admitted. Refused if anything is halted, inconsistent or
        unresolved, which includes a stop that could not be witnessed."""
        _need(type(self._w) is recovery.RecoveryWitness, "REAL_WITNESS_NOT_ENABLED")
        with self._gating():
            with self._tx() as db:
                _need(db.execute("select 1 from wlog where state <> 'DONE' limit 1").fetchone() is None, "UNRESOLVED_AT_SEAL")
                self._pend(db, "seal", "-", f"seal:{len(self._rows(db))}", 0, "-")
        self._started = False
        self._guarded(self._witness_it, self._pending, "DONE")

    def halt(self, code, job="-"):
        """Operator or supervisor halt: the sticky flag and a halt row commit together, then the row is witnessed (no retry), so a
        restored database cannot erase it undetected. No un-halt exists."""
        _need(self._started and isinstance(code, str) and code.isidentifier(), "BAD_ARGUMENTS")
        with pgstore.PgStore._tx(self) as db:
            db.execute("insert into whalt values(1, %s) on conflict do nothing" % ("'OPERATOR_" + code + "'",))
            self._pend(db, "halt", job, f"halt:{code}", 0, "-", stop=True)
        try:
            self._witness_it(self._pending, "DONE")
        except AdapterDenied:
            _need(type(self._w) is not recovery.RecoveryWitness, "STOP_NOT_DURABLE")
        raise AdapterDenied("OPERATOR_" + code)

    def integrity_halt(self):
        r = self._db.execute("select code from whalt").fetchone()
        return r["code"] if r else None

    # -- admission of an external change --------------------------------------------------------------------------------

    def admit(self, lease, clock, open_, done=()):
        """The same single transaction, gated: halts and witness agreement first, then the job and the records."""
        def run():
            with self._gating():
                super(WitnessedPgStore, self).admit(lease, clock, open_, done)
        self._guarded(run)

    def _admit_rows(self, db, lease, clock, open_, done):
        super()._admit_rows(db, lease, clock, open_, done)
        for kind, key in open_:
            self.admission_check(lease, kind, key)(db)           # the witnessed admission itself, not only a consistent chain
        for kind, key, _ in done:
            w = db.execute("select state, session from wlog where kind='attempt' and key=?",
                           (f"{lease.job_id}:{kind}:{key}",)).fetchone()
            _need(w is not None and w["state"] == "DONE" and w["session"] == f"{lease.owner}:{lease.epoch}",
                  "ADMISSION_NOT_WITNESSED")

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

    # -- settlement of an admission, and witnessed safety-critical records ----------------------------------------------

    @staticmethod
    def _settle_rows(db, job, kind, key, state, outcome):
        """In the caller's transaction: close the zero-cost or paid attempt and its witness-log row with the PROVEN outcome.
        Never assumes success: a caller that cannot prove the outcome passes AMBIGUOUS."""
        akey = f"{job}:{kind}:{key}"
        if state == "DONE":
            open_ = "('STARTED','AMBIGUOUS')" if outcome in ("WRITTEN", "PUBLISHED") else "('STARTED')"   # a reconcile may prove it
            db.execute("update attempts set state='DONE', result=?, actual=0, counted=reserved where job_id=? and kind=? and akey=? "
                       f"and state in {open_} and provider='none'", ('"%s"' % outcome, job, kind, key))
            db.execute(f"update wlog set state='DONE' where kind='attempt' and key=? and state in {open_.replace('STARTED', 'EFFECT_STARTED')}", (akey,))
            return
        db.execute("update attempts set state='AMBIGUOUS' where job_id=? and kind=? and akey=? and state='STARTED' and provider='none'",
                   (job, kind, key))
        db.execute("update wlog set state=? where kind='attempt' and key=? and state='EFFECT_STARTED'", (state, akey))

    def _bind(self, box, kind, job, key, session):
        """In the caller's transaction: record a safety-critical fact (cancel, takeover, unknown settlement) as the next witnessed
        entry. If the store cannot take one (not started, halted, inconsistent, busy) the caller latches: denied until reconciled."""
        def after(db):
            if db.execute("select 1 from wlog where kind=? and key=?", (kind, key)).fetchone():
                return                                                  # already bound
            # an independent witness can also take a stop from a process with no session, so that no restore can undo it
            ok = (self._started or type(self._w) is recovery.RecoveryWitness) and not db.execute("select 1 from whalt").fetchone()
            if ok:
                try:
                    w = self._w.read_all()
                except wp.WitnessUnavailable:
                    w = None
                ok = wp.check_consistency(self._rows(db), w) is None
            if ok:
                self._pend(db, kind, job, key, 0, session, stop=True)
                box.append(self._pending)
            else:
                box.append(None)
        return after

    def _bound(self, box, code):
        """After the commit. The durable fact stays in force whatever happens here (STOP is never refused)."""
        if not box:
            return
        if box[0] is None:
            self._latch(code)
            return
        try:
            self._witness_it(box[0], "DONE")
        except AdapterDenied:
            pass                                                        # _witness_it latched: further admission is denied

    def finish_attempt(self, lease, now, kind, key, *, result, actual_cents):
        box = []
        bind = self._bind(box, "settle", lease.job_id, f"settle:{lease.job_id}:{kind}:{key}", f"{lease.owner}:{lease.epoch}")
        akey = f"{lease.job_id}:{kind}:{key}"

        def after(db):
            db.execute("update wlog set state='DONE' where kind='attempt' and key=? and state='EFFECT_STARTED'", (akey,))
            if db.execute("select 1 from attempts where job_id=? and kind=? and akey=? and uncertain=1", (lease.job_id, kind, key)).fetchone():
                bind(db)                                                # unknown or over-reserve cost: the sticky halt is witnessed
        with self._gating(after, gated=False):                          # a started effect must still be recorded
            r = super().finish_attempt(lease, now, kind, key, result=result, actual_cents=actual_cents)
        self._bound(box, "SETTLEMENT_UNWITNESSED")
        return r

    def mark_ambiguous(self, lease, now, kind, key):
        box = []
        bind = self._bind(box, "settle", lease.job_id, f"settle:{lease.job_id}:{kind}:{key}", f"{lease.owner}:{lease.epoch}")
        akey = f"{lease.job_id}:{kind}:{key}"

        def after(db):
            db.execute("update wlog set state='AMBIGUOUS' where kind='attempt' and key=? and state='EFFECT_STARTED'", (akey,))
            bind(db)
        with self._gating(after, gated=False):
            super().mark_ambiguous(lease, now, kind, key)
        self._bound(box, "SETTLEMENT_UNWITNESSED")

    def cancel(self, job_id):
        """The durable stop is written first and always. It is then bound to the witness so a restore of an older database cannot
        un-cancel the job; if that cannot be done the store latches (no further admission) but the stop stays."""
        box = []
        with self._gating(self._bind(box, "cancel", job_id, f"cancel:{job_id}", "-"), gated=False):
            super().cancel(job_id)
        self._bound(box, "CANCEL_UNWITNESSED")
        if type(self._w) is recovery.RecoveryWitness:
            r = self._db.execute("select state from wlog where kind='cancel' and key=?", (f"cancel:{job_id}",)).fetchone()
            _need(r is not None and r["state"] == "DONE", "STOP_NOT_DURABLE")      # in force here, but a restore could undo it

    def acquire(self, job_id, owner, now, contract_sha256):
        """A takeover advances the fence (a new epoch), so it is a witnessed generation too: restoring a database from before it
        would otherwise revive the previous holder. Gated, and denied if the entry cannot be witnessed."""
        box = []

        def after(db):
            db.execute("update wlog set state='AMBIGUOUS' where job=? and kind in ('attempt','start') "
                       "and state not in ('DONE','AMBIGUOUS')", (job_id,))
            epoch = db.execute("select epoch from jobs where job_id=?", (job_id,)).fetchone()["epoch"]
            self._pend(db, "acquire", job_id, f"acquire:{job_id}:{epoch}", 0, f"{owner}:{epoch}")
            box.append(self._pending)
        lease = self._guarded(self._acquire, job_id, owner, now, contract_sha256, after)
        self._guarded(self._witness_it, box[0], "DONE")
        return lease

    def _acquire(self, job_id, owner, now, contract_sha256, after):
        with self._gating(after):
            return super().acquire(job_id, owner, now, contract_sha256)

    # -- exact admission, re-verified in the final transition ---------------------------------------------------------------

    def admission_check(self, lease, kind, key):
        """Returns the verifier the final transition runs inside its own transaction: the admission is exactly the one witnessed for
        this job and lease, not settled, not ambiguous."""
        akey = f"{lease.job_id}:{kind}:{key}"

        def verify(db):
            a = db.execute("select state, epoch from attempts where job_id=? and kind=? and akey=?", (lease.job_id, kind, key)).fetchone()
            w = db.execute("select state, session from wlog where kind='attempt' and key=?", (akey,)).fetchone()
            _need(a is not None and a["state"] == "STARTED" and a["epoch"] == lease.epoch, "ADMISSION_NOT_CURRENT")
            _need(w is not None and w["state"] == "EFFECT_STARTED" and w["session"] == f"{lease.owner}:{lease.epoch}",
                  "ADMISSION_NOT_WITNESSED")
        return verify

    def settle(self, lease, now, kind, key, state, outcome):
        """Ungated, one transaction, fenced like finish_attempt: used when the ledger outcome is proven (DONE) or unknown."""
        with self._gating(gated=False):
            with self._tx() as db:
                self._tick(db, now)
                self._fence(db, lease, now, stop=False)
                self._settle_rows(db, lease.job_id, kind, key, state, outcome)


class WitnessedLedger(store.DurableLedger):
    """The broker's ledger. Each transition that starts a branch write, a PR request or a gate publication first needs a witnessed
    admission on the same store, and the FINAL transition re-verifies, in its own transaction, the witness, the halt state, the
    current lease and authorization (the base fence and checks) and that exact admission. A later outcome settles the admission with
    what the ledger actually proved; an outcome that is not proven leaves it unresolved (sticky at restart, never replayed)."""

    def _admit(self, kind, key):
        self._s.attempt(self._lease, max(self._clock.now(), 0), kind, key, provider="none", cents=0)

    def _deny_settle(self, kind, key, code):
        """The final transition was refused and rolled back, so the effect it would have authorized provably did not start."""
        if code in ("COMMIT_UNCERTAIN", "STORE_CONNECTION_LOST"):
            return                                                       # unknown: stays unresolved
        try:
            self._s.settle(self._lease, max(self._clock.now(), 0), kind, key, "DONE", "DENIED_BEFORE_EFFECT")
        except AdapterDenied:
            pass                                                         # e.g. lease lost: takeover marks it ambiguous

    def _final(self, admissions, fn, settle_after=None):
        verifies = [self._s.admission_check(self._lease, k, key) for k, key in admissions]
        try:
            with self._s._gating(after=settle_after, verify=lambda db: [v(db) for v in verifies]):
                fn()
        except AdapterDenied as d:
            for k, key in admissions:
                self._deny_settle(k, key, d.code)
            raise

    def consume(self, auth, now):
        key = ("write", f"consume:{auth['auth_id']}")
        self._admit(*key)
        self._final([key], lambda: super(WitnessedLedger, self).consume(auth, now))

    def set(self, auth_id, state, **kw):
        adm = []
        if kw.get("pr_attempted") is True:
            adm.append(("pr", f"set:{auth_id}"))
        if kw.get("gate") == "ATTEMPTED":
            adm.append(("check", f"set:{auth_id}"))
        for a in adm:
            self._admit(*a)
        if adm:
            return self._final(adm, lambda: super(WitnessedLedger, self).set(auth_id, state, **kw))
        settle = self._settlements(auth_id, state, kw)
        if not settle:
            return super().set(auth_id, state, **kw)
        job = self._lease.job_id

        def after(db):
            for kind, key, st, outcome in settle:
                self._s._settle_rows(db, job, kind, key, st, outcome)
        with self._s._gating(after=after, gated=False):                 # the proven outcome is recorded with the transition itself
            super().set(auth_id, state, **kw)

    def _settlements(self, auth_id, state, kw):
        """What the ledger transition proves. WRITTEN with a proof closes the write and PR admissions; PUBLISHED closes the check
        admission; FAILED closes the write; an ambiguous result closes nothing as done: the admissions become AMBIGUOUS."""
        out = []
        if state == "WRITTEN" and "proof_sha256" in kw:
            out += [("write", f"consume:{auth_id}", "DONE", "WRITTEN"), ("pr", f"set:{auth_id}", "DONE", "WRITTEN")]
        if kw.get("gate") == "PUBLISHED":
            out.append(("check", f"set:{auth_id}", "DONE", "PUBLISHED"))
        if state == "FAILED":
            out += [("write", f"consume:{auth_id}", "DONE", "FAILED"), ("pr", f"set:{auth_id}", "AMBIGUOUS", "FAILED")]
        if state == "AMBIGUOUS":
            out += [("write", f"consume:{auth_id}", "AMBIGUOUS", "AMBIGUOUS"), ("pr", f"set:{auth_id}", "AMBIGUOUS", "AMBIGUOUS")]
        return out
