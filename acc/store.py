"""P1E (offline): small local durable store for job claims, leases, checkpoints, single-use attempts and spend.

This is LOCAL durability only (a SQLite file, one writer transaction at a time). A GitHub Actions runner is ephemeral, so
this file does not survive a runner by itself: see "Durable anchor proposal" in acc/README.md before any live use.

Rules the store enforces atomically (each is one BEGIN IMMEDIATE transaction):
- one claim per job and per idempotency key, ever (a repeated START is denied, even after the job finished);
- an attempt record, its spend reservation and the cap checks are written together BEFORE the external action, and an
  attempt key can be recorded only once (no replay), whatever its outcome;
- spend is integer cents, capped per job, per provider and globally with a buffer; an unknown cost keeps the whole
  reservation counted (fails closed);
- a lease with an epoch fences every write, so a stale process cannot record anything after another took over;
- the clock must never go backwards across processes, and cancellation is a durable flag checked in the same transaction.
Recovery never replays: attempts and writes that were in flight when a process died become AMBIGUOUS and stay that way.
Errors are fixed codes. No network, keys or SDK.
"""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass

from . import broker
from .agent import AdapterDenied, _need

LEASE_SECONDS = 120
LOCAL_STEPS = frozenset({"verified"})       # send-journal facts that no request and no answer stand behind
TERMINAL = frozenset({"DONE", "FAILED", "CANCELLED", "NEEDS_HUMAN", "PAUSED", "EXPIRED"})
_JOB = re.compile(r"job-[0-9]{1,9}")
_SHA64 = re.compile(r"[0-9a-f]{64}")
_IDEM = re.compile(r"[A-Za-z0-9_.:-]{1,128}")

# -- what a send-journal row may hold, exactly ----------------------------------------------------------------------------
_ID = re.compile(r"[A-Za-z0-9_-]{1,80}")                                   # a provider's or workspace's identifier
_SHA40 = re.compile(r"[0-9a-f]{40}")
_EVENTS = re.compile(r"/v1/sessions/([A-Za-z0-9_-]{1,80})/events")
_PATHS = {"source": "/v1/files", "environment": "/v1/environments", "agent": "/v1/agents", "session": "/v1/sessions",
          "message": None, "interrupt": None}                              # None: the events of one session
_AFTER = {"environment": "source", "agent": "environment", "session": "agent", "verified": "session", "message": "verified"}


def _is(pattern, v):
    return type(v) is str and pattern.fullmatch(v) is not None


def _keys(v, *names):
    return type(v) is dict and set(v) == set(names)


def _scope_ok(v):
    return _keys(v, "contract", "workspace", "manifest") and _is(_SHA64, v["contract"]) \
        and _is(_ID, v["workspace"]) and _is(_SHA64, v["manifest"])


def _request_ok(step, v):
    if not (_keys(v, "method", "path", "body_sha256", "bytes") and v["method"] == "POST" and _is(_SHA64, v["body_sha256"])
            and type(v["bytes"]) is int and v["bytes"] >= 0 and type(v["path"]) is str):
        return False
    return v["path"] == _PATHS[step] if _PATHS[step] else _EVENTS.fullmatch(v["path"]) is not None


def _answer_ok(step, v):
    if step == "source":
        if not (_keys(v, "receipt", "bytes") and type(v["bytes"]) is int and v["bytes"] > 0):
            return False
        r = v["receipt"]
        return _keys(r, "base_sha", "archive_sha256", "file_id", "probe_path", "probe_sha256", "files") \
            and _is(_SHA40, r["base_sha"]) and _is(_SHA64, r["archive_sha256"]) and _is(_ID, r["file_id"]) \
            and type(r["probe_path"]) is str and 0 < len(r["probe_path"]) <= 200 and _is(_SHA64, r["probe_sha256"]) \
            and type(r["files"]) is int and r["files"] >= 1
    if step == "message":
        return v is True
    return step in ("environment", "agent", "session") and _is(_ID, v)      # a stop has no recorded answer


def _send_row(step, state, text):
    """One row's record if every field has exactly its type and its state agrees, else None."""
    try:
        got = json.loads(text)
        if not (type(got) is dict and _is(_IDEM, got.get("holder"))):
            return None
        if step == "verified":
            v = got.get("local")
            ok = state == "DONE" and _keys(got, "local", "holder") and _keys(v, "scope", "value") \
                and _scope_ok(v["scope"]) and _is(_ID, v["value"])
        else:
            done = "receipt" in got
            i = got.get("intent")
            ok = step in _PATHS and _keys(got, "intent", "holder", *(("receipt",) if done else ())) \
                and state in (("DONE",) if done else ("STARTED", "AMBIGUOUS")) \
                and _keys(i, "scope", "value", "request") and i["value"] is True and _scope_ok(i["scope"]) \
                and _request_ok(step, i["request"])
            if ok and done:
                r = got["receipt"]
                ok = _keys(r, "scope", "value") and r["scope"] == i["scope"] and _answer_ok(step, r["value"])
        return got if ok else None
    except Exception:  # noqa: BLE001  unparsable or nested beyond reading
        return None
_NAME = re.compile(r"[a-z][a-z0-9_]{0,23}")
_SCHEMA = """
create table if not exists meta(key text primary key, value text not null);
create table if not exists cancels(job_id text primary key);
create table if not exists jobs(job_id text primary key, idem_key text not null unique, state text not null,
  owner text not null, epoch integer not null, lease_until integer not null, deadline integer not null,
  budget integer not null, data text not null default '{}', report text, contract_sha256 text not null, halt text);
create table if not exists attempts(job_id text not null, kind text not null, akey text not null, state text not null,
  provider text not null, reserved integer not null, actual integer, counted integer not null, result text,
  epoch integer not null, uncertain integer not null default 0, primary key(job_id, kind, akey));
create table if not exists auths(auth_id text primary key, job_id text not null, auth text not null, hash text not null,
  state text not null, reconciles integer not null default 0, proof_sha256 text, branch_attempted integer not null default 0,
  pr_attempted integer not null default 0, gate text);
"""


def _int(v) -> bool:
    return type(v) is int and v >= 0


@dataclass(frozen=True)
class Limits:
    per_job_cents: int
    global_cents: int
    buffer_cents: int
    providers: tuple  # ((name, cap_cents), ...)

    def __post_init__(self):
        _need(all(_int(v) for v in (self.per_job_cents, self.global_cents, self.buffer_cents)), "BAD_LIMITS")
        _need(type(self.providers) is tuple and self.providers and all(
            type(p) is tuple and len(p) == 2 and type(p[0]) is str and _NAME.fullmatch(p[0]) and p[0] != "none"
            and _int(p[1]) for p in self.providers) and len({p[0] for p in self.providers}) == len(self.providers),
            "BAD_LIMITS")

    def canonical(self) -> str:
        return json.dumps([self.per_job_cents, self.global_cents, self.buffer_cents, sorted(self.providers)])


@dataclass(frozen=True)
class Lease:
    job_id: str
    owner: str
    epoch: int


class Store:
    def __init__(self, path, limits: Limits):
        self._db = sqlite3.connect(str(path), timeout=30, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("pragma journal_mode=wal")
        self._db.execute("pragma synchronous=full")
        self._db.executescript(_SCHEMA)
        self.limits = limits
        try:
            with self._tx() as db:  # limits are persistent: a restart cannot loosen them
                row = db.execute("select value from meta where key='limits'").fetchone()
                if row is None:
                    db.execute("insert into meta values('limits', ?)", (limits.canonical(),))
                else:
                    _need(row[0] == limits.canonical(), "LIMITS_CHANGED")
        except BaseException:
            self._db.close()
            raise

    def close(self):
        self._db.close()

    @contextmanager
    def _tx(self):
        self._db.execute("begin immediate")
        try:
            yield self._db
        except BaseException:
            self._db.execute("rollback")
            raise
        self._db.execute("commit")

    # -- clock, lease and stop checks (all inside the caller's transaction) --------------------------------------------

    @staticmethod
    def _tick(db, now):
        _need(type(now) is int and now >= 0, "BAD_CLOCK")
        row = db.execute("select value from meta where key='clock'").fetchone()
        hw = int(row[0]) if row else 0
        _need(now >= hw, "CLOCK_REGRESSED")  # a clock that went backwards is never trusted
        if now > hw:
            db.execute("insert or replace into meta values('clock', ?)", (str(now),))

    @staticmethod
    def _fence(db, lease, now, *, stop=True):
        r = db.execute("select * from jobs where job_id=?", (lease.job_id,)).fetchone()
        _need(r is not None and r["owner"] == lease.owner and r["epoch"] == lease.epoch, "LEASE_LOST")
        _need(r["state"] not in TERMINAL, "JOB_FINISHED")
        _need(now < r["lease_until"], "LEASE_EXPIRED")
        if stop:
            if r["halt"]:  # a sticky stop (unknown or over-reserve cost, ambiguous paid call) outlives every restart
                raise AdapterDenied(r["halt"])
            _need(db.execute("select 1 from cancels where job_id=?", (lease.job_id,)).fetchone() is None, "JOB_CANCELLED")
            _need(now < r["deadline"], "JOB_EXPIRED")
        db.execute("update jobs set lease_until=? where job_id=?", (now + LEASE_SECONDS, lease.job_id))
        return r

    # -- admission of an external change --------------------------------------------------------------------------------

    def admit(self, lease, clock, open_, done=(), send=None):
        """One transaction under the writer lock, immediately before an external change: the trusted clock is read only after
        the lock (and, on the witnessed store, the witness) has been waited for; then the lease and its fence, the halt,
        cancellation and deadline; then exactly these records. `open_` is (kind, key) of attempts STARTED in this epoch;
        `done` is (kind, key, result) of attempts finished in this epoch with exactly that result, also in the checkpoint;
        `send` is (step, intent) of the one request about to be written, whose intent must be open exactly as given."""
        def run():
            with self._tx() as db:
                self._admit_rows(db, lease, clock, open_, done, send)
        self._checked(lease.job_id, run)

    def _admit_rows(self, db, lease, clock, open_, done, send=None):
        now = clock.now()
        self._tick(db, now)
        job = self._fence(db, lease, now)

        def row(kind, key):
            return db.execute("select state, epoch, result from attempts where job_id=? and kind=? and akey=?",
                              (lease.job_id, kind, key)).fetchone()
        for kind, key in open_:
            a = row(kind, key)
            _need(a is not None and a["state"] == "STARTED" and a["epoch"] == lease.epoch, "ADMISSION_NOT_CURRENT")
        for kind, key, result in done:
            a = row(kind, key)
            _need(a is not None and a["state"] == "DONE" and a["epoch"] == lease.epoch and a["result"] is not None
                  and json.loads(a["result"]) == result and json.loads(job["data"]).get(kind) == result,
                  "SOURCE_RECEIPT_MISMATCH")
        if send is not None:
            step, body = send
            self._sends_intact(db, lease.job_id)
            a = row("send", step)
            _need(a is not None and a["state"] == "STARTED" and a["epoch"] == lease.epoch
                  and json.loads(a["result"]) == {"intent": body, "holder": lease.owner}, "JOURNAL_MISMATCH")

    # -- outbound write intents and receipts ------------------------------------------------------------------------------
    # One row per (job, step) in the existing attempts table (kind "send", free, so no schema or spend change): the intent is
    # written before the request, the receipt after the response. A row without a receipt is unknown and is never re-sent.
    # A local fact (LOCAL_STEPS) has no request and its own shape. A missing or malformed record is a sticky stop.

    def _checked(self, job_id, fn):
        try:
            return fn()
        except AdapterDenied as d:
            if d.code == "JOURNAL_MISMATCH":
                self._journal_fault(job_id)                        # after the failed transaction has rolled back
            raise

    def _journal_fault(self, job_id):
        with self._tx() as db:
            db.execute("update jobs set halt=coalesce(halt,'JOURNAL_MISMATCH') where job_id=?", (job_id,))

    def _add_send(self, lease, clock, step, state, record):
        def run():
            with self._tx() as db:
                now = clock.now()
                self._tick(db, now)
                self._fence(db, lease, now)
                self._sends_intact(db, lease.job_id)
                _need(db.execute("select 1 from attempts where job_id=? and kind='send' and akey=?",
                                 (lease.job_id, step)).fetchone() is None, "ALREADY_RECORDED")
                db.execute("insert into attempts(job_id, kind, akey, state, provider, reserved, counted, epoch, result) "
                           "values(?,'send',?,?,'none',0,0,?,?)",
                           (lease.job_id, step, state, lease.epoch, json.dumps(record, sort_keys=True)))
                self._shaped(db, lease.job_id)                 # nothing is written that could not be read back
        self._checked(lease.job_id, run)

    def send_intent(self, lease, clock, step, body) -> None:
        _need(type(step) is str and _IDEM.fullmatch(step) and step not in LOCAL_STEPS and type(body) is dict, "BAD_ATTEMPT")
        self._add_send(lease, clock, step, "STARTED", {"intent": body, "holder": lease.owner})

    def send_note(self, lease, clock, step, body) -> None:
        """A fact established here, with no request of its own. It never stands for a provider's answer."""
        _need(step in LOCAL_STEPS and type(body) is dict, "BAD_ATTEMPT")
        self._add_send(lease, clock, step, "DONE", {"local": body, "holder": lease.owner})

    def send_receipt(self, lease, clock, step, body, intent=None) -> None:
        """Associate the response with its intent: same holder, same epoch, once, and (`intent`) the one that was sent. An
        answer never creates the intent it lacks."""
        _need(type(body) is dict, "BAD_ATTEMPT")

        def run():
            with self._tx() as db:
                now = clock.now()
                self._tick(db, now)
                self._fence(db, lease, now, stop=False)
                self._sends_intact(db, lease.job_id)
                a = db.execute("select state, epoch, result from attempts where job_id=? and kind='send' and akey=?",
                               (lease.job_id, step)).fetchone()
                _need(a is not None, "JOURNAL_MISMATCH")
                got = json.loads(a["result"])
                _need(a["state"] == "STARTED" and a["epoch"] == lease.epoch and got["holder"] == lease.owner,
                      "ATTEMPT_NOT_OPEN")
                _need(intent is None or got["intent"] == intent, "JOURNAL_MISMATCH")
                db.execute("update attempts set state='DONE', actual=0, result=? where job_id=? and kind='send' and akey=?",
                           (json.dumps({**got, "receipt": body}, sort_keys=True), lease.job_id, step))
                self._shaped(db, lease.job_id)
        self._checked(lease.job_id, run)

    def send_record(self, job_id, step):
        """(intent or None, receipt or local fact or None), or None if nothing was ever written. Bad records raise."""
        def run():
            with self._tx() as db:
                return self._sends_intact(db, job_id).get(step)
        got = self._checked(job_id, run)
        return None if got is None else (got.get("intent"), got.get("receipt", got.get("local")))

    def _sends_intact(self, db, job_id):
        """{step: record} of the job's rows, checked. The witnessed store also compares them with its chain."""
        return self._shaped(db, job_id)

    def _shaped(self, db, job_id):
        """Every row exactly typed, and the rows agreeing: one scope, each step after the answered one before it, one
        session. This is consistency only: a well-formed older value, or the loss of the newest rows, passes it."""
        out = {}
        for a in db.execute("select akey, state, result from attempts where job_id=? and kind='send'", (job_id,)).fetchall():
            got = _send_row(a["akey"], a["state"], a["result"])
            _need(got is not None, "JOURNAL_MISMATCH")
            out[a["akey"]] = got
        scopes = [g["local" if "local" in g else "intent"]["scope"] for g in out.values()]
        _need(all(s == scopes[0] for s in scopes), "JOURNAL_MISMATCH")
        for step in out:
            before = _AFTER.get(step)
            _need(before is None or before in out and (before == "verified" or "receipt" in out[before]), "JOURNAL_MISMATCH")
        session = out.get("session", {}).get("receipt", {}).get("value")
        _need("verified" not in out or out["verified"]["local"]["value"] == session, "JOURNAL_MISMATCH")
        for step in ("message", "interrupt"):
            if step in out and session is not None:
                _need(_EVENTS.fullmatch(out[step]["intent"]["request"]["path"]).group(1) == session, "JOURNAL_MISMATCH")
        return out

    def send_identity(self, job_id):
        """[(scope, session id)] from whichever of the session receipt, the verified note and the message intent are well
        formed each on its own. Only for choosing what a stop may name: no cross-record check, nothing latched."""
        out = []
        with self._tx() as db:
            for a in db.execute("select akey, state, result from attempts where job_id=? and kind='send' "
                                "and akey in ('session','verified','message')", (job_id,)).fetchall():
                got = _send_row(a["akey"], a["state"], a["result"])
                if got is None or not self._chained(db, job_id, a["akey"], got):
                    continue
                if a["akey"] == "message":
                    i = got["intent"]
                    out.append((i["scope"], _EVENTS.fullmatch(i["request"]["path"]).group(1)))
                elif a["akey"] == "verified" or "receipt" in got:
                    v = got["local" if a["akey"] == "verified" else "receipt"]
                    out.append((v["scope"], v["value"]))
        return out

    def _chained(self, db, job_id, step, got):
        return True                                            # nothing to compare with outside this database

    # -- jobs ----------------------------------------------------------------------------------------------------------

    def claim(self, job_id, idem_key, owner, now, *, contract_sha256, timeout_seconds, budget_cents) -> Lease:
        _need(type(job_id) is str and _JOB.fullmatch(job_id) and type(idem_key) is str and _IDEM.fullmatch(idem_key)
              and type(owner) is str and _IDEM.fullmatch(owner), "BAD_CLAIM")
        _need(_int(timeout_seconds) and timeout_seconds >= 1 and _int(budget_cents), "BAD_CLAIM")
        _need(type(contract_sha256) is str and _SHA64.fullmatch(contract_sha256), "BAD_CLAIM")
        with self._tx() as db:
            self._tick(db, now)
            _need(db.execute("select 1 from cancels where job_id=?", (job_id,)).fetchone() is None, "JOB_CANCELLED")
            _need(db.execute("select 1 from jobs where job_id=? or idem_key=?", (job_id, idem_key)).fetchone() is None,
                  "DUPLICATE_START")
            db.execute("insert into jobs(job_id, idem_key, state, owner, epoch, lease_until, deadline, budget, contract_sha256) "
                       "values(?,?,?,?,?,?,?,?,?)", (job_id, idem_key, "RUNNING", owner, 1, now + LEASE_SECONDS,
                                                     now + timeout_seconds, min(budget_cents, self.limits.per_job_cents),
                                                     contract_sha256))
        return Lease(job_id, owner, 1)

    def acquire(self, job_id, owner, now, contract_sha256) -> Lease:
        """Take over a job whose lease has run out (a crashed or stalled process). In-flight work becomes AMBIGUOUS."""
        _need(type(owner) is str and _IDEM.fullmatch(owner), "BAD_CLAIM")
        with self._tx() as db:
            self._tick(db, now)
            r = db.execute("select * from jobs where job_id=?", (job_id,)).fetchone()
            _need(r is not None, "UNKNOWN_JOB")
            _need(r["state"] not in TERMINAL, "JOB_FINISHED")
            _need(r["contract_sha256"] == contract_sha256, "CONTRACT_MISMATCH")  # only the exact contract claimed may resume
            _need(now >= r["lease_until"], "LEASE_HELD")
            epoch = r["epoch"] + 1
            db.execute("update jobs set owner=?, epoch=?, lease_until=? where job_id=?",
                       (owner, epoch, now + LEASE_SECONDS, job_id))
            if db.execute("select 1 from attempts where job_id=? and state='STARTED' and provider!='none'", (job_id,)).fetchone():
                db.execute("update jobs set halt=coalesce(halt,'AMBIGUOUS_ATTEMPT') where job_id=?", (job_id,))
                db.execute("update attempts set uncertain=1 where job_id=? and state='STARTED' and provider!='none'", (job_id,))
            db.execute("update attempts set state='AMBIGUOUS' where job_id=? and state='STARTED'", (job_id,))
            db.execute("update auths set state='AMBIGUOUS' where job_id=? and state='WRITING'", (job_id,))
        return Lease(job_id, owner, epoch)

    def check(self, lease, now):
        """None if the job may continue, otherwise the fixed code that stops it (cancelled, expired, lease lost...)."""
        try:
            with self._tx() as db:
                self._tick(db, now)
                self._fence(db, lease, now)
        except AdapterDenied as d:
            return d.code
        return None

    def job(self, job_id):
        r = self._db.execute("select * from jobs where job_id=?", (job_id,)).fetchone()
        return None if r is None else {**dict(r), "data": json.loads(r["data"]),
                                       "report": json.loads(r["report"]) if r["report"] else None}

    def checkpoint(self, lease, now, data: dict) -> None:
        with self._tx() as db:
            self._tick(db, now)
            self._fence(db, lease, now, stop=False)
            db.execute("update jobs set data=? where job_id=?", (json.dumps(data, sort_keys=True), lease.job_id))

    def finish_job(self, lease, now, state: str, report: dict) -> None:
        _need(state in TERMINAL, "BAD_STATE")
        with self._tx() as db:
            self._tick(db, now)
            self._fence(db, lease, now, stop=False)
            db.execute("update jobs set state=?, report=? where job_id=?", (state, json.dumps(report, sort_keys=True), lease.job_id))

    def cancel(self, job_id) -> None:
        _need(type(job_id) is str and _JOB.fullmatch(job_id), "BAD_JOB_ID")
        with self._tx() as db:
            db.execute("insert or ignore into cancels values(?)", (job_id,))
            db.execute("update auths set state='CANCELLED' where job_id=? and state='ISSUED'", (job_id,))

    def is_cancelled(self, job_id) -> bool:
        return self._db.execute("select 1 from cancels where job_id=?", (job_id,)).fetchone() is not None

    # -- attempts and spend --------------------------------------------------------------------------------------------

    def attempt(self, lease, now, kind, key, *, provider, cents, stop=True) -> None:
        """Record one external attempt and reserve its cost, atomically and before the action. Never repeatable."""
        _need(type(kind) is str and _NAME.fullmatch(kind) and type(key) is str and _IDEM.fullmatch(key), "BAD_ATTEMPT")
        _need(cents is not None, "UNKNOWN_COST")  # an action whose cost cannot be bounded is not taken
        _need(_int(cents), "BAD_COST")
        _need(provider == "none" and cents == 0 or provider in dict(self.limits.providers) and cents >= 1, "BAD_COST")
        _need(stop or provider == "none", "BAD_ATTEMPT")  # only a free record (the final report) may run after a stop
        with self._tx() as db:
            self._tick(db, now)
            job = self._fence(db, lease, now, stop=stop)
            _need(db.execute("select 1 from attempts where job_id=? and kind=? and akey=?",
                             (lease.job_id, kind, key)).fetchone() is None, "ATTEMPT_EXISTS")
            if cents:
                _need(db.execute("select 1 from attempts where uncertain=1").fetchone() is None,
                      "COST_UNCERTAIN")  # combined spend is unknown while any cost is unresolved: no paid reservation, any job
                lim, buf = self.limits, self.limits.buffer_cents

                def total(where, *args):
                    return db.execute(f"select coalesce(sum(counted),0) from attempts {where}", args).fetchone()[0]
                _need(total("where job_id=?", lease.job_id) + cents + buf <= job["budget"], "BUDGET_EXHAUSTED")
                _need(total("where provider=?", provider) + cents + buf <= dict(lim.providers)[provider], "BUDGET_EXHAUSTED")
                _need(total("") + cents + buf <= lim.global_cents, "BUDGET_EXHAUSTED")
            db.execute("insert into attempts(job_id, kind, akey, state, provider, reserved, counted, epoch) "
                       "values(?,?,?,?,?,?,?,?)", (lease.job_id, kind, key, "STARTED", provider, cents, cents, lease.epoch))

    def finish_attempt(self, lease, now, kind, key, *, result, actual_cents) -> dict:
        """Close an attempt. A missing or invalid cost keeps the full reservation counted; an overrun is counted as spent."""
        unknown = type(actual_cents) is not int or actual_cents < 0
        with self._tx() as db:
            self._tick(db, now)
            self._fence(db, lease, now, stop=False)
            a = db.execute("select * from attempts where job_id=? and kind=? and akey=?", (lease.job_id, kind, key)).fetchone()
            _need(a is not None and a["state"] == "STARTED" and a["epoch"] == lease.epoch, "ATTEMPT_NOT_OPEN")
            db.execute("update attempts set state='DONE', result=?, actual=?, counted=? where job_id=? and kind=? and akey=?",
                       (json.dumps(result, sort_keys=True), None if unknown else actual_cents,
                        a["reserved"] if unknown else actual_cents, lease.job_id, kind, key))
            if unknown or actual_cents > a["reserved"]:  # the sticky stop is written in the same transaction as the cost
                db.execute("update attempts set uncertain=1 where job_id=? and kind=? and akey=?", (lease.job_id, kind, key))
                db.execute("update jobs set halt=coalesce(halt,?) where job_id=?",
                           ("COST_UNKNOWN" if unknown else "COST_OVER_RESERVE", lease.job_id))
        return {"unknown_cost": unknown, "overrun": (not unknown) and actual_cents > a["reserved"]}

    def mark_ambiguous(self, lease, now, kind, key) -> None:
        """The call failed in an unknown way: it may have happened and may have been billed. Never retried; cost stays reserved."""
        with self._tx() as db:
            self._tick(db, now)
            self._fence(db, lease, now, stop=False)
            n = db.execute("update attempts set state='AMBIGUOUS', uncertain=(provider!='none') "
                           "where job_id=? and kind=? and akey=? and state='STARTED'", (lease.job_id, kind, key)).rowcount
            if n and db.execute("select provider from attempts where job_id=? and kind=? and akey=?",
                                (lease.job_id, kind, key)).fetchone()[0] != "none":
                db.execute("update jobs set halt=coalesce(halt,'AMBIGUOUS_ATTEMPT') where job_id=?", (lease.job_id,))

    def get_attempt(self, job_id, kind, key):
        r = self._db.execute("select * from attempts where job_id=? and kind=? and akey=?", (job_id, kind, key)).fetchone()
        return None if r is None else {**dict(r), "result": json.loads(r["result"]) if r["result"] else None}

    def spend(self, job_id=None) -> dict:
        q, args = ("where job_id=?", (job_id,)) if job_id else ("", ())
        rows = self._db.execute(f"select provider, coalesce(sum(counted),0) from attempts {q} group by provider", args).fetchall()
        by = {r[0]: r[1] for r in rows if r[0] != "none"}
        return {"total_cents": sum(by.values()), "by_provider": by}


# --- the broker's ledger, durable and atomic -------------------------------------------------------------------------

class DurableLedger(broker.Ledger):
    """Same contract as broker.Ledger, kept in the store and FENCED. Every mutation runs in one transaction that checks the
    bound lease (owner and epoch), the fresh trusted clock, the stop flags (cancellation, deadline, sticky halt) for any
    transition that starts an effect, and that the state change is a legal compare-and-set. A process that lost its lease
    can therefore neither issue, consume nor mark anything. Cancellation is the store's durable flag."""

    _NEXT = {"ISSUED": {"ISSUED", "WRITING", "CANCELLED", "FAILED"}, "WRITING": {"WRITING", "AMBIGUOUS", "WRITTEN", "FAILED"},
             "AMBIGUOUS": {"AMBIGUOUS", "WRITING", "WRITTEN", "FAILED"}, "WRITTEN": {"WRITTEN"}, "FAILED": set(), "CANCELLED": set()}

    def __init__(self, store: Store):
        self._s, self._lease, self._clock = store, None, None

    def bind(self, lease: Lease, clock) -> None:
        self._lease, self._clock = lease, clock

    def _guard(self, db, *, stop):
        _need(self._lease is not None and self._clock is not None, "LEDGER_UNBOUND")
        now = self._clock.now()
        self._s._tick(db, now)
        self._s._fence(db, self._lease, now, stop=stop)
        return now

    @staticmethod
    def _entry(r):
        return None if r is None else {"auth": json.loads(r["auth"]), "hash": r["hash"], "state": r["state"],
                                       "reconciles": r["reconciles"], "proof_sha256": r["proof_sha256"],
                                       "branch_attempted": bool(r["branch_attempted"]),
                                       "pr_attempted": bool(r["pr_attempted"]), "gate": r["gate"]}

    def issue(self, auth: dict) -> None:
        with self._s._tx() as db:
            self._guard(db, stop=True)
            _need(auth["job_id"] == self._lease.job_id, "LEASE_LOST")
            live = db.execute(f"select 1 from auths where job_id=? and state in ({','.join('?' * len(broker.LIVE))})",
                              (auth["job_id"], *sorted(broker.LIVE))).fetchone()
            _need(live is None, "JOB_HAS_LIVE_AUTHORIZATION")
            _need(db.execute("select 1 from auths where auth_id=?", (auth["auth_id"],)).fetchone() is None, "AUTHORIZATION_EXISTS")
            db.execute("insert into auths(auth_id, job_id, auth, hash, state) values(?,?,?,?,'ISSUED')",
                       (auth["auth_id"], auth["job_id"], json.dumps(auth, sort_keys=True), broker._h(auth)))

    def entry(self, auth_id):
        return self._entry(self._s._db.execute("select * from auths where auth_id=?", (auth_id,)).fetchone())

    def state(self, auth_id):
        e = self.entry(auth_id)
        return e["state"] if e else None

    def live_for_job(self, job_id):
        """The most recent authorization this job has, whatever its state (used to resume after a restart)."""
        r = self._s._db.execute("select * from auths where job_id=? order by rowid desc limit 1", (job_id,)).fetchone()
        return self._entry(r)

    def set(self, auth_id, state, **kw):
        _need(set(kw) <= {"reconciles", "proof_sha256", "branch_attempted", "pr_attempted", "gate"}, "BAD_LEDGER_FIELD")
        starts_effect = kw.get("pr_attempted") is True or kw.get("gate") == "ATTEMPTED"  # recorded just before a request
        with self._s._tx() as db:
            now = self._guard(db, stop=starts_effect)
            r = db.execute("select * from auths where auth_id=?", (auth_id,)).fetchone()
            _need(r is not None and r["job_id"] == self._lease.job_id, "UNKNOWN_AUTHORIZATION")
            _need(state in self._NEXT[r["state"]], "BAD_TRANSITION")
            _need("gate" not in kw or (r["gate"], kw["gate"]) in {(None, "ATTEMPTED"), ("ATTEMPTED", "PUBLISHED"),
                                                                 ("PUBLISHED", "PUBLISHED")},
                  "BAD_TRANSITION")  # one gate claim only; PUBLISHED only after ATTEMPTED
            if kw.get("pr_attempted") is True:
                _need(not r["pr_attempted"], "ATTEMPT_EXISTS")  # one PR claim only
            if starts_effect:  # the claim itself needs a fresh, unexpired authorization
                a = json.loads(r["auth"])
                _need(type(a.get("expires_at")) is int and a.get("issued_at", 0) <= now < a["expires_at"], "AUTHORIZATION_EXPIRED")
            cols = ", ".join(f"{k}=?" for k in kw)
            db.execute(f"update auths set state=?{', ' + cols if cols else ''} where auth_id=?",
                       (state, *[int(v) if type(v) is bool else v for v in kw.values()], auth_id))

    def cancel(self, job_id: str) -> None:
        self._s.cancel(job_id)

    def is_cancelled(self, job_id) -> bool:
        return self._s.is_cancelled(job_id)

    def _verify(self, e, auth, now):
        _need(e is not None, "UNKNOWN_AUTHORIZATION")
        _need(e["hash"] == broker._h(auth), "AUTHORIZATION_MODIFIED")
        _need(not self._s.is_cancelled(auth["job_id"]), "JOB_CANCELLED")
        _need(e["state"] == "ISSUED", "AUTHORIZATION_USED")
        _need(auth["issued_at"] <= now < auth["expires_at"], "AUTHORIZATION_EXPIRED")

    def check(self, auth: dict, now: int) -> dict:
        e = self.entry(auth["auth_id"])
        self._verify(e, auth, now)
        return e

    def consume(self, auth: dict, now: int) -> None:
        with self._s._tx() as db:  # fence, check and use in one transaction: single use, and only for the current lease
            fresh = self._guard(db, stop=True)
            _need(auth["job_id"] == self._lease.job_id, "LEASE_LOST")
            r = db.execute("select * from auths where auth_id=?", (auth["auth_id"],)).fetchone()
            self._verify(self._entry(r), auth, max(now, fresh))
            db.execute("update auths set state='WRITING', branch_attempted=1 where auth_id=?", (auth["auth_id"],))
