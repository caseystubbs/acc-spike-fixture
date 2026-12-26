"""Offline pre-effect witness protocol and conformance package. Stdlib only. Local mocked stores only.

Two SEPARATE local stores: a ledger (SQLite file) and an independent append-only monotonic witness (`LocalWitness`, its own
file). Every pre-effect claim, reservation and attempt gets a generation and a chained hash. Order, per effect:

  1. begin(): in one ledger transaction, verify ledger against witness, check caps and uniqueness, commit the entry as
     PENDING_WITNESS (budget counts at once). Only one PENDING entry may exist (others get BUSY).
  2. append (generation, hash) to the witness, then READ IT BACK; only then mark WITNESSED.
  3. execute(): verify EVERY token field against the ledger row, re-read the witness, then create, witness and read back a
     further generation of kind "start" bound to the token (so a restored same-generation ledger is seen as behind the
     witness), mark the entry EFFECT_STARTED (single use), and only then call the mocked effect; record DONE, or AMBIGUOUS
     plus halt if the effect raised.

Startup is ENFORCED: begin and execute refuse (NOT_STARTED) until `start()` has verified the ledger against the witness.
`start()` marks every unresolved entry AMBIGUOUS and halts, and opens a new SESSION. Tokens and entries carry the session
(it is part of the witnessed hash). Concurrent workers of ONE authorized run share the session through `worker()` (local
mock only, no real multiprocess lease); a restarted or stale process must call `start()`, which fences the old session.

Anything missing, unavailable, rolled back, ahead, mismatched, pending or unknown is a STICKY HALT; there is no un-halt here
and no reservation is ever released here (unknown cost stays counted). A restart (`recover`) turns every non-terminal entry
into AMBIGUOUS and halts; nothing is ever replayed. Results are `mock_only`: this is not a gate and authorizes nothing.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
from dataclasses import dataclass

GENESIS = "0" * 64
KINDS = ("claim", "reservation", "attempt")
TERMINAL = ("DONE", "AMBIGUOUS")
DURABLE_AUTHORITY_CODES = ("REVOKED", "HALTED", "UNTRUSTED_REVOCATION_OR_HALT")
UNPROVEN = (
    "real independent witness source (not shared failure, credentials or operator with the ledger; durable; monotonic)",
    "auditable independent bootstrap receipt source",
    "enforced current authorization and revocation (GitHub keeps a posted success check valid; expiry is not enforced)",
    "witnessing of the halt flag itself",
    "a real multi-process session lease and serialization against a real database (here: in-process worker() only)",
)


class WitnessUnavailable(Exception):
    pass


class WitnessRejected(Exception):
    pass


class Halted(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Busy(Exception):
    pass


class Denied(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Crash(Exception):
    """Simulated process death at a named point (tests only)."""


def read_ledger_rows(path):
    """The durable ledger as the consistency check expects it, opened strictly READ-ONLY (never creates or changes a file)."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    try:
        return db.execute("SELECT gen, kind, job, key, cents, prev, hash, state, session FROM entries ORDER BY gen").fetchall()
    finally:
        db.close()


def check_consistency(rows, witness_entries):
    """None if the ledger and a verified witness chain agree exactly, 'BUSY' for one trailing unwitnessed entry, else a halt code."""
    return Coordinator._consistency(rows, witness_entries)


def entry_hash(prev, gen, kind, job, key, cents, session):
    return hashlib.sha256("|".join((prev, str(gen), kind, job, key, str(cents), session)).encode()).hexdigest()


class LocalWitness:
    """Mock independent append-only monotonic witness: one file of `gen hash` lines. Appends must be exactly head+1."""
    MOCK = True   # local mock only: the one kind of witness that may run a Coordinator without an authority

    def __init__(self, path):
        self.path = path
        open(path, "ab").close()

    def read_all(self):
        try:
            with open(self.path, "rb") as f:
                data = f.read()
        except OSError:
            raise WitnessUnavailable()
        out = []
        if data and not data.endswith(b"\n"):
            raise WitnessUnavailable()
        for ln in data.decode("ascii", "replace").splitlines():
            parts = ln.split(" ")
            if len(parts) != 2 or not parts[0].isdigit():
                raise WitnessUnavailable()
            out.append((int(parts[0]), parts[1]))
        return out

    def append(self, gen, digest):
        have = self.read_all()
        if gen != len(have) + 1 or (have and gen <= have[-1][0]):
            raise WitnessRejected()
        with open(self.path, "ab") as f:
            f.write(f"{gen} {digest}\n".encode())
            f.flush()


@dataclass(frozen=True)
class Limits:
    per_job_cents: int
    global_cents: int


@dataclass(frozen=True)
class Token:
    gen: int
    digest: str
    kind: str
    job: str
    key: str
    cents: int
    session: str


@dataclass(frozen=True)
class ExecResult:
    gen: int
    digest: str
    value: object
    mock_only: bool = True  # never a gate decision, never an authorization


class Coordinator:
    def __init__(self, ledger_path, witness, limits, crash_at=None, _session=None, authority=None):
        """`authority(job)` is None (mock use only; no authorization is enforced) or a callable returning None when the
        authorization is CURRENT right now, else a code. It is called live before any reservation and again immediately
        before the effect starts; a code (or any error) denies, and at the effect boundary it is a sticky halt."""
        self.authority = authority
        if authority is not None and not callable(authority):
            raise Denied("AUTHORITY_NOT_CALLABLE")
        if authority is None and getattr(witness, "MOCK", False) is not True:
            raise Denied("AUTHORITY_REQUIRED")         # a real witness never runs without a live authority check
        self.path, self.witness, self.limits, self.crash_at = ledger_path, witness, limits, crash_at
        self._session = _session  # None until start() verifies; a worker() inherits its run's session
        self.db = sqlite3.connect(ledger_path, timeout=10, isolation_level=None)
        self.db.executescript(
            "PRAGMA journal_mode=DELETE;"
            "CREATE TABLE IF NOT EXISTS entries(gen INTEGER PRIMARY KEY, kind TEXT NOT NULL, job TEXT NOT NULL,"
            " key TEXT NOT NULL, cents INTEGER NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL, state TEXT NOT NULL,"
            " session TEXT NOT NULL, UNIQUE(kind, key));"
            "CREATE UNIQUE INDEX IF NOT EXISTS one_claim_per_job ON entries(job) WHERE kind='claim';"
            "CREATE TABLE IF NOT EXISTS halt(id INTEGER PRIMARY KEY CHECK(id=1), code TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS meta(id INTEGER PRIMARY KEY CHECK(id=1), session TEXT NOT NULL);")

    # -- helpers ---------------------------------------------------------------------------------------------------
    def _authority_code(self, job):
        if self.authority is None:
            return None if getattr(self.witness, "MOCK", False) is True else "REQUIRED"   # defence in depth if state was changed
        try:
            code = self.authority(job)
        except Exception:  # noqa: BLE001  (an unreadable or failing authority is a denial, never a pass)
            return "UNAVAILABLE"
        return None if code is None else (code if isinstance(code, str) and code.isidentifier() else "INVALID")

    def _crash(self, point):
        if self.crash_at == point:
            raise Crash(point)

    def _halted(self):
        r = self.db.execute("SELECT code FROM halt").fetchone()
        return r[0] if r else None

    def _set_halt(self, code):
        self.db.execute("INSERT OR IGNORE INTO halt(id, code) VALUES (1, ?)", (code,))

    def _rows(self):
        return self.db.execute(
            "SELECT gen, kind, job, key, cents, prev, hash, state, session FROM entries ORDER BY gen").fetchall()

    def _witness(self):
        try:
            return self.witness.read_all()
        except WitnessUnavailable:
            return None

    @staticmethod
    def _consistency(rows, w):
        """None if consistent, 'BUSY' if exactly one trailing PENDING_WITNESS entry is unwitnessed, else a halt code."""
        if w is None:
            return "WITNESS_UNAVAILABLE"
        prev = GENESIS
        for i, (gen, kind, job, key, cents, p, h, _state, sess) in enumerate(rows):
            if gen != i + 1 or p != prev or h != entry_hash(prev, gen, kind, job, key, cents, sess):
                return "CHAIN_BROKEN"
            prev = h
        if len(w) > len(rows):
            return "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK"
        for i, (wg, wh) in enumerate(w):
            if wg != i + 1 or wh != rows[i][6]:
                return "WITNESS_MISMATCH"
        extra = rows[len(w):]
        if not extra:
            return None
        if len(extra) == 1 and extra[0][7] == "PENDING_WITNESS":
            return "BUSY"
        return "LEDGER_UNWITNESSED"

    def _check(self, rows):
        code = self._consistency(rows, self._witness())
        if code and code != "BUSY":
            self._set_halt(code)
        return code

    def _abort(self):
        if self.db.in_transaction:
            self.db.execute("ROLLBACK")

    def _halt_now(self, code):
        self.db.execute("BEGIN IMMEDIATE")
        self._set_halt(code)
        self.db.execute("COMMIT")
        raise Halted(code)

    def _gate(self, allow_halted=False):
        """Inside a write transaction: enforced startup, session fence, sticky halt, ledger-versus-witness check.
        `allow_halted` is only for recording a halt itself as a witnessed entry; it never lets any other work proceed."""
        if self._session is None:
            raise Halted("NOT_STARTED")
        r = self.db.execute("SELECT session FROM meta").fetchone()
        if self._halted() and not allow_halted:
            raise Halted(self._halted())
        if r is None or r[0] != self._session:
            self._set_halt("STALE_SESSION")
            self.db.execute("COMMIT")
            raise Halted("STALE_SESSION")
        rows = self._rows()
        if not allow_halted and any(r[1] == "halt" for r in rows):
            self._set_halt("DURABLE_HALT_RECORDED")            # a halt row in ANY state denies every normal transaction, even
            self.db.execute("COMMIT")                          # with the local flag deleted while this session is open
            raise Halted("DURABLE_HALT_RECORDED")
        code = self._check(rows)
        if code and code != "BUSY":
            self.db.execute("COMMIT")
            raise Halted(code)
        return rows, code

    # -- protocol --------------------------------------------------------------------------------------------------
    def start(self):
        """Mandatory before any begin or execute. Unresolved entries become AMBIGUOUS and halt; opens a new session."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            rows = self._rows()
            code = self._check(rows)
            unresolved = [r for r in rows if r[7] not in TERMINAL]
            if any(r[1] == "halt" for r in rows):
                self._set_halt("DURABLE_HALT_RECORDED")            # a recorded halt survives a cleared flag; nothing resumes
            if code == "BUSY" or unresolved:
                self._set_halt(code if code and code != "BUSY" else "UNRESOLVED_AT_RESTART")
            self.db.execute("UPDATE entries SET state='AMBIGUOUS' WHERE state NOT IN ('DONE','AMBIGUOUS')")
            self._session = os.urandom(16).hex()
            self.db.execute("INSERT OR REPLACE INTO meta(id, session) VALUES (1, ?)", (self._session,))
            self.db.execute("COMMIT")
        except BaseException:
            self._abort()
            self._session = None
            raise
        return self._halted()

    def worker(self):
        """A further connection for another worker of THIS authorized run (local mock; not a real lease)."""
        if self._session is None:
            raise Halted("NOT_STARTED")
        return Coordinator(self.path, self.witness, self.limits, self.crash_at, _session=self._session, authority=self.authority)

    def _create(self, kind, job, key, cents, allow_halted=False):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            rows, code = self._gate(allow_halted)
            # one entry at a time until it is MARKED: once the witness holds it the chain already agrees, but its writer still
            # has to read back its own entry as the tail, so nothing may be appended behind it
            if code == "BUSY" or any(r[7] == "PENDING_WITNESS" for r in rows):
                raise Busy()
            if self.db.execute("SELECT 1 FROM entries WHERE kind=? AND key=?", (kind, key)).fetchone():
                raise Denied("DUPLICATE_KEY")
            if kind == "claim" and self.db.execute("SELECT 1 FROM entries WHERE kind='claim' AND job=?", (job,)).fetchone():
                raise Denied("DUPLICATE_JOB_CLAIM")
            job_total = self.db.execute("SELECT COALESCE(SUM(cents),0) FROM entries WHERE job=?", (job,)).fetchone()[0]
            all_total = self.db.execute("SELECT COALESCE(SUM(cents),0) FROM entries").fetchone()[0]
            if kind != "halt" and (job_total + cents > self.limits.per_job_cents or all_total + cents > self.limits.global_cents):
                raise Denied("BUDGET")
            gen = len(rows) + 1
            prev = rows[-1][6] if rows else GENESIS
            digest = entry_hash(prev, gen, kind, job, key, cents, self._session)
            self.db.execute("INSERT INTO entries VALUES (?,?,?,?,?,?,?, 'PENDING_WITNESS', ?)",
                            (gen, kind, job, key, cents, prev, digest, self._session))
            self.db.execute("COMMIT")
        except BaseException:
            self._abort()
            raise
        return Token(gen, digest, kind, job, key, cents, self._session)

    def _witness_and_mark(self, token, final_state, crash_prefix):
        self._crash(crash_prefix + "ledger_commit")
        try:
            self.witness.append(token.gen, token.digest)
            self._crash(crash_prefix + "witness_append")
            back = self.witness.read_all()
        except (WitnessUnavailable, WitnessRejected) as e:
            self._halt_now("WITNESS_UNAVAILABLE" if isinstance(e, WitnessUnavailable) else "WITNESS_REJECTED")
        if not back or back[-1] != (token.gen, token.digest) or len(back) != token.gen:
            self._halt_now("WITNESS_READBACK_MISMATCH")
        self._crash(crash_prefix + "readback_before_mark")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            moved = self.db.execute("UPDATE entries SET state=? WHERE gen=? AND state='PENDING_WITNESS'",
                                    (final_state, token.gen)).rowcount
            self.db.execute("COMMIT")
        except BaseException:
            self._abort()
            raise
        if moved != 1:  # the entry was fenced or changed while the witness was being written
            raise Halted("MARK_FAILED")

    def _latch_halt(self, code, job):
        """Inside an OPEN write transaction: set the sticky flag and append the halt ledger row together, so no other worker can
        progress between them. Returns the token to witness after the caller commits (None if that halt is already recorded)."""
        self._set_halt(code)
        key = f"halt:{code}"
        if self.db.execute("SELECT 1 FROM entries WHERE kind='halt' AND key=?", (key,)).fetchone():
            return None
        rows = self._rows()
        gen = len(rows) + 1
        prev = rows[-1][6] if rows else GENESIS
        digest = entry_hash(prev, gen, "halt", job, key, 0, self._session)
        self.db.execute("INSERT INTO entries VALUES (?,?,?,?,?,?,?, 'PENDING_WITNESS', ?)",
                        (gen, "halt", job, key, 0, prev, digest, self._session))
        return Token(gen, digest, "halt", job, key, 0, self._session)

    def _witness_halt(self, token):
        """After the latch is committed. No retry: a witness failure leaves the (already latched) halt pending, which start() reads
        as halted and ambiguous."""
        if token is None:
            return
        try:
            self._witness_and_mark(token, "DONE", "after_halt_")
        except (Halted, Denied, Busy, sqlite3.Error):
            pass

    def _durable_halt(self, code, job="-"):
        """Latch the sticky flag and a halt ledger row in ONE transaction, then witness it. A deleted comment, a cleared flag or a
        rebuilt ledger cannot undo it; there is no un-halt and no replay."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            token = self._latch_halt(code, job)
            self.db.execute("COMMIT")
        except BaseException:
            self._abort()
            raise
        self._witness_halt(token)

    def halt(self, code, job="-"):
        """Operator or supervisor halt, durably recorded. There is deliberately no method that clears a halt."""
        if not isinstance(code, str) or not code.isidentifier() or not isinstance(job, str) or not job or "|" in job:
            raise Denied("BAD_ARGUMENTS")
        if self._session is None:
            raise Halted("NOT_STARTED")
        self._durable_halt("OPERATOR_" + code, job)
        raise Halted("OPERATOR_" + code)

    def begin(self, kind, job, key, cents=0):
        if kind not in KINDS or not (isinstance(cents, int) and not isinstance(cents, bool) and cents >= 0):
            raise Denied("BAD_ARGUMENTS")
        if not job or not key or "|" in job or "|" in key or key.startswith("start:"):
            raise Denied("BAD_ARGUMENTS")
        if self._session is None:
            raise Halted("NOT_STARTED")
        if self._halted():
            raise Halted(self._halted())                       # a sticky halt wins over any authority answer
        code = self._authority_code(job)
        if code:
            if code in DURABLE_AUTHORITY_CODES:
                self._durable_halt("AUTHORITY_" + code, job)      # a revoke or halt seen once stays seen, even if the comment is deleted
            raise Denied("AUTHORITY_" + code)
        token = self._create(kind, job, key, cents)
        self._witness_and_mark(token, "WITNESSED", "after_")
        self._crash("after_witnessed_before_effect_start")
        return token

    def execute(self, token, effect):
        if not isinstance(token, Token):
            raise Denied("BAD_TOKEN")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            rows, _ = self._gate()
            row = next((r for r in rows if r[0] == token.gen), None)
            fields = (token.gen, token.kind, token.job, token.key, token.cents, token.digest, token.session)
            if (row is None or fields != (row[0], row[1], row[2], row[3], row[4], row[6], row[8])
                    or token.session != self._session or row[1] not in KINDS):
                self._set_halt("TOKEN_MISMATCH")
                self.db.execute("COMMIT")
                raise Halted("TOKEN_MISMATCH")
            if row[7] != "WITNESSED":
                raise Denied("NOT_WITNESSED_OR_ALREADY_STARTED")
            w = self._witness()
            if w is None or len(w) < token.gen or w[token.gen - 1] != (token.gen, token.digest):
                self._set_halt("WITNESS_READBACK_MISMATCH")
                self.db.execute("COMMIT")
                raise Halted("WITNESS_READBACK_MISMATCH")
            self.db.execute("ROLLBACK")
        except BaseException:
            self._abort()
            raise
        # The effect start is itself a witnessed generation, written and read back BEFORE the effect.
        start = self._create("start", token.job, f"start:{token.gen}", 0)
        self._witness_and_mark(start, "DONE", "after_start_")
        self._crash("after_start_marked_before_transition")
        # Final transition: revalidate everything again inside one write transaction, after the witness append and readback.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            rows, _ = self._gate()  # enforced startup, current session, sticky halt, ledger-versus-witness consistency
            trow = next((r for r in rows if r[0] == token.gen), None)
            srow = next((r for r in rows if r[0] == start.gen), None)
            if (trow is None or srow is None
                    or (trow[0], trow[1], trow[2], trow[3], trow[4], trow[6], trow[8])
                    != (token.gen, token.kind, token.job, token.key, token.cents, token.digest, token.session)
                    or trow[7] != "WITNESSED" or token.session != self._session
                    or (srow[1], srow[3], srow[6], srow[7], srow[8])
                    != ("start", f"start:{token.gen}", start.digest, "DONE", self._session)):
                self._set_halt("TOKEN_OR_START_RECORD_MISMATCH")
                self.db.execute("COMMIT")
                raise Halted("TOKEN_OR_START_RECORD_MISMATCH")
            code = self._authority_code(token.job)         # live, immediately before the effect can start
            if code:
                htoken = self._latch_halt("AUTHORITY_" + code, token.job)    # flag and halt row latched BEFORE the lock is released
                self.db.execute("COMMIT")
                self._witness_halt(htoken)
                raise Halted("AUTHORITY_" + code)
            moved = self.db.execute("UPDATE entries SET state='EFFECT_STARTED' WHERE gen=? AND state='WITNESSED'",
                                    (token.gen,)).rowcount
            if moved != 1:
                self._set_halt("TOKEN_OR_START_RECORD_MISMATCH")
                self.db.execute("COMMIT")
                raise Halted("TOKEN_OR_START_RECORD_MISMATCH")
            self.db.execute("COMMIT")
        except BaseException:
            self._abort()
            raise
        self._crash("after_effect_start_before_effect")
        try:
            value = effect()
        except Crash:
            raise
        except BaseException:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("UPDATE entries SET state='AMBIGUOUS' WHERE gen=?", (token.gen,))
            self._set_halt("EFFECT_OUTCOME_UNKNOWN")
            self.db.execute("COMMIT")
            raise Halted("EFFECT_OUTCOME_UNKNOWN")
        self._crash("after_effect_before_done")
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("UPDATE entries SET state='DONE' WHERE gen=? AND state='EFFECT_STARTED'", (token.gen,))
        self.db.execute("COMMIT")
        self._crash("after_done")
        return ExecResult(token.gen, token.digest, value)

    def totals(self):
        return self.db.execute("SELECT COALESCE(SUM(cents),0) FROM entries").fetchone()[0]

    def close(self):
        self.db.close()
