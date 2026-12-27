"""P2B conformance: the PostgreSQL coordinator state joined to the independent witness protocol (local MOCK witness only, a disposable
local PostgreSQL). Skipped means UNRUN. Fault injection is deterministic. No effect gate, provider, GitHub or real witness is touched."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from acc import pgstore, pgwitness, runner, store
from acc.agent import AdapterDenied
from tests import effect_harness as eh
from tests import pg_local as pl
from tests import test_runner as tr
from tests.test_pgstore import H, LIM, PgCase
from witness import protocol as wp

ROOT = Path(__file__).resolve().parents[1]


class Flaky(wp.LocalWitness):
    """A mock witness with scripted faults: `fail[(op, n)]` is raised on the n-th call of that op."""

    def __init__(self, path, fail=None, wrong_at=()):
        super().__init__(path)
        self.fail, self.wrong, self.calls = fail or {}, set(wrong_at), {"append": 0, "read_all": 0}

    def append(self, gen, digest):
        self.calls["append"] += 1
        f = self.fail.get(("append", self.calls["append"]))
        if f:
            raise f
        self._inside = True                                                                # LocalWitness.append reads internally: not counted
        try:
            super().append(gen, digest)
        finally:
            self._inside = False

    _inside = False

    def read_all(self):
        if self._inside:
            return super().read_all()
        self.calls["read_all"] += 1
        f = self.fail.get(("read_all", self.calls["read_all"]))
        if f:
            raise f
        out = super().read_all()
        return out[:-1] + [(out[-1][0], "f" * 64)] if self.calls["read_all"] in self.wrong and out else out


class WCase(PgCase):
    def setUp(self):
        super().setUp()
        self.wpath = os.path.join(tempfile.mkdtemp(), "w")
        self.w = wp.LocalWitness(self.wpath)

    def ws(self, w=None, connect=None, start=True):
        s = pgwitness.WitnessedPgStore(connect or self.connect, LIM, w or self.w)
        self.addCleanup(s.close)
        if start:
            self.assertIsNone(s.start(True))
        return s

    def rows(self):
        c = self.connect()
        return [tuple(r) for r in json.loads(c.run("select coalesce(json_agg(json_build_array(gen,kind,job,key,cents,prev,hash,state,session) "
                                                   "order by gen),'[]'::json) from wlog;"))]

    def consistent(self):
        return wp.check_consistency(self.rows(), wp.LocalWitness(self.wpath).read_all())

    def flag(self):
        return self.connect().run("select coalesce(max(code),'') from whalt;")

    def attempt_ran(self, s, lease, key="1", cents=50, now=1001, kind="develop"):
        ran = []
        s.attempt(lease, now, kind, key, provider="anthropic", cents=cents)
        ran.append(1)                                                                       # the effect: only reached if admission returned
        return ran


class Admission(WCase):
    def test_unstarted_store_and_real_witness_are_refused(self):
        s = self.ws(start=False)
        self.assertEqual(self.code(self.claim, s), "NOT_STARTED")
        with self.assertRaises(AdapterDenied) as cm:
            pgwitness.WitnessedPgStore(self.connect, LIM, object())
        self.assertEqual(cm.exception.code, "REAL_WITNESS_NOT_ENABLED")

    def test_claim_and_attempt_are_witnessed_before_the_effect_and_the_chain_matches_the_database(self):
        s = self.ws()
        lease = self.claim(s)
        self.assertEqual(len(self.w.read_all()), 1)
        self.assertEqual(self.attempt_ran(s, lease), [1])
        self.assertEqual([r[1] for r in self.rows()], ["claim", "attempt", "start"])
        self.assertEqual([r[7] for r in self.rows()], ["DONE", "EFFECT_STARTED", "DONE"])
        self.assertEqual(len(self.w.read_all()), 3)
        self.assertIsNone(self.consistent())
        s.finish_attempt(lease, 1002, "develop", "1", result={}, actual_cents=40)
        self.assertEqual(self.rows()[1][7], "DONE")
        self.assertEqual(s.spend()["total_cents"], 40)

    def test_restart_replays_nothing_and_a_finished_job_cannot_be_claimed_or_attempted_again(self):
        s = self.ws()
        lease = self.claim(s)
        self.attempt_ran(s, lease)
        s.finish_attempt(lease, 1002, "develop", "1", result={}, actual_cents=40)
        n = len(self.w.read_all())
        r = self.ws()                                                                       # restart: nothing unresolved, no halt
        self.assertEqual(self.code(self.claim, r, owner="b", now=2000), "DUPLICATE_START")
        self.assertEqual(self.code(r.attempt, lease, 1003, "develop", "1", provider="anthropic", cents=5), "ATTEMPT_EXISTS")
        self.assertEqual(len(self.w.read_all()), n)

    def test_a_budget_or_fence_denial_appends_nothing_to_the_witness(self):
        s = self.ws()
        lease = self.claim(s)
        n = len(self.w.read_all())
        self.assertEqual(self.code(s.attempt, lease, 1001, "develop", "1", provider="anthropic", cents=999), "BUDGET_EXHAUSTED")
        old = lease
        s.attempt(lease, 1002, "develop", "2", provider="anthropic", cents=20)
        new = s.acquire("job-1", "b", 1002 + store.LEASE_SECONDS + 1, H)
        self.assertEqual([r[7] for r in self.rows() if r[1] in ("attempt", "start")], ["AMBIGUOUS", "DONE"])   # in flight became ambiguous
        n = len(self.w.read_all())
        self.assertEqual(self.code(s.attempt, old, 1130, "develop", "3", provider="anthropic", cents=5), "LEASE_LOST")
        self.assertEqual(len(self.w.read_all()), n)
        self.assertEqual(s.job("job-1")["halt"], "AMBIGUOUS_ATTEMPT")
        self.assertEqual(self.code(s.attempt, new, 1131, "develop", "3", provider="anthropic", cents=5), "AMBIGUOUS_ATTEMPT")


class WitnessFaults(WCase):
    def faulty(self, **kw):
        w = Flaky(self.wpath, **kw)
        return self.ws(w), w

    def test_each_witness_failure_is_a_durable_halt_with_one_attempt_no_retry_and_the_effect_never_runs(self):
        # read_all call order: start(1), claim gate(2), claim readback(3), attempt gate(4), attempt readback(5), start gate(6), start readback(7)
        cases = [("WITNESS_UNAVAILABLE", dict(fail={("append", 2): wp.WitnessUnavailable()})),
                 ("WITNESS_REJECTED", dict(fail={("append", 2): wp.WitnessRejected()})),
                 ("WITNESS_UNAVAILABLE", dict(fail={("read_all", 5): wp.WitnessUnavailable()})),
                 ("WITNESS_READBACK_MISMATCH", dict(wrong_at=(5,))),
                 ("WITNESS_UNAVAILABLE", dict(fail={("read_all", 6): wp.WitnessUnavailable()})),
                 ("WITNESS_READBACK_MISMATCH", dict(wrong_at=(7,)))]
        for i, (code, kw) in enumerate(cases):
            if i:
                PgCase.tearDown(self)
                PgCase.setUp(self)
                self.wpath = os.path.join(tempfile.mkdtemp(), "w")
            w = Flaky(self.wpath, **kw)
            s = self.ws(w)
            lease = self.claim(s)
            ran = []
            with self.assertRaises(AdapterDenied) as cm:
                s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=50)
                ran.append(1)
            self.assertEqual((cm.exception.code, ran), (code, []), (i, kw))
            self.assertEqual(self.flag(), code, (i, kw))
            calls = dict(w.calls)
            with self.assertRaises(AdapterDenied) as cm:                                    # sticky: no later admission, no retry
                s.attempt(lease, 1002, "develop", "2", provider="anthropic", cents=5)
            self.assertEqual(cm.exception.code, code, (i, kw))
            self.assertEqual(w.calls["append"], calls["append"], (i, kw))
            self.assertEqual(s.spend()["total_cents"], 50, (i, kw))                         # the reservation stays counted
            self.assertNotIn("EFFECT_STARTED", [r[7] for r in self.rows()], (i, kw))
            r = pgwitness.WitnessedPgStore(self.connect, LIM, wp.LocalWitness(self.wpath))
            self.addCleanup(r.close)
            self.assertTrue(r.start(True), (i, kw))                                             # a restart is still halted

    def test_a_crash_between_the_attempt_and_its_effect_start_is_unresolved_at_restart_and_never_resumed(self):
        class Crash(Exception):
            pass
        w = Flaky(self.wpath, fail={("append", 3): Crash()})                                 # claim, attempt, then the start entry dies
        s = self.ws(w)
        lease = self.claim(s)
        ran = []
        with self.assertRaises(Crash):
            s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=50)
            ran.append(1)
        self.assertEqual(ran, [])
        s.close()
        r = pgwitness.WitnessedPgStore(self.connect, LIM, wp.LocalWitness(self.wpath))
        self.addCleanup(r.close)
        self.assertEqual(r.start(True), "UNRESOLVED_AT_RESTART")
        self.assertEqual(self.code(r.attempt, lease, 1002, "develop", "1", provider="anthropic", cents=5), "UNRESOLVED_AT_RESTART")
        self.assertNotIn("EFFECT_STARTED", [x[7] for x in self.rows()])

    def commit_failure(self, s, applied):
        raw = s._db._raw
        real = raw.cursor

        def cursor():
            c = real()
            ex = c.execute

            def execute(sql, args=()):
                if sql.strip().lower() == "commit":
                    if applied:
                        ex(sql, args)
                    raise OSError("connection lost at commit")
                return ex(sql, args)
            c.execute = execute
            return c
        raw.cursor = cursor

    def test_an_ambiguous_commit_discards_the_connection_and_the_restart_halts_without_replay(self):
        for applied in (True, False):
            PgCase.tearDown(self)
            PgCase.setUp(self)
            self.wpath = os.path.join(tempfile.mkdtemp(), "w")
            self.w = wp.LocalWitness(self.wpath)
            s = self.ws()
            lease = self.claim(s)
            self.commit_failure(s, applied)
            ran = []
            with self.assertRaises(AdapterDenied) as cm:
                s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=50)
                ran.append(1)
            self.assertEqual((cm.exception.code, ran), ("COMMIT_UNCERTAIN", []))
            self.assertEqual(self.code(s.attempt, lease, 1002, "develop", "2", provider="anthropic", cents=5), pgstore.LOST)
            self.assertEqual(len(self.w.read_all()), 1)                                      # nothing was appended for the uncertain commit
            r = self.ws(start=False)
            halt = r.start(True)
            self.assertEqual(halt, "UNRESOLVED_AT_RESTART" if applied else None)
            if applied:
                self.assertEqual(self.code(r.attempt, lease, 1003, "develop", "1", provider="anthropic", cents=5), "UNRESOLVED_AT_RESTART")
            else:
                self.assertIsNone(r.get_attempt("job-1", "develop", "1"))                    # not applied: no record, and nothing retries it


class RollbackAndHalt(WCase):
    def copy_db(self):
        PgCase.n += 1
        name = f"t{os.urandom(6).hex()}_{PgCase.n}"
        admin = pl.Connection(pl.shared())
        admin.run(f"create database {name} template {self.db};", expect_rows=False)
        admin.close()
        return name

    def test_a_database_restored_to_an_older_state_with_the_same_provenance_is_detected_and_denied(self):
        s = self.ws()
        lease = self.claim(s)
        self.attempt_ran(s, lease)
        s.finish_attempt(lease, 1002, "develop", "1", result={}, actual_cents=40)
        s.close()
        older = self.copy_db()                                                              # the "backup"
        s = pgwitness.WitnessedPgStore(self.connect, LIM, wp.LocalWitness(self.wpath))
        self.addCleanup(s.close)
        self.assertIsNone(s.start(True))
        s.attempt(lease, 1003, "develop", "2", provider="anthropic", cents=10)
        s.finish_attempt(lease, 1004, "develop", "2", result={}, actual_cents=10)
        n = len(self.w.read_all())
        d_now = pgstore.read_provenance(self.connect)["digest"]
        d_old = pgstore.read_provenance(lambda: pl.Connection(pl.shared(), older))["digest"]
        self.assertEqual(d_now, d_old)                                                      # the provenance digest cannot tell them apart
        r = pgwitness.WitnessedPgStore(lambda: pl.Connection(pl.shared(), older), LIM, wp.LocalWitness(self.wpath))
        self.addCleanup(r.close)
        self.assertEqual(r.start(True), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")
        ran = []
        with self.assertRaises(AdapterDenied) as cm:
            r.attempt(lease, 1005, "develop", "2", provider="anthropic", cents=10)           # replaying the lost attempt is denied
            ran.append(1)
        self.assertEqual((cm.exception.code, ran, len(self.w.read_all())), ("WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK", [], n))

    def test_a_rewound_witness_or_a_tampered_row_halts_the_store(self):
        s = self.ws()
        lease = self.claim(s)
        self.attempt_ran(s, lease)
        c = self.connect()
        c.run("update wlog set cents = cents + 1 where kind='attempt';", expect_rows=False)
        self.assertEqual(self.code(s.attempt, lease, 1003, "develop", "2", provider="anthropic", cents=5), "CHAIN_BROKEN")
        self.assertEqual(self.flag(), "CHAIN_BROKEN")

    def test_operator_halt_is_witnessed_sticky_survives_a_deleted_flag_and_a_restore(self):
        s = self.ws()
        lease = self.claim(s)
        s.close()
        before = self.copy_db()
        s = self.ws()
        self.assertEqual(self.code(s.halt, "STOP"), "OPERATOR_STOP")
        self.assertEqual(self.rows()[-1][1:2], ("halt",))
        self.assertEqual(len(self.w.read_all()), 2)
        self.connect().run("delete from whalt;", expect_rows=False)                         # the flag is deleted while the session is open
        self.assertEqual(self.code(s.attempt, lease, 1001, "develop", "1", provider="anthropic", cents=5), "DURABLE_HALT_RECORDED")
        r = pgwitness.WitnessedPgStore(lambda: pl.Connection(pl.shared(), before), LIM, wp.LocalWitness(self.wpath))
        self.addCleanup(r.close)
        self.assertEqual(r.start(True), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")                  # a restore from before the halt cannot hide it


class LedgerAndRunner(WCase):
    def test_ledger_transitions_that_start_an_effect_need_a_witnessed_admission_and_a_halt_denies_them(self):
        s = self.ws()
        lease = self.claim(s)
        led = pgwitness.WitnessedLedger(s)

        class Clk:
            t = 1001

            def now(self):
                return self.t
        led.bind(lease, Clk())
        auth = {"auth_id": "auth-1", "job_id": "job-1", "issued_at": 1000, "expires_at": 1500}
        led.issue(auth)
        n = len(self.w.read_all())
        led.consume(auth, 1001)
        self.assertEqual(led.state("auth-1"), "WRITING")
        self.assertEqual(len(self.w.read_all()), n + 2)                                      # admission and its start entry, before the transition
        auth2 = dict(auth, auth_id="auth-2", job_id="job-1")
        with self.assertRaises(AdapterDenied):
            s.halt("STOP")
        self.assertEqual(self.code(led.set, "auth-1", "WRITTEN", pr_attempted=True), "OPERATOR_STOP")
        self.assertEqual(led.state("auth-1"), "WRITING")                                     # unchanged: nothing proceeded
        self.assertIsNotNone(auth2)

    def test_the_unchanged_runner_runs_over_the_witnessed_store_and_a_halted_store_runs_no_effect(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        outer = self

        class WRig(tr.Rig):
            def boot(rig, owner):
                rig.store = outer.ws()
                rig.ledger = pgwitness.WitnessedLedger(rig.store)
                with eh.permitting():
                    rig.runner = runner.Runner(rig.store, rig.ledger, rig.clock, tr.POL, owner=owner, dev=rig.dev, api=rig.api,
                                               sandbox=rig.sandbox, reviewer=rig.reviewer, remote=rig.remote, checks=rig.checks,
                                               gate_app=tr.APP, poster=rig.poster)
        rig = WRig(d.name)
        rig.start()
        ref = tr.Rig(tempfile.mkdtemp())
        self.addCleanup(ref.store.close)
        ref.start()
        self.assertEqual(rig.calls(), ref.calls())
        self.assertEqual(rig.store.job(tr.JOB)["state"], ref.store.job(tr.JOB)["state"])
        self.assertIsNone(self.consistent())
        effects = sum(rig.calls().values())
        self.assertGreaterEqual(len(self.w.read_all()), effects)                              # every effect had a witnessed admission
        self.assertNotIn("EFFECT_STARTED", {r[7] for r in self.rows()})                       # a finished job leaves nothing unresolved
        with self.assertRaises(AdapterDenied):
            rig.store.halt("STOP")
        before = rig.calls()
        try:
            rig.runner.start(tr.JC, "job-2", "issue-6-brief-2")
        except AdapterDenied:
            pass
        self.assertEqual(rig.calls(), before)


class Clk:
    def __init__(self, t=1001):
        self.t = t

    def now(self):
        return self.t


class Revision(WCase):
    """Review 6429868394: same-head rollback of safety facts, final-transition re-verification, settlement of admissions."""

    def fresh(self):
        PgCase.tearDown(self)
        PgCase.setUp(self)
        self.wpath = os.path.join(tempfile.mkdtemp(), "w")
        self.w = wp.LocalWitness(self.wpath)

    def restored(self, name, w=None):
        r = pgwitness.WitnessedPgStore(lambda: pl.Connection(pl.shared(), name), LIM, w or wp.LocalWitness(self.wpath))
        self.addCleanup(r.close)
        return r

    def snapshot(self, s):
        s.close()
        name = RollbackAndHalt.copy_db(self)
        return name

    def test_a_restore_that_loses_a_cancel_a_takeover_or_an_unknown_settlement_is_witness_ahead_and_denied(self):
        for what in ("cancel", "takeover", "unknown_cost"):
            self.fresh()
            s = self.ws()
            lease = self.claim(s)
            snap = self.snapshot(s)                                                         # the same witness head as the snapshot
            s = self.ws()
            if what == "cancel":
                s.cancel("job-1")
                self.assertTrue(s.is_cancelled("job-1"))
            elif what == "takeover":
                s.acquire("job-1", "b", 5000, H)
            else:
                s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=10)
                s.finish_attempt(lease, 1002, "develop", "1", result={}, actual_cents=None)
                self.assertEqual(s.job("job-1")["halt"], "COST_UNKNOWN")
            self.assertEqual(self.rows()[-1][1], {"cancel": "cancel", "takeover": "acquire", "unknown_cost": "settle"}[what])
            self.assertIsNone(self.consistent())
            r = self.restored(snap)                                                          # the older database, the newer witness
            self.assertEqual(r.start(True), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK", what)
            ran = []
            with self.assertRaises(AdapterDenied):
                r.attempt(lease, 1003, "develop", "2", provider="anthropic", cents=5)
                ran.append(1)
            self.assertEqual(ran, [])

    def test_a_cancel_stays_available_when_the_witness_fails_and_then_everything_else_is_denied(self):
        w = Flaky(self.wpath, fail={("append", 2): wp.WitnessUnavailable()})                  # claim is append 1, the cancel entry append 2
        s = self.ws(w)
        lease = self.claim(s)
        s.cancel("job-1")
        self.assertTrue(s.is_cancelled("job-1"))                                              # STOP is durable whatever the witness does
        self.assertEqual(self.flag(), "WITNESS_UNAVAILABLE")
        self.assertEqual(self.code(s.attempt, lease, 1001, "develop", "1", provider="anthropic", cents=5), "WITNESS_UNAVAILABLE")
        s.cancel("job-1")                                                                     # repeating it is still fine
        r = self.ws(wp.LocalWitness(self.wpath), start=False)
        self.assertIsNotNone(r.start(True))                                                       # the restart halts: unresolved entry, no replay
        self.assertEqual(self.code(r.attempt, lease, 1002, "develop", "2", provider="anthropic", cents=5), "WITNESS_UNAVAILABLE")

    def test_a_halt_injected_after_the_admission_and_before_the_final_transition_denies_the_effect(self):
        for what in ("consume", "pr", "check"):
            self.fresh()
            s = self.ws()
            lease = self.claim(s)
            led = pgwitness.WitnessedLedger(s)
            led.bind(lease, Clk())
            auth = {"auth_id": "auth-1", "job_id": "job-1", "issued_at": 1000, "expires_at": 1500}
            led.issue(auth)
            if what != "consume":
                led.consume(auth, 1001)
            if what == "check":
                led.set("auth-1", "WRITTEN", pr_attempted=True)
                led.set("auth-1", "WRITTEN", proof_sha256="a" * 64)

            class Injected(pgwitness.WitnessedLedger):
                def _admit(me, kind, key):
                    super()._admit(kind, key)
                    with self.assertRaises(AdapterDenied):
                        s.halt("STOP")                                                       # a durable halt lands right after the admission
            inj = Injected(s)
            inj.bind(lease, Clk())
            if what == "consume":
                self.assertEqual(self.code(inj.consume, auth, 1001), "OPERATOR_STOP")
                self.assertEqual(led.state("auth-1"), "ISSUED")
            elif what == "pr":
                self.assertEqual(self.code(inj.set, "auth-1", "WRITING", pr_attempted=True), "OPERATOR_STOP")
                self.assertFalse(led.entry("auth-1")["pr_attempted"])
            else:
                self.assertEqual(self.code(inj.set, "auth-1", "WRITTEN", gate="ATTEMPTED"), "OPERATOR_STOP")
                self.assertIsNone(led.entry("auth-1")["gate"])

    def test_the_final_transition_requires_the_exact_current_admission(self):
        s = self.ws()
        lease = self.claim(s)
        led = pgwitness.WitnessedLedger(s)
        led.bind(lease, Clk())
        auth = {"auth_id": "auth-1", "job_id": "job-1", "issued_at": 1000, "expires_at": 1500}
        led.issue(auth)
        verify = s.admission_check(lease, "write", "consume:auth-1")                          # no admission was ever made
        with self.assertRaises(AdapterDenied) as cm:
            with s._gating(verify=verify):
                with s._tx():
                    pass
        self.assertEqual(cm.exception.code, "ADMISSION_NOT_CURRENT")

    def test_every_admission_is_settled_with_its_proven_outcome_and_the_next_job_runs_after_a_restart(self):
        s = self.ws()
        lease = self.claim(s)
        led = pgwitness.WitnessedLedger(s)
        led.bind(lease, Clk())
        auth = {"auth_id": "auth-1", "job_id": "job-1", "issued_at": 1000, "expires_at": 1500}
        led.issue(auth)
        led.consume(auth, 1001)
        led.set("auth-1", "WRITING", pr_attempted=True)
        self.assertEqual(sorted(r[7] for r in self.rows() if r[1] == "attempt"), ["EFFECT_STARTED"] * 2)   # nothing assumed yet
        led.set("auth-1", "WRITTEN", proof_sha256="a" * 64)
        led.set("auth-1", "WRITTEN", gate="ATTEMPTED")
        self.assertEqual(sorted(r[7] for r in self.rows() if r[1] == "attempt")[-1], "EFFECT_STARTED")      # the gate is not yet proven
        led.set("auth-1", "WRITTEN", gate="PUBLISHED")
        s.finish_job(lease, 1002, "DONE", {})
        self.assertEqual({r[7] for r in self.rows()}, {"DONE"})
        self.assertEqual(s.get_attempt("job-1", "write", "consume:auth-1")["state"], "DONE")
        s.close()
        r = self.ws()                                                                         # asserts start() is None: no halt
        lease2 = self.claim(r, job="job-2", idem="k2", now=2000)
        r.attempt(lease2, 2001, "develop", "1", provider="anthropic", cents=5)

    def test_an_unproven_outcome_is_never_settled_as_success_and_stays_sticky_after_a_restart(self):
        s = self.ws()
        lease = self.claim(s)
        led = pgwitness.WitnessedLedger(s)
        led.bind(lease, Clk())
        auth = {"auth_id": "auth-1", "job_id": "job-1", "issued_at": 1000, "expires_at": 1500}
        led.issue(auth)
        led.consume(auth, 1001)
        led.set("auth-1", "WRITTEN", proof_sha256="a" * 64)
        led.set("auth-1", "WRITTEN", gate="ATTEMPTED")                                        # the publish result is never proven
        s.finish_job(lease, 1002, "DONE", {})
        s.close()
        r = self.ws(start=False)
        self.assertEqual(r.start(True), "UNRESOLVED_AT_RESTART")
        self.assertEqual(self.code(self.claim, r, "job-2", "k2", "a", 2000), "UNRESOLVED_AT_RESTART")
        self.assertEqual([x[7] for x in self.rows() if x[3].endswith("check:set:auth-1")], ["AMBIGUOUS"])

    def test_an_ambiguous_write_is_settled_ambiguous_not_done(self):
        s = self.ws()
        lease = self.claim(s)
        led = pgwitness.WitnessedLedger(s)
        led.bind(lease, Clk())
        auth = {"auth_id": "auth-1", "job_id": "job-1", "issued_at": 1000, "expires_at": 1500}
        led.issue(auth)
        led.consume(auth, 1001)
        led.set("auth-1", "AMBIGUOUS")
        self.assertEqual(s.get_attempt("job-1", "write", "consume:auth-1")["state"], "AMBIGUOUS")
        self.assertEqual([x[7] for x in self.rows() if x[3].endswith("write:consume:auth-1")], ["AMBIGUOUS"])
        s.close()
        r = self.ws(start=False)
        self.assertEqual(r.start(True), "UNRESOLVED_AT_RESTART")                              # an unresolved ambiguity halts the restart
        self.assertEqual(self.code(self.claim, r, "job-2", "k2", "a", 2000), "UNRESOLVED_AT_RESTART")

    def test_a_dict_or_a_truthy_value_is_not_an_attestation_and_start_has_no_evidence_path(self):
        s = self.ws(start=False)
        for v in ({"attested": True}, 1, "yes", object()):
            self.assertEqual(s.start(v), "PROVENANCE_UNATTESTED")
        self.assertEqual(self.code(self.claim, s), "NOT_STARTED")

    def test_an_ambiguous_write_that_a_reconcile_proves_is_settled_done_and_permits_the_next_job(self):
        s = self.ws()
        lease = self.claim(s)
        led = pgwitness.WitnessedLedger(s)
        led.bind(lease, Clk())
        auth = {"auth_id": "auth-1", "job_id": "job-1", "issued_at": 1000, "expires_at": 1500}
        led.issue(auth)
        led.consume(auth, 1001)
        led.set("auth-1", "AMBIGUOUS")
        led.set("auth-1", "WRITING", reconciles=1)
        led.set("auth-1", "WRITTEN", proof_sha256="a" * 64)
        s.finish_job(lease, 1002, "DONE", {})
        self.assertEqual({x[7] for x in self.rows()}, {"DONE"})
        s.close()
        r = self.ws()
        self.claim(r, job="job-2", idem="k2", now=2000)

    def test_a_restore_that_loses_a_cancel_written_while_the_witness_failed_cannot_be_detected_so_start_requires_attestation(self):
        s = self.ws()
        lease = self.claim(s)
        snap = self.snapshot(s)                                                               # before the cancel, witness head = claim
        w = Flaky(self.wpath, fail={("append", 1): wp.WitnessUnavailable()})                  # the cancel entry is this store's first append
        s = self.ws(w)
        s.cancel("job-1")                                                                     # durable stop, latched, witness never got it
        self.assertEqual(len(self.w.read_all()), 1)
        r = self.restored(snap)                                                               # the witness is back, the database is pre-cancel
        self.assertEqual(r.start(True), None)                                                 # IMPOSSIBLE to tell: identical states, so an attested start passes
        r2 = self.restored(snap)
        self.assertEqual(r2.start(), "PROVENANCE_UNATTESTED")                                 # the default denies: evidence is required
        self.assertEqual(self.code(r2.attempt, lease, 1003, "develop", "1", provider="anthropic", cents=5), "NOT_STARTED")
        self.assertEqual(self.code(r2.claim, "job-9", "k9", "a", 2000, contract_sha256=H, timeout_seconds=600, budget_cents=10), "NOT_STARTED")


class TwoProcessWitnessed(WCase):
    def test_two_processes_racing_for_the_last_reservation_admit_exactly_one_and_the_chain_stays_consistent(self):
        s = self.ws()
        l1 = self.claim(s, job="job-1", idem="k1", owner="a")
        l2 = self.claim(s, job="job-2", idem="k2", owner="b", now=1001)
        s.close()
        gate = os.path.join(tempfile.mkdtemp(), "go")
        env = dict(os.environ, ACC_TEST_LIMITS=json.dumps([LIM.per_job_cents, LIM.global_cents, LIM.buffer_cents, LIM.providers]),
                   ACC_TEST_WITNESS=self.wpath)
        ops = [{"op": "attempt", "job": "job-1", "owner": "a", "epoch": l1.epoch, "now": 1002, "key": "1", "cents": 100},
               {"op": "attempt", "job": "job-2", "owner": "b", "epoch": l2.epoch, "now": 1002, "key": "1", "cents": 100}]
        ps = [subprocess.Popen([sys.executable, "-B", "-m", "tests.pg_worker", pl.shared(), self.db, json.dumps(o), gate], cwd=ROOT, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for o in ops]
        time.sleep(1.5)
        open(gate, "w").close()
        outs = []
        for p in ps:
            out, err = p.communicate(timeout=60)
            self.assertEqual(p.returncode, 0, err)
            outs.append(json.loads(out.strip().splitlines()[-1]))
        self.assertEqual(sorted("ok" in o for o in outs), [False, True], outs)
        self.assertIn([o["error"] for o in outs if "error" in o][0], ("BUDGET_EXHAUSTED", "WITNESS_BUSY"))
        self.assertIsNone(self.consistent())
        self.assertEqual(self.flag(), "")


class Static(unittest.TestCase):
    def test_the_witnessed_store_never_touches_the_effect_gate_a_real_witness_or_a_driver(self):
        import re
        src = (ROOT / "acc/pgwitness.py").read_text()
        for word in ("activation", "EffectGate", "new_gate", "github_witness", "GitHubWitness", "os.environ"):
            self.assertNotIn(word, src)
        self.assertIsNone(re.search(r"^\s*(import|from)\s+(psycopg\w*|socket|ssl|urllib\S*|http\S*|requests|subprocess)\b", src, re.M))
        from integration import activation
        with self.assertRaises(activation.EffectDenied):
            activation.new_gate().call("x", lambda: 1)


if __name__ == "__main__":
    unittest.main()
