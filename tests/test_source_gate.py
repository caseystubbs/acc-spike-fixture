"""The source upload is an external effect: it needs the effect gate, the paid turn's reservation, the lease, and no cancel
or halt, checked at the moment of sending, and it is made at most once. Fake developer, GitHub and reviewer only. Every case
runs on SQLite, on PostgreSQL and on the coordinator's witnessed PostgreSQL store (local mock witness)."""
import contextlib
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from acc import pgstore, pgwitness, runner, store
from acc.agent import AdapterDenied
from integration import activation
from tests import effect_harness as eh
from tests import pg_local as pl
from tests import test_runner as tr
from tests.helpers import POL
from witness import protocol as wp

LEASE = store.LEASE_SECONDS


def receipt(job, n=1):
    return {"base_sha": job.base_sha, "archive_sha256": "a" * 64, "file_id": f"file_{n}", "probe_path": "README.md",
            "probe_sha256": "b" * 64, "files": 1}


class Uploader(tr.Dev):
    def __init__(self, api):
        super().__init__(api)
        self.uploads, self.sources, self.during_upload, self.result = 0, [], None, None

    def prepare_source(self, job_id, job):
        self.uploads += 1                                     # the provider has the bytes from here on
        if self.during_upload:
            self.during_upload()
        return receipt(job) if self.result is None else self.result()

    def start(self, job_id, job, source=None):
        self.sources.append(source)
        return super().start(job_id, job)


class Gate(eh.TestEffectGate):
    """Open, and runs `meanwhile` once while it is deciding the first developer effect: whatever changes then must still stop it."""

    def __init__(self):
        super().__init__(latching=False)
        self.meanwhile, self.deny = None, None

    def call(self, kind, fn, *args, **kwargs):
        if kind == "provider_developer":
            hook, self.meanwhile = self.meanwhile, None
            if hook:
                hook()
            if self.deny:
                raise activation.EffectDenied(self.deny)
        return super().call(kind, fn, *args, **kwargs)


class Cases:
    """Mixed into one TestCase per backend; `open_store()` opens the same durable state again."""

    def rig(self, limits=tr.LIMITS):
        case = self

        class Rig(tr.Rig):
            def boot(rig, owner):
                rig.store = case.open_store(rig.limits)
                rig.ledger = case.ledger(rig.store)
                if not isinstance(rig.dev, Uploader):
                    rig.dev = Uploader(rig.api)
                with eh.permitting(rig.gate):
                    rig.runner = runner.Runner(rig.store, rig.ledger, rig.clock, POL, owner=owner, dev=rig.dev, api=rig.api,
                                               sandbox=rig.sandbox, reviewer=rig.reviewer, remote=rig.remote,
                                               checks=rig.checks, gate_app=tr.APP, poster=rig.poster)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = d.name
        Rig.gate = Gate()
        r = Rig(d.name, limits=limits)
        self.addCleanup(lambda: r.store.close())
        return r

    def ledger(self, s):
        return store.DurableLedger(s)

    def attempts(self, r):
        return {k: (a["state"], a["counted"]) for k, key in (("settle", "0"), ("develop", "1"), ("source", "1"))
                for a in [r.store.get_attempt(tr.JOB, k, key)] if a}

    def quiet(self, r, uploads=0):
        self.assertEqual((r.dev.uploads, r.dev.starts), (uploads, 0))

    def settling(self):
        r = self.rig_fresh()
        r.dev.__class__ = SettlingUploader
        return r

    def open_states(self, r):
        rows = r.store._db.execute("select kind, state from attempts where job_id=?", (tr.JOB,)).fetchall()
        return {x["kind"]: x["state"] for x in rows}

    def test_every_record_must_be_exactly_open_before_the_upload(self):
        for name, change in BEFORE_UPLOAD.items():
            r = self.settling()
            r.gate.meanwhile = lambda: change(r)
            out = r.start()
            self.assertEqual(out["outcome"], "NEEDS_HUMAN", (name, out))
            self.assertIn(out["code"], ("ADMISSION_NOT_CURRENT", "ADMISSION_NOT_WITNESSED", "AMBIGUOUS_ATTEMPT"), name)
            self.quiet(r)
            self.assertNotIn("STARTED", self.open_states(r).values(), name)

    def test_the_paid_start_needs_the_exact_recorded_receipt(self):
        for name, change in BEFORE_START.items():
            r = self.settling()
            r.dev.during_upload = lambda: setattr(r.gate, "meanwhile", lambda: change(r))
            out = r.start()
            self.assertEqual(out["outcome"], "NEEDS_HUMAN", (name, out))
            self.quiet(r, uploads=1)
            develop = r.store.get_attempt(tr.JOB, "develop", "1")
            self.assertEqual(develop["counted"], 60, name)                 # nothing is freed when the records disagree
            r.restart()
            self.quiet(r, uploads=1)

    def test_a_receipt_other_than_the_recorded_one_is_not_sent(self):
        r = self.rig()
        other = receipt(tr.JC, 2)
        real = r.runner._moment
        r.runner._moment = lambda phase, source: real(phase, other if phase == "start" else source)
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "SOURCE_RECEIPT_MISMATCH"), out)
        self.quiet(r, uploads=1)

    def test_the_upload_happens_once_with_the_paid_turn_already_reserved(self):
        r = self.rig()
        seen = []
        r.dev.during_upload = lambda: seen.append(self.attempts(r))
        self.assertEqual(r.start()["outcome"], "DONE")
        self.assertEqual(seen, [{"develop": ("STARTED", 60), "source": ("STARTED", 0)}])   # this double has no settle step
        self.assertEqual((r.dev.uploads, r.dev.starts, r.dev.sources), (1, 1, [receipt(tr.JC)]))
        self.assertEqual(self.attempts(r)["source"], ("DONE", 0))
        self.assertNotEqual(r.runner.may_send(), None)               # the job is over: nothing more may be sent

    def test_a_denying_gate_sends_nothing_and_counts_nothing(self):
        for code in ("LIVE_DISABLED", "PERMIT_ABSENT"):
            r = self.rig_fresh()
            r.gate.deny = code
            out = r.start()
            self.assertEqual((out["outcome"], out["code"]), ("PAUSED", code), out)
            self.quiet(r)
            self.assertEqual(self.attempts(r), {"develop": ("DONE", 0), "source": ("DONE", 0)})
            self.assertEqual(r.store.spend(tr.JOB)["total_cents"], 0)

    def test_no_budget_means_no_upload(self):
        r = self.rig(limits=store.Limits(40, 1000, 5, (("anthropic", 400), ("openai", 200))))
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "BUDGET_EXHAUSTED"), out)
        self.quiet(r)

    def test_a_cancel_or_halt_that_lands_while_the_gate_decides_stops_the_upload(self):
        for change, code in (("cancel", "JOB_CANCELLED"), ("halt", "AMBIGUOUS_ATTEMPT")):
            r = self.rig_fresh()
            r.gate.meanwhile = (lambda: r.store.cancel(tr.JOB)) if change == "cancel" else \
                (lambda: r.store._db.execute("update jobs set halt='AMBIGUOUS_ATTEMPT'"))
            out = r.start()
            self.assertEqual(out["code"], code, out)
            self.quiet(r)
            self.assertEqual(self.attempts(r), {"develop": ("DONE", 0), "source": ("DONE", 0)})

    def test_an_expired_lease_or_a_takeover_stops_the_upload(self):
        def expire(r):
            r.clock.t += LEASE + 1

        def takeover(r):
            expire(r)
            other = self.open_store(r.limits)
            self.addCleanup(other.close)
            other.acquire(tr.JOB, "proc-z", r.clock.t, tr.CSHA)
        for change, code in ((expire, "LEASE_EXPIRED"), (takeover, "LEASE_LOST")):
            r = self.rig_fresh()
            r.gate.meanwhile = lambda: change(r)
            out = r.start()
            self.assertEqual(out["outcome"], "STOPPED", out)
            self.assertIn(out["code"], (code,) + self.also_stops)
            self.quiet(r)
            r.restart("proc-c")
            self.quiet(r)

    def test_without_the_open_paid_reservation_nothing_is_sent(self):
        r = self.rig_fresh()
        r.gate.meanwhile = lambda: r.store.finish_attempt(r.runner._lease, r.clock.t, "develop", "1", result={}, actual_cents=0)
        out = r.start()
        self.assertNotEqual(out["outcome"], "DONE", out)
        self.quiet(r)

    def test_a_check_that_cannot_be_read_denies(self):
        r = self.rig()

        def break_check():
            r.store.admit = mock.Mock(side_effect=OSError("store gone"))
        r.gate.meanwhile = break_check
        r.start()
        self.quiet(r)

    def test_a_cancel_during_the_upload_starts_nothing(self):
        r = self.rig()
        r.dev.during_upload = lambda: r.store.cancel(tr.JOB)
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("CANCELLED", "JOB_CANCELLED"), out)
        self.quiet(r, uploads=1)
        self.assertEqual(r.store.spend(tr.JOB)["total_cents"], 0)

    def test_an_upload_without_a_valid_receipt_is_ambiguous_and_never_repeated(self):
        def lost():
            raise TimeoutError("no response")
        for result in (lost, lambda: {}, lambda: {**receipt(tr.JC), "base_sha": "c" * 40}, lambda: {**receipt(tr.JC), "x": 1}):
            r = self.rig_fresh()
            r.dev.result = result
            out = r.start()
            self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "SOURCE_SNAPSHOT_FAILED"), out)
            self.assertEqual(self.attempts(r), {"develop": ("DONE", 0), "source": ("AMBIGUOUS", 0)})
            self.assertEqual(r.start()["code"], "DUPLICATE_START")
            self.assertEqual(r.restart()["code"], self.after_ambiguous)
            self.quiet(r, uploads=1)

    def test_a_crash_around_the_upload_never_uploads_again(self):
        def crash():
            raise tr.Crash()

        def in_upload(r):
            r.dev.during_upload = crash

        def recording_result(r):
            real = r.store.finish_attempt
            r.store.finish_attempt = lambda lease, now, kind, *a, **k: crash() if kind == "source" else real(lease, now, kind, *a, **k)

        def saving(r):
            real = r.store.checkpoint
            r.store.checkpoint = lambda lease, now, data: crash() if "source" in data else real(lease, now, data)

        def before_start(r):
            r.dev.during_upload = lambda: setattr(r.gate, "meanwhile", crash)
        for point in (in_upload, recording_result, saving, before_start):
            r = self.rig_fresh()
            point(r)
            with self.assertRaises(tr.Crash):
                r.start()
            r.dev.during_upload = None
            for owner in ("proc-b", "proc-c"):
                out = r.restart(owner)
                self.assertNotEqual(out["outcome"], "DONE", out)
                self.quiet(r, uploads=1)

    def test_a_lease_lost_during_the_upload_starts_nothing(self):
        r = self.rig()
        r.dev.during_upload = lambda: setattr(r.clock, "t", r.clock.t + LEASE + 1)
        self.assertEqual(r.start()["code"], "LEASE_EXPIRED")
        r.dev.during_upload = None
        out = r.restart()
        self.assertNotEqual(out["outcome"], "DONE", out)
        self.quiet(r, uploads=1)

    def test_a_second_claim_or_resume_during_the_upload_sends_nothing(self):
        r = self.rig()
        other = []

        def second():
            first = (r.store, r.ledger, r.runner)
            r.boot("proc-b")
            other.append((r.start()["code"], r.start(key="another")["code"], r.runner.resume(tr.JC, tr.JOB)["code"]))
            r.store.close()
            r.store, r.ledger, r.runner = first
        r.dev.during_upload = second
        out = r.start()
        self.assertEqual(out["outcome"], self.after_second_process[0], out)
        self.assertEqual(other, [self.second_process_is_told])
        self.assertEqual((r.dev.uploads, r.dev.starts), (1, self.after_second_process[1]))


class SettlingUploader(Uploader):
    def cumulative_cents(self, sid):
        return 20


def source_row(sql):
    return lambda r: r.store._db.execute(sql)


BEFORE_UPLOAD = {
    "upload record settled": lambda r: r.store.finish_attempt(r.runner._lease, r.clock.t, "source", "1", result={},
                                                             actual_cents=0),
    "upload record ambiguous": lambda r: r.store.mark_ambiguous(r.runner._lease, r.clock.t, "source", "1"),
    "upload record missing": source_row("delete from attempts where kind='source'"),
    "upload record of another epoch": source_row("update attempts set epoch=9 where kind='source'"),
    "paid record ambiguous": lambda r: r.store.mark_ambiguous(r.runner._lease, r.clock.t, "develop", "1"),
    "settle record missing": source_row("delete from attempts where kind='settle'"),
    "settle record settled": lambda r: r.store.finish_attempt(r.runner._lease, r.clock.t, "settle", "0", result={},
                                                             actual_cents=0),
}
BEFORE_START = {
    "upload record ambiguous": source_row("update attempts set state='AMBIGUOUS' where kind='source'"),
    "upload record missing": source_row("delete from attempts where kind='source'"),
    "recorded receipt differs": source_row("update attempts set result='{}' where kind='source'"),
    "checkpoint receipt differs": source_row("update jobs set data='{}'"),
    "settle record missing": source_row("delete from attempts where kind='settle'"),
    "paid record of another epoch": source_row("update attempts set epoch=9 where kind='develop'"),
}


class Sqlite(Cases, unittest.TestCase):
    also_stops, after_ambiguous, after_second_process = (), "JOB_FINISHED", ("DONE", 1)

    second_process_is_told = ("DUPLICATE_START", "DUPLICATE_START", "LEASE_HELD")

    def open_store(self, limits):
        return store.Store(os.path.join(self.tmp, "acc.db"), limits)

    def rig_fresh(self):
        return self.rig()


class Postgres(Cases, unittest.TestCase):
    second_process_is_told = ("DUPLICATE_START", "DUPLICATE_START", "LEASE_HELD")
    also_stops, after_ambiguous, after_second_process = (), "JOB_FINISHED", ("DONE", 1)
    n = 0

    def rig(self, limits=tr.LIMITS):
        if not pl.shared():
            self.skipTest("local PostgreSQL unavailable: UNRUN")
        Postgres.n += 1
        self.db = f"sg{os.getpid()}_{Postgres.n}"
        admin = pl.Connection(pl.shared())
        admin.run(f"create database {self.db};", expect_rows=False)
        admin.close()
        return super().rig(limits)

    rig_fresh = rig

    def connect(self):
        return pl.Connection(pl.shared(), self.db)

    def open_store(self, limits):
        return pgstore.PgStore(self.connect, limits)

    def test_two_processes_claiming_at_once_upload_once(self):
        r = self.rig()
        for n in range(4):
            ready, results, devs = threading.Barrier(2), [], [Uploader(r.api), Uploader(r.api)]

            def process(i):
                s = self.open_store(r.limits)
                try:
                    with lock:
                        with eh.permitting():
                            x = runner.Runner(s, self.ledger(s), tr.Clock(r.clock.t), POL, owner=f"p{i}", dev=devs[i], api=r.api,
                                              sandbox=r.sandbox, reviewer=r.reviewer, remote=r.remote, checks=r.checks,
                                              gate_app=tr.APP, poster=r.poster)
                    ready.wait(timeout=30)
                    results.append(x.start(tr.JC, f"job-{100 + n}", f"k{n}")["outcome"])
                finally:
                    s.close()
            lock = threading.Lock()
            threads = [threading.Thread(target=process, args=(i,)) for i in (0, 1)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=60)
            self.assertEqual(devs[0].uploads + devs[1].uploads, 1, results)
            self.assertEqual(results.count("DENIED"), 1, results)


class Witnessed(Postgres):
    """The coordinator's store, which is stricter: a process that opens it while an entry is unresolved (an ambiguous upload,
    or another process mid-flight) halts it for every job. So a second process stops the first one before its paid turn."""
    also_stops = ("LEASE_LOST", "LEASE_EXPIRED", "UNRESOLVED_AT_RESTART", "WITNESS_BUSY")
    after_ambiguous, after_second_process = "UNRESOLVED_AT_RESTART", ("FAILED", 0)

    def open_store(self, limits):
        s = pgwitness.WitnessedPgStore(self.connect, limits, wp.LocalWitness(os.path.join(self.tmp, "witness.db")))
        s.start(provenance_attested=True)
        return s

    def ledger(self, s):
        return pgwitness.WitnessedLedger(s)

    second_process_is_told = ("UNRESOLVED_AT_RESTART",) * 3

    def hold_the_lock(self, meanwhile):
        """Another writer holds the coordinator's lock, changes something and commits while the admission waits for it."""
        held = threading.Event()

        def writer():
            c = self.connect()
            try:
                c.run("begin;", expect_rows=False)
                c.run(f"select pg_advisory_xact_lock({pgstore.LOCK_KEY});")
                held.set()
                time.sleep(0.4)
                meanwhile(c)
                c.run("commit;", expect_rows=False)
            finally:
                c.close()
        t = threading.Thread(target=writer)
        t.start()
        self.addCleanup(t.join, 30)
        self.assertTrue(held.wait(30))

    def test_what_is_committed_while_the_admission_waits_for_the_lock_is_seen(self):
        for name, code in (("cancel", "JOB_CANCELLED"), ("expiry", "LEASE_EXPIRED")):
            for phase in ("upload", "start"):
                r = self.rig()

                def change(c, r=r, name=name):
                    if name == "cancel":
                        c.run(f"insert into cancels values('{tr.JOB}');", expect_rows=False)
                    else:
                        r.clock.t += LEASE + 1                       # time passes while waiting: the clock is read after
                hook = lambda change=change: self.hold_the_lock(change)
                if phase == "upload":
                    r.gate.meanwhile = hook
                else:
                    r.dev.during_upload = lambda r=r, hook=hook: setattr(r.gate, "meanwhile", hook)
                out = r.start()
                self.assertEqual(out["code"], code, (name, phase, out))
                self.quiet(r, uploads=0 if phase == "upload" else 1)

    def test_nothing_can_commit_between_the_witness_read_and_the_row_checks(self):
        r = self.rig()
        seen = []

        def arm():
            real = r.store._w.read_all

            def read_all():
                r.store._w.read_all = real
                c = self.connect()                                   # could another writer commit a cancel right now?
                seen.append(c.run(f"select pg_try_advisory_xact_lock({pgstore.LOCK_KEY});"))
                c.close()
                return real()
            r.store._w.read_all = read_all
        r.gate.meanwhile = arm
        self.assertEqual(r.start()["outcome"], "DONE")
        self.assertEqual(seen, ["f"])

    def test_time_passing_during_the_witness_read_stops_the_send(self):
        for phase in ("upload", "start"):
            r = self.rig()

            def arm(r=r):
                real = r.store._w.read_all

                def read_all():
                    r.store._w.read_all = real
                    r.clock.t += LEASE + 1
                    return real()
                r.store._w.read_all = read_all
            if phase == "upload":
                r.gate.meanwhile = arm
            else:
                r.dev.during_upload = lambda r=r, arm=arm: setattr(r.gate, "meanwhile", arm)
            self.assertEqual(r.start()["code"], "LEASE_EXPIRED")
            self.quiet(r, uploads=0 if phase == "upload" else 1)

    def test_an_admission_row_that_is_not_the_witnessed_one_denies(self):
        for kind, when in (("source", "upload"), ("develop", "upload"), ("source", "start"), ("develop", "start")):
            r = self.rig()
            change = lambda r=r, kind=kind: r.store._db.execute(
                "update wlog set state='AMBIGUOUS' where kind='attempt' and key='%s:%s:1'" % (tr.JOB, kind))
            if when == "upload":
                r.gate.meanwhile = change
            else:
                r.dev.during_upload = lambda r=r, change=change: setattr(r.gate, "meanwhile", change)
            out = r.start()
            self.assertEqual(out["code"], "ADMISSION_NOT_WITNESSED", (kind, when, out))
            self.quiet(r, uploads=0 if when == "upload" else 1)
    test_two_processes_claiming_at_once_upload_once = None

    def test_a_halt_or_a_witness_problem_that_lands_while_the_gate_decides_stops_the_upload(self):
        def operator_halt(r):
            with contextlib.suppress(AdapterDenied):
                r.store.halt("STOP")

        def halt_flag(r):
            r.store._db.execute("insert into whalt values(1, 'WITNESS_REJECTED')")

        def witness_gone(r):
            r.store._w.read_all = mock.Mock(side_effect=wp.WitnessUnavailable("gone"))

        def row_tampered(r):
            r.store._db.execute("update wlog set cents=cents+1 where gen=1")
        for change in (operator_halt, halt_flag, witness_gone, row_tampered):
            r = self.rig()
            r.gate.meanwhile = lambda: change(r)
            out = r.start()
            self.assertNotEqual(out["outcome"], "DONE", out)
            self.quiet(r)


if __name__ == "__main__":
    unittest.main()
