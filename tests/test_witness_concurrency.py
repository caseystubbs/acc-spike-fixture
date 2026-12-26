"""Two writers on one witnessed ledger, interleaved by barriers: writer A is stopped between its witness append and its read-back
(or its mark) while writer B tries to write. No sleep decides an outcome and nothing is retried until it passes.

The SQLite `Coordinator` is test-only; `WitnessedPgStore` is what the coordinator process runs. Both are covered. Local mock
witness and a disposable local PostgreSQL only. Skipped means UNRUN."""
import ast
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from tests import test_pgwitness as tw
from witness import protocol as wp

ROOT = Path(__file__).resolve().parents[1]
LIMITS = wp.Limits(per_job_cents=600, global_cents=1000)


class Pausing(wp.LocalWitness):
    """A mock witness that stops ONE armed writer right after its n-th append, before it can read the entry back."""

    def __init__(self, path):
        super().__init__(path)
        self.after, self.paused, self.resume = 0, threading.Event(), threading.Event()

    def arm(self, nth=1):
        self.after = nth

    def append(self, gen, digest):
        super().append(gen, digest)
        if self.after:
            self.after -= 1
            if not self.after:
                self.paused.set()
                assert self.resume.wait(20), "never resumed"


def closing_call(make, *args):
    c = make()
    try:
        return c.begin(*args)
    finally:
        c.close()


class Writer(threading.Thread):
    def __init__(self, fn):
        super().__init__(daemon=True)
        self.fn, self.out, self.error = fn, None, None

    def run(self):
        try:
            self.out = self.fn()
        except BaseException as e:  # noqa: BLE001  the test asserts on it
            self.error = e

    def done(self):
        self.join(20)
        assert not self.is_alive(), "writer hung"
        return self


# --- the SQLite protocol (test-only) ------------------------------------------------------------------------------

class Mock(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.ledger, self.wpath, self.opened = f"{d}/l.db", f"{d}/w", []

    def coords(self, limits=LIMITS):
        self.wa = Pausing(self.wpath)
        a = wp.Coordinator(self.ledger, self.wa, limits)
        self.assertIsNone(a.start())
        a.close()

        self.session = a._session
        return lambda: self.open(self.wa, limits), self.open(wp.LocalWitness(self.wpath), limits)

    def open(self, witness, limits=LIMITS, **kw):
        """A worker of the same run. sqlite connections belong to the thread that made them; they are closed when collected."""
        c = wp.Coordinator(self.ledger, witness, limits, _session=kw.pop("session", self.session), **kw)
        self.opened.append(c)
        return c

    def tearDown(self):
        for c in self.opened:
            try:
                c.close()
            except sqlite3.ProgrammingError:
                pass                                                       # made in another thread: that thread closes it

    def interleave(self, limits=LIMITS, cents=200):
        make_a, b = self.coords(limits)
        self.wa.arm()
        a = Writer(lambda: closing_call(make_a, "reservation", "A", "a1", cents))
        a.start()
        self.assertTrue(self.wa.paused.wait(20))
        return a, b

    def test_a_second_writer_waits_and_nobody_halts(self):
        a, b = self.interleave()
        with self.assertRaises(wp.Busy):
            b.begin("reservation", "B", "b1", 200)
        self.assertEqual(b.totals(), 200)                                  # B reserved nothing
        self.wa.resume.set()
        self.assertIsNone(a.done().error)
        token = b.begin("reservation", "B", "b1", 200)
        self.assertEqual((token.gen, b.totals(), b._halted()), (2, 400, None))

    def test_the_cap_still_binds_after_the_wait(self):
        a, b = self.interleave(cents=600)
        with self.assertRaises(wp.Busy):
            b.begin("reservation", "B", "b1", 600)
        self.wa.resume.set()
        self.assertIsNone(a.done().error)
        with self.assertRaises(wp.Denied) as cm:
            b.begin("reservation", "B", "b1", 600)
        self.assertEqual((cm.exception.code, b.totals()), ("BUDGET", 600))

    def test_a_writer_that_dies_after_the_append_blocks_the_others_and_stays_unknown(self):
        self.coords()
        dead = self.open(self.wa, session=None, crash_at="after_witness_append")
        self.assertIsNone(dead.start())
        with self.assertRaises(wp.Crash):
            dead.begin("reservation", "A", "a1", 200)
        with self.assertRaises(wp.Busy):
            self.open(self.wa, session=dead._session).begin("reservation", "B", "b1", 200)
        fresh = self.open(wp.LocalWitness(self.wpath), session=None)
        self.assertEqual(fresh.start(), "UNRESOLVED_AT_RESTART")
        self.assertEqual(fresh.totals(), 200)                              # still counted, never replayed

    def test_a_tail_that_is_not_this_ledgers_still_halts(self):
        make_a, _ = self.coords()
        self.wa.arm()
        a = Writer(lambda: closing_call(make_a, "reservation", "A", "a1", 200))
        a.start()
        self.assertTrue(self.wa.paused.wait(20))
        wp.LocalWitness(self.wpath).append(2, "f" * 64)
        self.wa.resume.set()
        self.assertEqual(a.done().error.code, "WITNESS_READBACK_MISMATCH")


# --- the PostgreSQL store (what the coordinator runs) --------------------------------------------------------------

class Pg(tw.WCase):
    def pair(self):
        self.wa = Pausing(self.wpath)
        a, b = self.ws(self.wa), self.ws()
        la = self.claim(a, job="job-1", idem="k1", owner="a")
        lb = self.claim(b, job="job-2", idem="k2", owner="b", now=1001)
        return a, b, la, lb

    def attempt(self, s, lease, now=1002, cents=50):
        s.attempt(lease, now, "develop", "1", provider="anthropic", cents=cents)

    def start_a(self, fn, nth=1):
        self.wa.arm(nth)
        t = Writer(fn)
        t.start()
        self.assertTrue(self.wa.paused.wait(20))
        return t

    def finish_a(self, t):
        self.wa.resume.set()
        t.done()

    def clean(self):
        self.assertIsNone(self.consistent())
        self.assertEqual(self.flag(), "")

    def test_attempt_against_attempt(self):
        a, b, la, lb = self.pair()
        t = self.start_a(lambda: self.attempt(a, la))
        self.assertEqual(self.code(self.attempt, b, lb), "WITNESS_BUSY")
        self.assertEqual(b.spend("job-2")["total_cents"], 0)               # rolled back whole: nothing reserved
        self.finish_a(t)
        self.assertIsNone(t.error)
        self.attempt(b, lb, now=1003)
        self.clean()

    def test_claim_against_claim(self):
        self.wa = Pausing(self.wpath)
        a, b = self.ws(self.wa), self.ws()
        t = self.start_a(lambda: self.claim(a, job="job-1", idem="k1", owner="a"))
        self.assertEqual(self.code(self.claim, b, job="job-2", idem="k2", owner="b", now=1001), "WITNESS_BUSY")
        self.finish_a(t)
        self.assertIsNone(t.error)
        self.claim(b, job="job-2", idem="k2", owner="b", now=1002)
        self.clean()

    def test_attempt_against_the_start_record(self):
        a, b, la, lb = self.pair()
        t = self.start_a(lambda: self.attempt(a, la), nth=2)
        self.assertEqual(self.code(self.attempt, b, lb), "WITNESS_BUSY")
        self.finish_a(t)
        self.assertIsNone(t.error)
        self.clean()

    def test_a_tail_that_is_not_this_ledgers_still_halts(self):
        a, _, la, _ = self.pair()
        t = self.start_a(lambda: self.attempt(a, la))
        n = len(wp.LocalWitness(self.wpath).read_all())
        wp.LocalWitness(self.wpath).append(n + 1, "f" * 64)
        self.finish_a(t)
        self.assertEqual((t.error.code, self.flag()), ("WITNESS_READBACK_MISMATCH", "WITNESS_READBACK_MISMATCH"))

    def test_a_cancel_is_never_refused_and_stops_everything_if_it_lands_inside_a_write(self):
        """The stated residual: a stop fact does not wait, so the interrupted writer fails closed with a sticky halt."""
        a, b, la, _ = self.pair()
        t = self.start_a(lambda: self.attempt(a, la))
        b.cancel("job-2")
        self.finish_a(t)
        self.assertTrue(b.is_cancelled("job-2"))
        self.assertEqual(t.error.code, "WITNESS_READBACK_MISMATCH")
        self.assertIsNone(self.consistent())                               # the cancel is on the chain

    def test_a_writer_that_never_marks_blocks_the_others_and_a_restart_halts(self):
        a, b, la, lb = self.pair()
        t = self.start_a(lambda: self.attempt(a, la))
        a._db.close()                                                      # the process is gone before it can mark
        self.finish_a(t)
        self.assertIsNotNone(t.error)
        self.assertEqual(self.code(self.attempt, b, lb), "WITNESS_BUSY")
        self.assertEqual(self.flag(), "")
        fresh = self.ws(start=False)
        self.assertEqual(fresh.start(True), "UNRESOLVED_AT_RESTART")
        self.assertEqual(fresh.spend("job-1")["total_cents"], 50)          # unknown outcome stays counted


# --- what production can reach -------------------------------------------------------------------------------------

class Reachability(unittest.TestCase):
    def production(self):
        for top in ("acc", "deploy", "integration", "witness", "witnesslink", "signing", "spike"):
            for path in sorted((ROOT / top).rglob("*.py")):
                yield path.relative_to(ROOT).as_posix(), ast.parse(path.read_text(encoding="utf-8"))

    def test_the_sqlite_coordinator_is_never_used_in_production_code(self):
        """Its file-witness class is: `acc.anchor.VolumeAnchor` extends it, and nothing else does."""
        for name, tree in self.production():
            if name == "witness/protocol.py":
                continue
            used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            used |= {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            used |= {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
            self.assertNotIn("Coordinator", used, name)
            self.assertEqual("LocalWitness" in used, name == "acc/anchor.py", name)

    def test_the_store_is_what_production_takes_from_that_module(self):
        taken = set()
        for _, tree in self.production():
            aliases = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == "witness"
                       for a in n.names if a.name == "protocol"}
            taken |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
                      and n.value.id in aliases}
        self.assertEqual(taken, {"GENESIS", "WitnessRejected", "WitnessUnavailable", "check_consistency", "entry_hash",
                                 "LocalWitness"})

    def test_nothing_in_the_coordinator_code_starts_another_thread_or_process(self):
        starters = {"Thread", "Timer", "ThreadPoolExecutor", "ProcessPoolExecutor", "Process", "Pool", "Popen", "fork",
                    "create_task", "start_new_thread"}
        for name, tree in self.production():
            if name.startswith(("acc/", "deploy/")):
                used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
                used |= {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
                self.assertFalse(used & starters, name)


if __name__ == "__main__":
    unittest.main()
