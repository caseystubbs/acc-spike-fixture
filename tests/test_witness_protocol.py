"""Conformance tests for witness/protocol.py: local mocked ledger and witness only. Mocked success is not a gate."""
import ast
import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path

from witness import protocol as p

ROOT = Path(__file__).resolve().parent.parent
LIM = p.Limits(per_job_cents=500, global_cents=1000)


class FaultyWitness(p.LocalWitness):
    def __init__(self, path, **faults):
        super().__init__(path)
        self.faults, self.log = faults, []

    def read_all(self):
        self.log.append("read")
        if self.faults.get("unavailable"):
            raise p.WitnessUnavailable()
        out = super().read_all()
        if self.faults.get("corrupt_readback") and out:
            out[-1] = (out[-1][0], "f" * 64)
        return out

    def append(self, gen, digest):
        self.log.append("append")
        if self.faults.get("unavailable_append"):
            raise p.WitnessUnavailable()
        if self.faults.get("drop_append"):
            return  # acknowledges but stores nothing
        super().append(gen, digest)


def rd(path):
    with open(path, "rb") as f:
        return f.read()


def wr(path, data):
    with open(path, "wb") as f:
        f.write(data)


class Env:
    def __init__(self, tc, **kw):
        self.dir = tempfile.mkdtemp()
        tc.addCleanup(shutil.rmtree, self.dir, True)
        self.ledger = os.path.join(self.dir, "ledger.db")
        self.wpath = os.path.join(self.dir, "witness.log")
        self.effects = []
        self.tc = tc

    def witness(self, **faults):
        return FaultyWitness(self.wpath, **faults)

    def coord(self, limits=LIM, crash_at=None, start=True, **faults):
        c = p.Coordinator(self.ledger, self.witness(**faults), limits, crash_at)
        self.tc.addCleanup(c.close)
        if start:
            c.start()
        return c

    def effect(self, tag="e"):
        return lambda: self.effects.append(tag) or tag


class Happy(unittest.TestCase):
    def test_claim_reservation_attempt_each_witnessed_before_effect(self):
        e = Env(self)
        c = e.coord()
        for kind, key, cents in (("claim", "k1", 0), ("reservation", "r1", 100), ("attempt", "a1", 0)):
            t = c.begin(kind, "job1", key, cents)
            self.assertEqual(e.witness().read_all()[t.gen - 1], (t.gen, t.digest))  # witnessed before any effect
            r = c.execute(t, e.effect(kind))
            self.assertTrue(r.mock_only)
        self.assertEqual(e.effects, ["claim", "reservation", "attempt"])
        self.assertEqual([g for g, _ in e.witness().read_all()], [1, 2, 3, 4, 5, 6])  # each effect also has a witnessed start
        self.assertEqual(c.totals(), 100)

    def test_order_is_append_then_readback_then_effect(self):
        e = Env(self)
        w = e.witness()
        c = p.Coordinator(e.ledger, w, LIM)
        self.addCleanup(c.close)
        c.start()
        t = c.begin("reservation", "j", "r", 10)
        w.log.append("effect-gate")
        c.execute(t, lambda: w.log.append("EFFECT"))
        log = w.log
        self.assertLess(log.index("append"), len(log) - 1 - log[::-1].index("read"))  # a read follows the append
        self.assertEqual(log[-1], "EFFECT")
        self.assertLess(log.index("append"), log.index("EFFECT"))

    def test_unproven_items_are_listed_and_results_are_mock_only(self):
        self.assertEqual(len(p.UNPROVEN), 5)
        e = Env(self)
        c = e.coord()
        r = c.execute(c.begin("claim", "j", "k", 0), e.effect())
        self.assertTrue(r.mock_only)


class Failures(unittest.TestCase):
    def sticky(self, e, key="again"):
        c2 = e.coord(start=False)
        code = c2.start()
        self.assertTrue(code, "must stay halted after restart")
        with self.assertRaises(p.Halted):
            c2.begin("reservation", "j2", key, 1)
        return code

    def test_witness_unavailable_no_effect_sticky_halt(self):
        e = Env(self)
        c = e.coord(unavailable=True)
        with self.assertRaises(p.Halted) as cm:
            c.begin("reservation", "j", "r", 50)
        self.assertEqual(cm.exception.code, "WITNESS_UNAVAILABLE")
        self.assertEqual(e.effects, [])
        self.assertEqual(c.totals(), 0)  # halted before anything was reserved or done
        self.sticky(e)

    def test_append_unavailable_halts(self):
        e = Env(self)
        c = e.coord(unavailable_append=True)
        with self.assertRaises(p.Halted):
            c.begin("reservation", "j", "r", 50)
        self.assertEqual(e.effects, [])
        self.assertEqual(c.totals(), 50)  # the reservation stays counted
        self.sticky(e)

    def test_dropped_append_is_caught_by_readback(self):
        e = Env(self)
        c = e.coord(drop_append=True)
        with self.assertRaises(p.Halted) as cm:
            c.begin("reservation", "j", "r", 50)
        self.assertEqual(cm.exception.code, "WITNESS_READBACK_MISMATCH")
        self.assertEqual(e.effects, [])

    def test_corrupt_readback_halts(self):
        e = Env(self)
        c = e.coord(corrupt_readback=True)
        with self.assertRaises(p.Halted):
            c.begin("reservation", "j", "r", 50)
        self.assertEqual(e.effects, [])

    def test_witness_gap_or_duplicate_append_is_rejected(self):
        e = Env(self)
        w = e.witness()
        w.append(1, "a" * 64)
        for gen in (1, 3):
            with self.assertRaises(p.WitnessRejected):
                w.append(gen, "b" * 64)

    def test_witness_goes_away_before_effect_halts_without_effect(self):
        e = Env(self)
        c = e.coord()
        t = c.begin("reservation", "j", "r", 50)
        os.remove(e.wpath)
        with self.assertRaises(p.Halted):
            c.execute(t, e.effect())
        self.assertEqual(e.effects, [])

    def test_effect_raising_is_unknown_outcome_and_halts(self):
        e = Env(self)
        c = e.coord()
        t = c.begin("reservation", "j", "r", 70)

        def boom():
            e.effects.append("started")
            raise RuntimeError("x")
        with self.assertRaises(p.Halted):
            c.execute(t, boom)
        self.assertEqual(c.totals(), 70)
        self.sticky(e)
        self.assertEqual(e.effects, ["started"])

    def test_forged_or_unknown_token_halts_without_effect(self):
        e = Env(self)
        c = e.coord()
        c.begin("claim", "j", "k", 0)
        with self.assertRaises(p.Halted):
            c.execute(p.Token(1, "0" * 64, "claim", "j", "k", 0, "s"), e.effect())
        self.assertEqual(e.effects, [])

    def test_budget_denial_is_not_a_halt_and_writes_nothing(self):
        e = Env(self)
        c = e.coord()
        c.begin("reservation", "j", "r1", 400)
        with self.assertRaises(p.Denied):
            c.begin("reservation", "j", "r2", 101)
        self.assertEqual(c.totals(), 400)
        c.begin("reservation", "j", "r3", 100)  # still working

    def test_duplicates_and_bad_arguments(self):
        e = Env(self)
        c = e.coord()
        c.begin("claim", "j", "k", 0)
        for args in (("claim", "j", "k2", 0), ("claim", "j2", "k", 0), ("bogus", "j", "z", 0), ("reservation", "j", "z", -1),
                     ("reservation", "j", "z", True), ("reservation", "", "z", 1), ("reservation", "j|x", "z", 1)):
            with self.assertRaises(p.Denied):
                c.begin(*args)

    def test_execute_is_single_use(self):
        e = Env(self)
        c = e.coord()
        t = c.begin("attempt", "j", "a", 10)
        c.execute(t, e.effect())
        with self.assertRaises(p.Denied):
            c.execute(t, e.effect())
        self.assertEqual(e.effects, ["e"])


class Rollback(unittest.TestCase):
    def three(self, e):
        c = e.coord()
        for i in range(3):
            c.execute(c.begin("reservation", "j", f"r{i}", 10), e.effect())
        c.close()

    def test_restored_older_ledger_cannot_replay(self):
        e = Env(self)
        c = e.coord()
        c.execute(c.begin("reservation", "j", "r0", 10), e.effect())
        c.close()
        shutil.copy(e.ledger, e.ledger + ".old")
        c = e.coord()
        c.execute(c.begin("reservation", "j", "r1", 10), e.effect())  # a paid effect after the backup
        c.close()
        shutil.copy(e.ledger + ".old", e.ledger)  # restore the older database
        c2 = e.coord(start=False)
        self.assertEqual(c2.start(), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")
        before = list(e.effects)
        with self.assertRaises(p.Halted):
            c2.begin("reservation", "j", "r1", 10)  # same key that already spent: not allowed again
        self.assertEqual(e.effects, before)

    def test_empty_ledger_with_nonempty_witness(self):
        e = Env(self)
        self.three(e)
        os.remove(e.ledger)
        c = e.coord(start=False)
        self.assertEqual(c.start(), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")

    def test_nonempty_ledger_with_missing_or_empty_witness(self):
        e = Env(self)
        self.three(e)
        wr(e.wpath, b"")
        c = e.coord(start=False)
        self.assertEqual(c.start(), "LEDGER_UNWITNESSED")
        with self.assertRaises(p.Halted):
            c.begin("reservation", "j", "x", 1)
        os.remove(e.wpath)
        e2 = e.coord(start=False)
        self.assertEqual(e2.start(), "LEDGER_UNWITNESSED")

    def test_ledger_ahead_by_more_than_one_pending(self):
        e = Env(self)
        self.three(e)
        w = rd(e.wpath).splitlines(True)
        wr(e.wpath, b"".join(w[:1]))
        c = e.coord(start=False)
        self.assertEqual(c.start(), "LEDGER_UNWITNESSED")

    def test_hash_mismatch_unknown_generation_and_tamper(self):
        e = Env(self)
        self.three(e)
        lines = rd(e.wpath).splitlines(True)
        bad = lines[0].split(b" ")[0] + b" " + b"e" * 64 + b"\n"
        wr(e.wpath, bad + b"".join(lines[1:]))
        c = e.coord(start=False)
        self.assertEqual(c.start(), "WITNESS_MISMATCH")
        e2 = Env(self)
        self.three(e2)
        import sqlite3
        db = sqlite3.connect(e2.ledger)
        db.execute("UPDATE entries SET cents=0 WHERE gen=3")  # edit a row without fixing the chain
        db.commit()
        db.close()
        self.assertEqual(e2.coord(start=False).start(), "CHAIN_BROKEN")
        e3 = Env(self)
        self.three(e3)
        with open(e3.wpath, "ab") as f:
            f.write(b"9 " + b"a" * 64 + b"\n")  # a generation the ledger never had
        self.assertTrue(e3.coord(start=False).start())
        e4 = Env(self)
        self.three(e4)
        with open(e4.wpath, "ab") as f:
            f.write(b"garbage")
        self.assertEqual(e4.coord(start=False).start(), "WITNESS_UNAVAILABLE")


class Crashes(unittest.TestCase):
    POINTS = {  # point -> effects performed before the crash
        "after_ledger_commit": 0, "after_witness_append": 0, "after_readback_before_mark": 0,
        "after_witnessed_before_effect_start": 0, "after_start_ledger_commit": 0, "after_start_witness_append": 0,
        "after_start_readback_before_mark": 0, "after_effect_start_before_effect": 0, "after_effect_before_done": 1,
    }

    def test_every_crash_point_halts_on_restart_without_replay_even_with_no_final_report(self):
        for point, n_effects in self.POINTS.items():
            with self.subTest(point):
                e = Env(self)
                c = e.coord(crash_at=point)
                token = None
                with self.assertRaises(p.Crash):
                    token = c.begin("reservation", "j", "r", 100)
                    c.execute(token, e.effect("paid"))
                self.assertEqual(len(e.effects), n_effects)
                c.close()
                c2 = e.coord(start=False)
                with self.assertRaises(p.Halted) as cm:  # startup is enforced, not an optional call
                    c2.begin("reservation", "j", "other", 100)
                self.assertEqual(cm.exception.code, "NOT_STARTED")
                self.assertTrue(c2.start(), "start must halt on an unresolved entry")
                with self.assertRaises(p.Halted):
                    c2.begin("reservation", "j", "r", 100)  # same key never replays
                with self.assertRaises(p.Halted):
                    c2.begin("reservation", "j", "other", 100)  # nothing new proceeds until a human reconciles
                if token:
                    with self.assertRaises(p.Halted):
                        c2.execute(token, e.effect("paid"))
                self.assertEqual(len(e.effects), n_effects)  # never a second effect
                self.assertEqual(c2.totals(), 100)  # the reservation is still counted

    def test_crash_after_effect_before_done_then_reopen_without_start_cannot_proceed(self):
        e = Env(self)
        c = e.coord(crash_at="after_effect_before_done")
        with self.assertRaises(p.Crash):
            c.execute(c.begin("reservation", "j", "r", 100), e.effect("paid"))
        c.close()
        c2 = e.coord(start=False)  # a reopened Coordinator that never calls start()
        for call in (lambda: c2.begin("reservation", "j", "new", 100), lambda: c2.begin("claim", "j2", "c", 0)):
            with self.assertRaises(p.Halted) as cm:
                call()
            self.assertEqual(cm.exception.code, "NOT_STARTED")
        self.assertEqual(e.effects, ["paid"])

    def test_snapshot_at_witnessed_execute_restore_then_replay_is_refused(self):
        for how in ("reopen_without_start", "reopen_with_start", "same_live_coordinator"):
            with self.subTest(how):
                e = Env(self)
                c = e.coord()
                token = c.begin("reservation", "j", "r", 100)
                shutil.copy(e.ledger, e.ledger + ".snap")  # snapshot while WITNESSED
                c.execute(token, e.effect("paid"))
                self.assertEqual(e.effects, ["paid"])
                if how == "same_live_coordinator":
                    c.db.close()
                    shutil.copy(e.ledger + ".snap", e.ledger)
                    c.db = __import__("sqlite3").connect(e.ledger, timeout=10, isolation_level=None)
                    target = c
                else:
                    c.close()
                    shutil.copy(e.ledger + ".snap", e.ledger)  # restore the same-generation snapshot
                    target = e.coord(start=(how == "reopen_with_start"))
                with self.assertRaises(p.Halted):
                    target.execute(token, e.effect("paid"))
                self.assertEqual(e.effects, ["paid"])  # no replay

    def test_stale_or_restarted_process_is_fenced_but_workers_of_one_run_are_not(self):
        e = Env(self)
        run = e.coord()
        w1 = run.worker()
        self.addCleanup(w1.close)
        t = w1.begin("reservation", "j", "r", 10)
        run.execute(t, e.effect("a"))  # another worker of the same run may execute the token
        t2 = run.begin("reservation", "j", "r2", 10)
        restarted = e.coord(start=False)
        self.assertTrue(restarted.start())  # unresolved t2 from the earlier session: halt
        for stale in (run, w1):  # the old run's connections are fenced out
            with self.assertRaises(p.Halted):
                stale.execute(t2, e.effect("b"))
        self.assertEqual(e.effects, ["a"])

    def test_clean_restart_with_nothing_unresolved_is_allowed_but_old_tokens_are_dead(self):
        e = Env(self)
        c = e.coord()
        t = c.begin("reservation", "j", "r", 10)
        c.execute(t, e.effect("a"))
        t2 = c.begin("reservation", "j", "r2", 10)
        c.execute(t2, e.effect("b"))
        c.close()
        c2 = e.coord(start=False)
        self.assertIsNone(c2.start())
        t3 = c2.begin("reservation", "j", "r3", 10)
        c2.execute(t3, e.effect("c"))
        with self.assertRaises(p.Halted) as cm:
            c2.execute(t, e.effect("again"))  # a token of the earlier session is refused and halts
        self.assertEqual(cm.exception.code, "TOKEN_MISMATCH")
        self.assertEqual(e.effects, ["a", "b", "c"])

    def test_forged_token_metadata_halts_without_effect(self):
        for field, value in (("gen", 1), ("digest", "0" * 64), ("kind", "attempt"), ("job", "other"), ("key", "other"),
                             ("cents", 1), ("session", "forged")):
            with self.subTest(field):
                e = Env(self)
                c = e.coord()
                good = c.begin("reservation", "j", "r", 100)
                if field == "gen":
                    c.execute(c.begin("claim", "j", "c0", 0), e.effect("x"))
                    e.effects.clear()
                    good = c.begin("reservation", "j", "r1", 50)
                bad = p.Token(**{**good.__dict__, field: value})
                if bad == good:
                    continue
                with self.assertRaises(p.Halted):
                    c.execute(bad, e.effect("paid"))
                self.assertEqual(e.effects, [])
                with self.assertRaises(p.Halted):
                    c.execute(good, e.effect("paid"))  # sticky: even the real token is refused after the halt

    def _inject(self, mutate, expect_effects=0):
        e = Env(self)
        c = e.coord()
        token = c.begin("reservation", "j", "r", 100)

        def hook(point, orig=c._crash):
            if point == "after_start_marked_before_transition":
                mutate(e, c)
            orig(point)
        c._crash = hook
        with self.assertRaises(p.Halted):
            c.execute(token, e.effect("paid"))
        self.assertEqual(len(e.effects), expect_effects)
        with self.assertRaises(p.Halted):  # and the real token is refused afterwards
            c.execute(token, e.effect("paid"))
        self.assertEqual(len(e.effects), expect_effects)

    @staticmethod
    def _sql(e, stmt):
        import sqlite3
        db = sqlite3.connect(e.ledger, isolation_level=None)
        db.execute(stmt)
        db.close()

    def test_halt_injected_after_start_witness_before_transition_blocks_the_effect(self):
        self._inject(lambda e, c: self._sql(e, "INSERT INTO halt(id, code) VALUES (1, 'INJECTED')"))

    def test_halt_injected_during_start_witness_append_blocks_the_effect(self):
        e = Env(self)
        sql = self._sql

        class W(FaultyWitness):
            def append(self, gen, digest):
                super().append(gen, digest)
                if gen == 2:  # the start generation
                    sql(e, "INSERT INTO halt(id, code) VALUES (1, 'INJECTED')")
        c = p.Coordinator(e.ledger, W(e.wpath), LIM)
        self.addCleanup(c.close)
        c.start()
        t = c.begin("reservation", "j", "r", 100)
        with self.assertRaises(p.Halted):
            c.execute(t, e.effect("paid"))
        self.assertEqual(e.effects, [])

    def test_stale_session_injected_before_transition_blocks_the_effect(self):
        self._inject(lambda e, c: self._sql(e, "UPDATE meta SET session='someone-else'"))

    def test_second_start_by_another_process_during_the_interval_blocks_the_effect(self):
        def mutate(e, c):
            other = p.Coordinator(e.ledger, e.witness(), LIM)
            other.start()
            other.close()
        self._inject(mutate)

    def test_changed_token_or_start_record_state_blocks_the_effect(self):
        self._inject(lambda e, c: self._sql(e, "UPDATE entries SET state='AMBIGUOUS' WHERE gen=1"))
        self._inject(lambda e, c: self._sql(e, "UPDATE entries SET state='PENDING_WITNESS' WHERE gen=2"))
        self._inject(lambda e, c: self._sql(e, "UPDATE entries SET state='EFFECT_STARTED' WHERE gen=1"))

    def test_witness_inconsistency_injected_before_transition_blocks_the_effect(self):
        self._inject(lambda e, c: wr(e.wpath, rd(e.wpath).splitlines(True)[0]))

    def test_start_entry_fenced_while_witness_is_written_fails_the_mark(self):
        e = Env(self)
        sql = self._sql

        class W(FaultyWitness):
            def append(self, gen, digest):
                super().append(gen, digest)
                if gen == 2:
                    sql(e, "UPDATE entries SET state='AMBIGUOUS' WHERE gen=2")  # mark's rowcount will be 0
        c = p.Coordinator(e.ledger, W(e.wpath), LIM)
        self.addCleanup(c.close)
        c.start()
        t = c.begin("reservation", "j", "r", 100)
        with self.assertRaises(p.Halted):
            c.execute(t, e.effect("paid"))
        self.assertEqual(e.effects, [])

    def test_non_token_is_denied(self):
        e = Env(self)
        c = e.coord()
        for bad in (None, (1, "x"), {"gen": 1}):
            with self.assertRaises(p.Denied):
                c.execute(bad, e.effect())

    def test_crash_after_done_is_clean(self):
        e = Env(self)
        c = e.coord(crash_at="after_done")
        with self.assertRaises(p.Crash):
            c.execute(c.begin("reservation", "j", "r", 100), e.effect("paid"))
        c.close()
        c2 = e.coord(start=False)
        self.assertIsNone(c2.start())
        with self.assertRaises(p.Denied):
            c2.begin("reservation", "j", "r", 100)  # still single use
        self.assertEqual(e.effects, ["paid"])

    def test_in_flight_pending_entry_makes_others_busy_not_halted(self):
        e = Env(self)
        c = e.coord(crash_at="after_ledger_commit")
        with self.assertRaises(p.Crash):
            c.begin("reservation", "j", "r", 10)
        other = c.worker()
        other.crash_at = None
        self.addCleanup(other.close)
        with self.assertRaises(p.Busy):
            other.begin("reservation", "j", "r2", 10)


class Concurrency(unittest.TestCase):
    def race(self, jobs, threads_per_job, cents, limits):
        e = Env(self)
        root = e.coord(limits)
        ok, lock = [], threading.Lock()

        def retry(fn):
            while True:
                try:
                    return fn()
                except p.Busy:
                    continue

        def worker(job, i):
            c = root.worker()
            try:
                for n in range(6):
                    try:
                        t = retry(lambda: c.begin("reservation", job, f"{job}-{i}-{n}", cents))
                    except p.Denied:
                        return
                    retry(lambda: c.execute(t, e.effect()))
                    with lock:
                        ok.append((job, t.gen))
            finally:
                c.close()

        ts = [threading.Thread(target=worker, args=(j, i)) for j in jobs for i in range(threads_per_job)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        return e, ok

    def test_concurrent_claims_never_cross_per_job_or_global_caps(self):
        lim = p.Limits(per_job_cents=600, global_cents=1000)
        e, ok = self.race(["A", "B", "C"], 3, 200, lim)
        gens = [g for _, g in ok]
        self.assertEqual(len(gens), len(set(gens)))
        per = {j: sum(1 for x, _ in ok if x == j) * 200 for j in "ABC"}
        self.assertTrue(all(v <= 600 for v in per.values()), per)
        self.assertEqual(sum(per.values()), 1000)  # the global cap is reached exactly, never crossed
        w = e.witness().read_all()
        self.assertEqual([g for g, _ in w], list(range(1, len(w) + 1)))
        self.assertIsNone(e.coord(lim, start=False).start())
        self.assertEqual(len(e.effects), len(ok))

    def test_single_job_cap(self):
        e, ok = self.race(["A"], 4, 200, p.Limits(per_job_cents=500, global_cents=10_000))
        self.assertEqual(len(ok) * 200, 400)


class Static(unittest.TestCase):
    def test_package_has_no_network_process_env_or_provider_and_no_live_interfaces(self):
        banned = {"socket", "ssl", "http", "urllib", "requests", "subprocess", "anthropic", "openai", "ctypes", "pickle",
                  "marshal", "importlib", "acc", "gate", "psycopg", "psycopg2"}
        for path in sorted((ROOT / "witness").glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    names = {(node.module or "").split(".")[0]}
                else:
                    names = set()
                self.assertFalse(names & banned, f"{path.name}: {names & banned}")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"eval", "exec", "compile", "__import__"})
                if isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, {"environ", "getenv", "system", "popen"})

    def test_no_unhalt_or_release_api(self):
        names = {n.lower() for n in dir(p.Coordinator) if not n.startswith("_")}
        self.assertFalse({n for n in names if any(w in n for w in ("unhalt", "resume", "release", "reset", "clear"))})


if __name__ == "__main__":
    unittest.main()
