"""P2A conformance: the PostgreSQL coordinator store against a disposable LOCAL PostgreSQL (unix socket, no network, no service). If no
server can be started here every test is SKIPPED, which means UNRUN, not passed. Two-process cases run real OS processes that start
together on a gate file. Nothing here touches the production effect gate, a provider or GitHub."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from acc import pgstore, store
from acc.agent import AdapterDenied
from tests import pg_local as pl
from tests import test_runner as tr

ROOT = Path(__file__).resolve().parents[1]
H = "a" * 64
LIM = store.Limits(150, 200, 10, (("anthropic", 300), ("openai", 300)))
_SERVER = None


def setUpModule():
    global _SERVER
    _SERVER = pl.start()


def tearDownModule():
    if _SERVER:
        pl.stop(_SERVER)


class PgCase(unittest.TestCase):
    n = 0

    def setUp(self):
        if not _SERVER:
            self.skipTest("local PostgreSQL unavailable: conformance UNRUN")
        PgCase.n += 1
        self.db = f"t{os.getpid()}_{PgCase.n}"
        admin = pl.Connection(_SERVER)
        admin.run(f"create database {self.db};", expect_rows=False)
        admin.close()
        self.opened = []

    def tearDown(self):
        for c in self.opened:
            c.close()

    def connect(self):
        c = pl.Connection(_SERVER, self.db)
        self.opened.append(c)
        return c

    def store(self, limits=LIM):
        s = pgstore.PgStore(self.connect, limits)
        self.addCleanup(s.close)
        return s

    def claim(self, s, job="job-1", idem="k1", owner="a", now=1000, budget=150):
        return s.claim(job, idem, owner, now, contract_sha256=H, timeout_seconds=600, budget_cents=budget)

    def code(self, fn, *a, **k):
        with self.assertRaises(AdapterDenied) as cm:
            fn(*a, **k)
        return cm.exception.code

    def race(self, ops, limits=LIM):
        gate = os.path.join(tempfile.mkdtemp(), "go")
        env = dict(os.environ, ACC_TEST_LIMITS=json.dumps([limits.per_job_cents, limits.global_cents, limits.buffer_cents, limits.providers]))
        ps = [subprocess.Popen([sys.executable, "-B", "-m", "tests.pg_worker", _SERVER, self.db, json.dumps(o), gate], cwd=ROOT, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for o in ops]
        import time
        time.sleep(1.0)                                                      # both processes are connected and waiting
        open(gate, "w").close()
        outs = []
        for p in ps:
            out, err = p.communicate(timeout=60)
            self.assertEqual(p.returncode, 0, err)
            outs.append(json.loads(out.strip().splitlines()[-1]))
        return outs


class SingleProcess(PgCase):
    def test_claim_is_once_per_job_and_per_idempotency_key_and_survives_restart(self):
        s = self.store()
        self.assertEqual(self.claim(s).epoch, 1)
        self.assertEqual(self.code(self.claim, s, owner="b"), "DUPLICATE_START")
        self.assertEqual(self.code(self.claim, s, job="job-2"), "DUPLICATE_START")           # same idempotency key, other job
        s2 = self.store()                                                                     # restart
        self.assertEqual(self.code(self.claim, s2, owner="c"), "DUPLICATE_START")
        self.assertEqual(s2.job("job-1")["state"], "RUNNING")

    def test_attempts_are_idempotent_and_budgets_reserve_atomically_and_are_never_exceeded(self):
        s = self.store()
        lease = self.claim(s)
        s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=100)
        self.assertEqual(self.code(s.attempt, lease, 1002, "develop", "1", provider="anthropic", cents=1), "ATTEMPT_EXISTS")
        self.assertEqual(self.code(s.attempt, lease, 1003, "revise", "1", provider="anthropic", cents=100), "BUDGET_EXHAUSTED")   # job
        self.assertEqual(s.spend()["total_cents"], 100)
        s.finish_attempt(lease, 1004, "develop", "1", result={"ok": 1}, actual_cents=40)
        self.assertEqual(s.spend()["total_cents"], 40)
        self.assertEqual(self.code(s.finish_attempt, lease, 1005, "develop", "1", result={}, actual_cents=1), "ATTEMPT_NOT_OPEN")

    def test_unknown_or_overrun_cost_is_a_sticky_durable_halt_across_restart_and_blocks_every_job(self):
        s = self.store()
        lease = self.claim(s)
        s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=50)
        self.assertEqual(s.finish_attempt(lease, 1002, "develop", "1", result={}, actual_cents=None), {"unknown_cost": True, "overrun": False})
        self.assertEqual(s.job("job-1")["halt"], "COST_UNKNOWN")
        s2 = self.store()                                                                     # restart: still halted
        self.assertEqual(s2.check(lease, 1003), "COST_UNKNOWN")
        other = self.claim(s2, job="job-2", idem="k2", owner="b", now=1004)
        self.assertEqual(self.code(s2.attempt, other, 1005, "develop", "1", provider="openai", cents=5), "COST_UNCERTAIN")

    def test_cancellation_is_durable_visible_to_other_connections_and_blocks_claim_and_work(self):
        s, other = self.store(), self.store()
        lease = self.claim(s)
        self.assertIsNone(s.check(lease, 1001))
        other.cancel("job-1")
        self.assertTrue(s.is_cancelled("job-1"))
        self.assertEqual(s.check(lease, 1002), "JOB_CANCELLED")
        self.assertEqual(self.code(s.attempt, lease, 1003, "develop", "1", provider="anthropic", cents=5), "JOB_CANCELLED")
        other.cancel("job-1")                                                                  # idempotent
        other.cancel("job-9")
        self.assertEqual(self.code(self.claim, other, job="job-9", idem="k9", now=2000), "JOB_CANCELLED")
        self.assertTrue(self.store().is_cancelled("job-1"))

    def test_clock_never_goes_backwards_and_limits_never_loosen_after_restart(self):
        s = self.store()
        lease = self.claim(s, now=1000)
        with self.assertRaises(AdapterDenied) as cm:
            s.checkpoint(lease, 500, {"x": 1})
        self.assertEqual(cm.exception.code, "CLOCK_REGRESSED")
        with self.assertRaises(AdapterDenied) as cm:
            pgstore.PgStore(self.connect, store.Limits(999, 999, 10, (("anthropic", 999),)))
        self.assertEqual(cm.exception.code, "LIMITS_CHANGED")

    def test_takeover_fences_the_old_owner_and_in_flight_paid_work_becomes_a_sticky_ambiguous_halt(self):
        s = self.store()
        old = self.claim(s, now=1000)
        s.attempt(old, 1001, "develop", "1", provider="anthropic", cents=50)
        self.assertEqual(self.code(s.acquire, "job-1", "b", 1050, H), "LEASE_HELD")
        new = s.acquire("job-1", "b", 1000 + store.LEASE_SECONDS + 1, H)
        self.assertEqual(new.epoch, 2)
        self.assertEqual(self.code(s.attempt, old, 1130, "revise", "1", provider="anthropic", cents=1), "LEASE_LOST")
        self.assertEqual(self.code(s.finish_attempt, old, 1130, "develop", "1", result={}, actual_cents=10), "LEASE_LOST")
        self.assertEqual(s.get_attempt("job-1", "develop", "1")["state"], "AMBIGUOUS")
        self.assertEqual(s.job("job-1")["halt"], "AMBIGUOUS_ATTEMPT")
        self.assertEqual(self.code(s.attempt, new, 1131, "revise", "1", provider="anthropic", cents=1), "AMBIGUOUS_ATTEMPT")
        self.assertEqual(self.code(s.acquire, "job-1", "c", 1140, "b" * 64), "CONTRACT_MISMATCH")

    def test_durable_ledger_runs_over_the_postgres_store_with_the_same_fencing(self):
        s = self.store()
        lease = self.claim(s)
        led = store.DurableLedger(s)

        class Clk:
            t = 1001

            def now(self):
                return self.t
        clk = Clk()
        led.bind(lease, clk)
        auth = {"auth_id": "auth-1", "job_id": "job-1", "issued_at": 1000, "expires_at": 1500}
        led.issue(auth)
        self.assertEqual(self.code(led.issue, dict(auth, auth_id="auth-2")), "JOB_HAS_LIVE_AUTHORIZATION")
        self.assertEqual(led.state("auth-1"), "ISSUED")
        led.consume(auth, 1001)
        self.assertEqual(led.state("auth-1"), "WRITING")
        self.assertEqual(self.code(led.consume, auth, 1002), "AUTHORIZATION_USED")
        self.assertEqual(led.live_for_job("job-1")["state"], "WRITING")
        s.acquire("job-1", "b", 1000 + store.LEASE_SECONDS + 1, H)
        clk.t = 1000 + store.LEASE_SECONDS + 2
        self.assertEqual(self.code(led.set, "auth-1", "WRITTEN"), "LEASE_LOST")
        self.assertEqual(led.state("auth-1"), "AMBIGUOUS")

    def test_a_failed_statement_rolls_back_the_whole_transaction(self):
        s = self.store()
        lease = self.claim(s)
        with self.assertRaises(AdapterDenied):
            s.attempt(lease, 1001, "develop", "1", provider="nobody", cents=5)
        self.assertEqual(s.spend()["total_cents"], 0)
        self.assertIsNone(s.get_attempt("job-1", "develop", "1"))
        s.attempt(lease, 1002, "develop", "1", provider="anthropic", cents=5)                  # the key was not consumed by the failure


class Static(unittest.TestCase):
    def test_the_adapter_imports_no_driver_or_network_and_never_touches_the_effect_gate(self):
        import re
        src = (ROOT / "acc/pgstore.py").read_text()
        self.assertIsNone(re.search(r"^\s*(import|from)\s+(psycopg\w*|asyncpg|pg8000|socket|ssl|urllib\S*|http\S*|requests|subprocess)\b", src, re.M))
        for word in ("activation", "EffectGate", "new_gate", "os.environ", "getenv"):
            self.assertNotIn(word, src)
        for path in ROOT.rglob("*.py"):
            if path.relative_to(ROOT).parts[0] != "tests":
                self.assertNotIn("pg_local", path.read_text(encoding="utf-8"), str(path))


class DriverShapedAndHostile(PgCase):
    def driver_store(self, convert=None, limits=LIM):
        s = pgstore.PgStore(lambda: pl.DriverShaped(self.connect(), convert), limits)
        self.addCleanup(s.close)
        return s

    def test_decimal_sums_become_exact_integers_and_the_spend_and_report_serialize(self):
        s = self.driver_store()
        lease = self.claim(s)
        s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=42)
        out = s.spend()
        self.assertEqual(out, {"total_cents": 42, "by_provider": {"anthropic": 42}})
        self.assertTrue(all(type(v) is int for v in (out["total_cents"], *out["by_provider"].values())))
        json.dumps(out)                                                                       # was a TypeError with Decimal('42')
        json.dumps(s.spend("job-1"))
        s.finish_attempt(lease, 1002, "develop", "1", result={"a": 1}, actual_cents=7)
        self.assertEqual(s.spend()["total_cents"], 7)

    def test_a_non_integral_or_float_number_fails_closed(self):
        from decimal import Decimal
        for conv in (lambda v: Decimal("1.5"), lambda v: float(v) + 0.5, lambda v: Decimal("NaN"), lambda v: Decimal("Infinity")):
            PgCase.setUp(self)
            s = self.driver_store(conv)
            lease = self.claim(s)
            with self.assertRaises(AdapterDenied) as cm:
                s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=5)         # its reservation read gets a bad number
            self.assertIn(cm.exception.code, ("INEXACT_NUMBER", pgstore.LOST))
            self.assertEqual(self.store().get_attempt("job-1", "develop", "1"), None)         # nothing was recorded by the failed call

    def test_the_runner_final_report_serializes_over_driver_shaped_decimals(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        outer = self

        class PgRig(tr.Rig):
            def boot(rig, owner):
                from acc import runner
                from tests import effect_harness as eh
                rig.store = pgstore.PgStore(lambda: pl.DriverShaped(outer.connect()), rig.limits)
                rig.ledger = store.DurableLedger(rig.store)
                with eh.permitting():
                    rig.runner = runner.Runner(rig.store, rig.ledger, rig.clock, tr.POL, owner=owner, dev=rig.dev, api=rig.api,
                                               sandbox=rig.sandbox, reviewer=rig.reviewer, remote=rig.remote, checks=rig.checks,
                                               gate_app=tr.APP, poster=rig.poster)
        pg = PgRig(d.name)
        self.addCleanup(pg.store.close)
        pg.start()
        self.assertEqual(len(pg.poster.posts), 1)
        self.assertEqual(pg.store.job(tr.JOB)["state"], "DONE")
        json.dumps(pg.store.spend())
        self.assertIsNotNone(pg.store.job(tr.JOB)["report"])
        self.assertTrue(all(type(v) is int for v in (pg.store.spend()["total_cents"], pg.store.job(tr.JOB)["budget"])))

    def hostile_default(self):
        c = pl.Connection(_SERVER)
        c.run(f"alter database {self.db} set default_transaction_isolation = 'repeatable read';", expect_rows=False)
        c.close()

    def test_every_store_transaction_is_read_committed_even_when_the_session_default_is_repeatable_read(self):
        self.hostile_default()
        raw = self.connect()
        self.assertEqual(raw.run("show default_transaction_isolation;"), "repeatable read")      # the hostile default is real here
        s = self.store()
        with s._tx() as db:
            self.assertEqual(db.execute("select current_setting('transaction_isolation') as v").fetchone()["v"], "read committed")
        self.assertEqual(pgstore.read_provenance(self.connect)["counts"]["jobs"], 0)

    def test_disjoint_reservations_cannot_overspend_under_a_hostile_default_isolation(self):
        self.hostile_default()
        for i in range(4):                                                                      # repeated: a stale snapshot is timing dependent
            if i:
                PgCase.setUp(self)
                self.hostile_default()
            s = self.store()
            l1 = self.claim(s, job="job-1", idem="k1", owner="a")
            l2 = self.claim(s, job="job-2", idem="k2", owner="b", now=1001)
            outs = self.race([{"op": "attempt", "job": "job-1", "owner": "a", "epoch": l1.epoch, "now": 1002, "key": "1", "cents": 100},
                              {"op": "attempt", "job": "job-2", "owner": "b", "epoch": l2.epoch, "now": 1002, "key": "2", "cents": 100}])
            self.assertEqual(sorted("ok" in o for o in outs), [False, True], (i, outs))
            self.assertEqual(s.spend()["total_cents"], 100)

    def test_a_connection_that_is_not_autocommit_or_not_clean_is_refused(self):
        class NoAuto:
            autocommit = False
            closed = False

            def close(self):
                self.closed = True
        na = NoAuto()
        with self.assertRaises(AdapterDenied) as cm:
            pgstore.PgStore(lambda: na, LIM)
        self.assertEqual((cm.exception.code, na.closed), ("STORE_CONNECTION_NOT_AUTOCOMMIT", True))
        dirty = self.connect()
        dirty.run("begin isolation level repeatable read; select txid_current();", expect_rows=False)
        with self.assertRaises(AdapterDenied) as cm:
            pgstore.PgStore(lambda: dirty, LIM)
        self.assertIn(cm.exception.code, ("STORE_CONNECTION_NOT_CLEAN", pgstore.LOST))             # PostgreSQL itself refuses BEGIN ... inside a transaction
        with self.assertRaises(AdapterDenied):
            pgstore._Conn(dirty).execute("select 1")

    def test_a_driver_failure_or_uncertain_commit_discards_the_connection_with_no_retry_or_reuse(self):
        s = self.store()
        lease = self.claim(s)
        raw = s._db._raw
        real, seen = raw.cursor, []

        def cursor():
            c = real()
            ex = c.execute

            def execute(sql, args=()):
                seen.append(sql.strip().lower()[:6])
                if sql.strip().lower() == "commit":
                    raise OSError("connection reset during commit")
                return ex(sql, args)
            c.execute = execute
            return c
        raw.cursor = cursor
        with self.assertRaises(AdapterDenied) as cm:
            s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=5)
        self.assertEqual(cm.exception.code, "COMMIT_UNCERTAIN")
        self.assertEqual(seen.count("commit"), 1)                                              # not retried
        n = len(seen)
        for call in (lambda: s.job("job-1"), lambda: s.spend(), lambda: s.cancel("job-1")):
            with self.assertRaises(AdapterDenied) as cm:
                call()
            self.assertEqual(cm.exception.code, pgstore.LOST)
        self.assertEqual(s.check(lease, 1002), pgstore.LOST)                                   # check() reports a stop code instead of raising
        self.assertEqual(len(seen), n)                                                         # the dead connection is never used again
        fresh = self.store()                                                                   # a NEW connection reads the truth; nothing assumed
        self.assertIn(fresh.get_attempt("job-1", "develop", "1") is None, (True, False))


class Provenance(PgCase):
    def test_digest_is_stable_across_restart_and_activity_and_differs_per_database(self):
        s = self.store()
        first = pgstore.read_provenance(self.connect)
        self.assertRegex(first["digest"], r"^[0-9a-f]{64}$")
        lease = self.claim(s)
        s.attempt(lease, 1001, "develop", "1", provider="anthropic", cents=5)
        again = pgstore.read_provenance(self.connect)
        self.store()
        self.assertEqual(again["digest"], first["digest"])
        self.assertEqual((again["counts"]["jobs"], again["counts"]["attempts"], again["clock_high_water"]), (1, 1, 1001))
        self.assertEqual(pgstore.read_provenance(self.connect)["digest"], first["digest"])
        PgCase.n += 1
        db2 = f"t{os.getpid()}_{PgCase.n}"
        admin = pl.Connection(_SERVER)
        admin.run(f"create database {db2};", expect_rows=False)
        admin.close()
        s2 = pgstore.PgStore(lambda: pl.Connection(_SERVER, db2), LIM)
        s2.close()
        other = pgstore.read_provenance(lambda: pl.Connection(_SERVER, db2))
        self.assertNotEqual(other["digest"], first["digest"])
        self.assertEqual(other["schema_sha256"], first["schema_sha256"])

    def test_reader_is_read_only_and_refuses_a_database_that_is_not_a_coordinator(self):
        c = self.connect()
        c.run("create table meta(key text primary key, value text not null);", expect_rows=False)
        c.run("create table jobs(x int); create table attempts(x int); create table auths(x int); create table cancels(x int);", expect_rows=False)
        with self.assertRaises(AdapterDenied) as cm:
            pgstore.read_provenance(self.connect)
        self.assertEqual(cm.exception.code, "NOT_A_COORDINATOR_DATABASE")
        self.assertEqual(c.run("select count(*) from meta;"), "0")                              # nothing was written

    def test_reading_provenance_writes_nothing(self):
        self.store()
        c = self.connect()
        snap = lambda: c.run("select (select count(*) from meta)||'/'||(select count(*) from jobs)||'/'||(select count(*) from attempts);")
        before = snap()
        pgstore.read_provenance(self.connect)
        self.assertEqual(snap(), before)
        r = self.connect()
        r.run("begin read only;", expect_rows=False)
        with self.assertRaises(pl.PgError):                                                     # the reader's transaction mode forbids writes
            r.run("insert into meta values('x','y');", expect_rows=False)

    def test_digest_is_the_shape_the_activation_storage_evidence_expects(self):
        from integration import activation
        self.store()
        d = pgstore.read_provenance(self.connect)["digest"]
        cfg = tr_cfg()
        ev = {"storage": {"kind": "postgres", "lease": "advisory_lock", "provenance_sha256": d, "owner_decision_id": 1,
                          "monthly_cost_cents": 1, "isolated": True}}
        self.assertEqual(activation._storage(cfg, ev)[0], "ADVISORY")                            # shape only; never live-ready


def tr_cfg():
    from tests.test_activation import full_cfg
    return full_cfg()


class TwoProcess(PgCase):
    def test_exactly_one_of_two_processes_claims_the_same_job_or_idempotency_key(self):
        self.store()
        a = {"op": "claim", "job": "job-1", "idem": "k1", "owner": "pa", "now": 1000, "budget": 100}
        for b in ({"op": "claim", "job": "job-1", "idem": "k2", "owner": "pb", "now": 1000, "budget": 100},
                  {"op": "claim", "job": "job-2", "idem": "k1", "owner": "pb", "now": 1000, "budget": 100}):
            PgCase.setUp(self)                                                                   # fresh database for each pairing
            self.store()
            outs = self.race([a, b])
            self.assertEqual(sorted("ok" in o for o in outs), [False, True], outs)
            self.assertEqual([o["error"] for o in outs if "error" in o], ["DUPLICATE_START"])

    def test_two_processes_cannot_overspend_the_global_or_per_job_reservation(self):
        s = self.store()
        l1 = self.claim(s, job="job-1", idem="k1", owner="a")
        l2 = self.claim(s, job="job-2", idem="k2", owner="b", now=1001)
        outs = self.race([{"op": "attempt", "job": "job-1", "owner": "a", "epoch": l1.epoch, "now": 1002, "key": "1", "cents": 100},
                          {"op": "attempt", "job": "job-2", "owner": "b", "epoch": l2.epoch, "now": 1002, "key": "1", "cents": 100}])
        self.assertEqual(sorted("ok" in o for o in outs), [False, True], outs)                    # global cap 200: one 100 + buffer fits, two do not
        self.assertEqual([o["error"] for o in outs if "error" in o], ["BUDGET_EXHAUSTED"])
        self.assertEqual(s.spend()["total_cents"], 100)
        PgCase.setUp(self)
        s = self.store()
        lease = self.claim(s, budget=150)
        outs = self.race([{"op": "attempt", "job": "job-1", "owner": "a", "epoch": 1, "now": 1002, "key": "1", "cents": 100},
                          {"op": "attempt", "job": "job-1", "owner": "a", "epoch": 1, "now": 1002, "key": "2", "cents": 100}])
        self.assertEqual(sorted("ok" in o for o in outs), [False, True], outs)                    # per-job cap 150
        self.assertEqual(s.spend("job-1")["total_cents"], 100)
        outs = self.race([{"op": "attempt", "job": "job-1", "owner": "a", "epoch": 1, "now": 1003, "key": "9", "cents": 5},
                          {"op": "attempt", "job": "job-1", "owner": "a", "epoch": 1, "now": 1003, "key": "9", "cents": 5}])
        self.assertEqual(sorted("ok" in o for o in outs), [False, True], outs)                    # idempotency: one record for one key
        self.assertEqual([o["error"] for o in outs if "error" in o], ["ATTEMPT_EXISTS"])
        self.assertIsNotNone(lease)

    def test_two_processes_racing_to_take_over_an_expired_lease_yield_exactly_one_new_epoch(self):
        s = self.store()
        old = self.claim(s, now=1000)
        late = 1000 + store.LEASE_SECONDS + 5
        outs = self.race([{"op": "acquire", "job": "job-1", "owner": "pb", "now": late}, {"op": "acquire", "job": "job-1", "owner": "pc", "now": late}])
        self.assertEqual(sorted("ok" in o for o in outs), [False, True], outs)
        self.assertEqual([o["error"] for o in outs if "error" in o], ["LEASE_HELD"])
        won = next(o["ok"] for o in outs if "ok" in o)
        self.assertEqual(won[1], 2)
        self.assertEqual(s.job("job-1")["epoch"], 2)
        self.assertEqual(self.code(s.attempt, old, late + 1, "develop", "1", provider="anthropic", cents=5), "LEASE_LOST")   # the first process is fenced out


class RunnerOverPostgres(PgCase):
    def test_a_full_approved_job_runs_through_the_unchanged_runner_over_the_postgres_store(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)

        class PgRig(tr.Rig):
            def boot(rig, owner):
                from acc import runner
                from tests import effect_harness as eh
                rig.store = pgstore.PgStore(self.connect, rig.limits)
                rig.ledger = store.DurableLedger(rig.store)
                with eh.permitting():
                    rig.runner = runner.Runner(rig.store, rig.ledger, rig.clock, tr.POL, owner=owner, dev=rig.dev, api=rig.api,
                                               sandbox=rig.sandbox, reviewer=rig.reviewer, remote=rig.remote, checks=rig.checks,
                                               gate_app=tr.APP, poster=rig.poster)
        pg = PgRig(d.name)
        self.addCleanup(pg.store.close)
        pg.start()
        ref = tr.Rig(tempfile.mkdtemp())
        self.addCleanup(ref.store.close)
        ref.start()
        self.assertEqual(pg.calls(), ref.calls())
        self.assertEqual(pg.store.job(tr.JOB)["state"], ref.store.job(tr.JOB)["state"])
        self.assertEqual(pg.store.spend(), ref.store.spend())


if __name__ == "__main__":
    unittest.main()
