"""Recovery admission: what a restore of this service's own volumes can and cannot undo. Needs ACC_PG_DRIVER=psycopg, else UNRUN.

A "paired restore" puts BOTH the database and the anchor back to one snapshot; the independent chain is never restored."""
import contextlib
import dataclasses
import io
import threading
import unittest

from acc import anchor, pgwitness
from acc.agent import AdapterDenied
from deploy import coordinator
from tests import test_dispatch as td
from witness import protocol as wp
from witness import recovery

NOW = 1_800_000_000


@unittest.skipUnless(td.REAL and td.pl.shared(), "UNRUN: needs ACC_PG_DRIVER=psycopg and a local PostgreSQL")
class Recovery(td.Harness):
    def setUp(self):
        super().setUp()
        self.addCleanup(lambda: [self.sql("drop database if exists %s with (force)" % d, db="postgres") for d in self.snaps])
        self.snaps = []

    # -- helpers ----------------------------------------------------------------------------------------------------------

    def snapshot(self):
        name = "%s_s%d" % (self.db, len(self.snaps))
        self.snaps.append(name)
        self.sql("select pg_terminate_backend(pid) from pg_stat_activity where datname='%s'" % self.db, db="postgres")
        self.sql("create database %s template %s" % (name, self.db), db="postgres")
        with open(self.anchor, "rb") as f:
            return name, f.read()

    def restore(self, snap, database=True, anchor_file=True):
        name, data = snap
        if database:
            self.sql("drop database %s with (force)" % self.db, db="postgres")
            self.sql("create database %s template %s" % (self.db, name), db="postgres")
        if anchor_file:
            with open(self.anchor, "wb") as f:
                f.write(data)

    def claim(self, s, job="job-1"):
        return s.claim(job, "key-" + job, "w", NOW, contract_sha256="c" * 64, timeout_seconds=3600, budget_cents=150)

    def denied(self, code, fn, *a, **k):
        with self.assertRaises(AdapterDenied) as cm:
            fn(*a, **k)
        self.assertEqual(cm.exception.code, code)

    def assert_admits_nothing(self, halt, expected):
        s, got = halt
        self.assertEqual(got, expected)
        with self.assertRaises(AdapterDenied):
            self.claim(s, "job-9")

    def rows(self):
        return [r[0] for r in self.sql("select kind from coord.wlog order by gen")]

    # -- rollback ---------------------------------------------------------------------------------------------------------

    def test_the_reproduced_blocker_the_local_pair_alone_cannot_see_a_paired_restore_and_admits_nothing(self):
        snap = self.snapshot()
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        self.restore(snap)
        rows = self.sql("select gen, kind, job, key, cents, prev, hash, state, session from coord.wlog order by gen")
        local = anchor.VolumeAnchor(self.anchor, self.digest)
        self.assertIsNone(wp.check_consistency(rows, local.read_all()))              # the pair agrees with itself
        s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest)
        self.addCleanup(s.close)
        self.assertEqual(halt, "PROVENANCE_UNATTESTED")
        for attested in (True, False, "yes"):
            self.assertEqual(s.start(attested), "PROVENANCE_UNATTESTED")
        self.denied("NOT_STARTED", self.claim, s)

    def test_database_only_rollback(self):
        snap = self.snapshot()
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        self.restore(snap, anchor_file=False)
        self.assert_admits_nothing(self.open(), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")

    def test_anchor_only_rollback(self):
        snap = self.snapshot()
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        self.restore(snap, database=False)
        self.assert_admits_nothing(self.open(), "ANCHOR_DISAGREES")

    def test_paired_rollback_past_a_session(self):
        snap = self.snapshot()
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        self.restore(snap)
        self.assert_admits_nothing(self.open(), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")
        self.assert_admits_nothing(self.open(), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")  # sticky

    def test_paired_restore_to_the_latest_sealed_state_is_that_state(self):
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        self.restore(self.snapshot())
        s, halt = self.open()
        self.assertIsNone(halt)
        self.denied("DUPLICATE_START", self.claim, s)

    def test_a_cancel_during_an_outage_survives_a_paired_restore_taken_before_it(self):
        s, _ = self.open()
        self.claim(s)
        snap = self.snapshot()                                     # equals the independent head: nothing witnessed follows
        s = self.store_session_of(s)
        self.chain.down = True
        s.cancel("job-1")
        self.assertEqual(s.integrity_halt(), "CANCEL_UNWITNESSED")
        self.denied("CANCEL_UNWITNESSED", s.seal)
        s.close()
        self.chain.down = False
        self.restore(snap)                                         # the cancel is now gone from both volumes
        self.assertEqual(self.sql("select count(*) from coord.cancels")[0][0], 0)
        self.assert_admits_nothing(self.open(), "UNSEALED_SESSION")
        self.assert_admits_nothing(self.open(), "UNSEALED_SESSION")

    def store_session_of(self, s):
        """The snapshot had to disconnect the running process; reconnect it in place, keeping its session."""
        fresh = self.store(self.connect("acc_runtime"))
        fresh._started = True
        return fresh

    def test_a_witnessed_cancel_cannot_be_restored_away(self):
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        snap = self.snapshot()
        s, _ = self.open()
        s.cancel("job-1")
        self.stop(s)
        self.restore(snap)
        self.assert_admits_nothing(self.open(), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")

    def test_KNOWN_GAP_a_stop_written_with_no_session_open_while_the_witness_is_down_can_be_restored_away(self):
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        snap = self.snapshot()
        outside = self.store(self.connect("acc_runtime"))          # never started; the coordinator process has no such command
        self.chain.down = True
        outside.cancel("job-1")
        outside.close()
        self.chain.down = False
        self.restore(snap)
        _, halt = self.open()
        self.assertIsNone(halt)                                    # NOT detected: documented in the PR, not solved

    # -- the witness itself ------------------------------------------------------------------------------------------------

    def test_a_stale_reading_cannot_admit_because_the_open_entry_needs_the_live_head(self):
        snap = self.snapshot()
        old = list(self.chain.entries)
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        self.restore(snap)
        self.chain.stale = old
        self.assert_admits_nothing(self.open(), "WITNESS_REJECTED")

    def test_a_forged_identity_or_chain_is_refused(self):
        real = self.chain.pin
        for field, value in (("writer_app_id", 1), ("genesis", "0" * 40), ("ref", "refs/heads/main"), ("repo", "a/b")):
            self.chain.pin = dataclasses.replace(real, **{field: value})
            self.assert_admits_nothing(self.open(), "WITNESS_NOT_ATTESTED")
        for fake in (True, None, dataclasses.astuple(real)):
            self.chain.pin = fake
            self.assert_admits_nothing(self.open(), "WITNESS_NOT_ATTESTED")
        self.chain.pin = real
        self.assertEqual(self.rows(), ["bind"])                    # nothing was written by any of them
        self.chain.entries[0] = (1, "f" * 64)
        self.assert_admits_nothing(self.open(), "WITNESS_MISMATCH")

    def test_a_chain_and_anchor_forged_together_still_disagree_with_the_database(self):
        self.chain.entries[0] = (1, "f" * 64)
        with open(self.anchor, "w") as f:
            f.write("acc-anchor %s\n1 %s\n" % (self.digest, "f" * 64))
        self.assert_admits_nothing(self.open(), "WITNESS_MISMATCH")

    def test_an_unavailable_witness_denies_without_latching(self):
        self.chain.down = True
        self.assert_admits_nothing(self.open(), "WITNESS_NOT_ATTESTED")
        self.chain.down = False
        self.assertIsNone(self.open()[1])

    def test_an_append_with_an_unknown_outcome_halts_for_good(self):
        self.chain.fail_append = "lost"
        self.assert_admits_nothing(self.open(), "WITNESS_UNAVAILABLE")
        self.chain.fail_append = None
        self.assert_admits_nothing(self.open(), "WITNESS_UNAVAILABLE")

    def test_an_append_that_does_not_read_back_halts(self):
        self.chain.fail_append = "dropped"
        s, halt = self.open()
        self.assertIn(halt, ("WITNESS_UNAVAILABLE", "WITNESS_READBACK_MISMATCH"))
        self.denied("NOT_STARTED", self.claim, s)

    def test_binding_is_explicit_once_and_commits_to_the_provenance(self):
        self.denied("DATABASE_NOT_UNUSED", self.store(self.connect("acc_runtime")).bind)
        self.assertEqual(self.sql("select key from coord.wlog where gen=1")[0][0], "bind:" + self.digest)
        self.sql("delete from coord.wlog")                          # as an administrator: an unbound database, empty chain
        self.chain.entries.clear()
        with open(self.anchor, "w") as f:
            f.write("acc-anchor %s\n" % self.digest)
        self.assert_admits_nothing(self.open(), "WITNESS_NOT_BOUND")
        self.assertEqual(self.chain.entries, [])                     # starting never binds
        self.chain.entries.append((1, "a" * 64))
        self.denied("WITNESS_UNAVAILABLE", self.store(self.connect("acc_runtime")).bind)

    # -- sessions, reservations, settlement --------------------------------------------------------------------------------

    def test_a_second_process_is_refused_and_does_not_disturb_the_first(self):
        first, _ = self.open()
        lease = self.claim(first)
        before = self.rows()
        self.assert_admits_nothing(self.open(), "UNSEALED_SESSION")
        self.assertEqual(self.rows(), before)
        first.attempt(lease, NOW, "develop", "1", provider="anthropic", cents=60)

    def test_an_outage_during_a_reservation_keeps_it_counted_starts_nothing_and_is_not_resumed(self):
        s, _ = self.open()
        lease = self.claim(s)
        self.chain.down = True                                      # down before: nothing is even reserved
        self.denied("WITNESS_UNAVAILABLE", s.attempt, lease, NOW, "develop", "1", provider="anthropic", cents=60)
        self.assertEqual(s.spend()["total_cents"], 0)
        s.close()
        self.chain.down = False
        self.sql("delete from coord.whalt")                        # administrator, so the second half starts clean
        s = self.store_session_of(s)
        self.chain.fail_append = "refused"                          # fails between the reservation and its witness
        self.denied("WITNESS_UNAVAILABLE", s.attempt, lease, NOW, "develop", "1", provider="anthropic", cents=60)
        self.assertEqual(s.spend()["total_cents"], 60)
        self.assertEqual(self.sql("select count(*) from coord.wlog where state='EFFECT_STARTED'")[0][0], 0)
        self.denied("WITNESS_UNAVAILABLE", s.seal)
        s.close()
        self.chain.fail_append = None
        self.assert_admits_nothing(self.open(), "WITNESS_UNAVAILABLE")

    def test_two_reservations_cannot_exceed_the_limit(self):
        s, _ = self.open()
        lease = s.claim("job-1", "k", "w", NOW, contract_sha256="c" * 64, timeout_seconds=3600, budget_cents=100)
        s.attempt(lease, NOW, "develop", "1", provider="anthropic", cents=60)
        with self.assertRaises(AdapterDenied):
            s.attempt(lease, NOW, "review", "1", provider="openai", cents=60)
        self.assertEqual(s.spend()["total_cents"], 60)

    def test_an_unknown_settlement_cannot_be_sealed_or_restored_away(self):
        s, _ = self.open()
        lease = self.claim(s)
        s.attempt(lease, NOW, "develop", "1", provider="anthropic", cents=60)
        snap = self.snapshot()
        s = self.store_session_of(s)
        self.chain.down = True
        s.mark_ambiguous(lease, NOW, "develop", "1")
        with self.assertRaises(AdapterDenied):
            s.seal()
        s.close()
        self.chain.down = False
        self.restore(snap)
        self.assert_admits_nothing(self.open(), "UNSEALED_SESSION")

    def test_a_crash_is_not_resumed_and_a_requested_stop_seals(self):
        s, _ = self.open()
        stop = threading.Event()
        stop.set()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(coordinator.run(s, self.read, td.POL, (5,), stop), 0)
        self.assertIn("sealed", out.getvalue())
        s.close()
        s, halt = self.open()
        self.assertIsNone(halt)
        s.close()                                                  # killed: no seal
        self.assert_admits_nothing(self.open(), "UNSEALED_SESSION")

    def test_without_a_configured_witness_the_service_refuses_to_serve(self):
        env = {"ACC_DATABASE_URL": "postgresql://unused", "ACC_ANCHOR_PATH": self.anchor, "ACC_PROVENANCE_SHA256": self.digest,
               "ACC_READONLY_TOKEN": "t", "ACC_DISPATCH_ISSUES": "5"}
        self.assertIsNone(coordinator.independent_witness(env))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(coordinator.main(["c", "serve"], env), 1)
        self.assertIn("RECOVERY_WITNESS_NOT_CONFIGURED", out.getvalue())


if __name__ == "__main__":
    unittest.main()
