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
from tests import chain_mock
from tests import test_dispatch as td
from witness import protocol as wp
from witness import wire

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
        self.denied("STOP_NOT_DURABLE", s.cancel, "job-1")          # never acknowledged as done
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

    def test_a_stop_the_witness_cannot_record_is_reported_as_not_accepted(self):
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        snap = self.snapshot()
        outside = self.store(self.connect("acc_runtime"))
        self.chain.down = True
        self.denied("STOP_NOT_DURABLE", outside.cancel, "job-1")
        self.assertTrue(outside.is_cancelled("job-1"))              # still in force here
        outside.close()
        self.chain.down = False
        self.assert_admits_nothing(self.open(), "CANCEL_UNWITNESSED")
        # the boundary: a restore removes a stop that was never accepted. Its sender was told so and must send it again
        self.restore(snap)
        self.assertIsNone(self.open()[1])

    def test_a_stop_from_a_process_with_no_session_is_recorded_and_cannot_be_restored_away(self):
        s, _ = self.open()
        self.claim(s)
        self.stop(s)
        snap = self.snapshot()
        outside = self.store(self.connect("acc_runtime"))
        outside.cancel("job-1")
        outside.cancel("job-1")                                     # repeating an accepted stop is accepted
        outside.close()
        s, halt = self.open()
        self.assertIsNone(halt)
        self.assertTrue(s.is_cancelled("job-1"))
        self.stop(s)
        self.restore(snap)
        self.assert_admits_nothing(self.open(), "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")

    def test_an_operator_halt_the_witness_cannot_record_says_so(self):
        s, _ = self.open()
        self.chain.fail_append = "refused"
        self.denied("STOP_NOT_DURABLE", s.halt, "MANUAL")
        self.assertEqual(s.integrity_halt(), "OPERATOR_MANUAL")

    # -- recovery grants ---------------------------------------------------------------------------------------------------

    def grant(self, head=None, ttl=600, key=chain_mock.RECOVERY_KEY, now=NOW):
        gen, digest = head or self.chain.entries[-1]
        return wire.sign_grant(key, gen, digest, now + ttl)

    def crashed_after_claim_and_stop(self):
        s, _ = self.open()
        self.claim(s)
        self.claim(s, "job-2")
        s.cancel("job-2")
        lease = s.claim("job-3", "k3", "w", NOW, contract_sha256="c" * 64, timeout_seconds=3600, budget_cents=100)
        s.attempt(lease, NOW, "develop", "1", provider="anthropic", cents=40)
        s.finish_attempt(lease, NOW, "develop", "1", result={"ok": True}, actual_cents=25)
        return s                                                     # never sealed

    def test_a_grant_unseals_exactly_that_head_once_and_keeps_the_ledger(self):
        self.crashed_after_claim_and_stop().close()
        self.assert_admits_nothing(self.open(), "UNSEALED_SESSION")
        before, grant = self.rows(), self.grant()
        s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest, self.chain, grant)
        self.addCleanup(s.close)
        self.assertIsNone(halt)
        self.assertEqual(self.rows(), before + ["recover", "open"])
        self.assertEqual(s.spend()["total_cents"], 25)
        self.assertTrue(s.is_cancelled("job-2"))
        self.denied("DUPLICATE_START", self.claim, s)
        s.close()                                                    # crash again: the used grant is worthless
        s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest, self.chain, grant)
        self.addCleanup(s.close)
        self.assertEqual(halt, "RECOVERY_REFUSED")
        self.denied("NOT_STARTED", self.claim, s, "job-9")

    def test_a_forged_expired_long_lived_or_stale_grant_is_refused_and_writes_nothing(self):
        stale = self.grant()                                         # names the head before the session
        self.crashed_after_claim_and_stop().close()
        head = list(self.chain.entries)
        for bad in (stale, self.grant(key=bytes(32)), self.grant(ttl=-1), self.grant(ttl=wire.GRANT_MAX_TTL + 1),
                    self.grant(head=(head[-1][0], "0" * 64)), "yes", "1.2.3.4"):
            s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest, self.chain, bad)
            self.addCleanup(s.close)
            self.assertEqual(halt, "RECOVERY_REFUSED", bad[:20])
        self.assertEqual(self.chain.entries, head)

    def test_a_grant_cannot_restore_lost_state_or_settle_an_unknown_one(self):
        snap = self.snapshot()
        self.crashed_after_claim_and_stop().close()
        self.restore(snap)                                           # database and anchor behind the chain
        s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest, self.chain, self.grant())
        self.addCleanup(s.close)
        self.assertEqual(halt, "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")
        self.assertNotIn("recover", self.rows())

    def test_a_grant_is_not_used_while_an_outcome_is_unknown(self):
        s, _ = self.open()
        lease = self.claim(s)
        s.attempt(lease, NOW, "develop", "1", provider="anthropic", cents=60)
        s.close()
        head = list(self.chain.entries)
        s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest, self.chain, self.grant())
        self.addCleanup(s.close)
        self.assertEqual((halt, self.chain.entries), ("UNRESOLVED_AT_RESTART", head))
        self.assertEqual(s.spend()["total_cents"], 60)

    def test_a_death_between_the_grant_and_its_ledger_row_is_completed_not_latched(self):
        self.crashed_after_claim_and_stop().close()
        self.chain.recover(self.grant())                             # the service wrote it; the coordinator died
        s, halt = self.open()
        self.assertIsNone(halt)
        self.assertEqual(self.rows()[-2:], ["recover", "open"])

    def test_a_recovered_successor_fences_the_session_it_replaced(self):
        first = self.crashed_after_claim_and_stop()                  # not actually dead
        s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest, self.chain, self.grant())
        self.addCleanup(s.close)
        self.assertIsNone(halt)
        self.denied("SESSION_SUPERSEDED", self.claim, first, "job-9")
        self.denied("SESSION_SUPERSEDED", first.seal)
        self.claim(s, "job-9")

    # -- adoption of a ledger that already exists ----------------------------------------------------------------------------

    def as_deployed(self):
        """A ledger written the way the running service writes it (local anchor only, no chain), with work and a stop in it."""
        self.sql("delete from coord.wlog")                           # as an administrator: back to before adoption
        self.chain.entries.clear()
        with open(self.anchor, "w") as f:
            f.write("acc-anchor %s\n" % self.digest)
        old = pgwitness.WitnessedPgStore(self.connect("acc_runtime"), coordinator.LIMITS, anchor.VolumeAnchor(self.anchor, self.digest),
                                         provenance_digest=self.digest)
        self.addCleanup(old.close)
        old._started = True                                          # the deployed code admits on the anchor
        self.claim(old, "job-44")
        self.claim(old, "job-45")
        old.cancel("job-45")
        old.close()

    def test_adoption_keeps_every_entry_and_can_be_resumed(self):
        self.as_deployed()
        before = self.sql("select gen, hash from coord.wlog order by gen")
        self.assert_admits_nothing(self.open(), "WITNESS_NOT_BOUND")
        self.assertEqual(self.chain.entries, [])                     # starting never adopts
        append, seen = self.chain.append, []

        def interrupted(gen, digest):
            if seen:
                raise wp.WitnessUnavailable()
            seen.append(gen)
            append(gen, digest)
        self.chain.append = interrupted
        self.denied("WITNESS_UNAVAILABLE", self.store(self.connect("acc_runtime")).adopt)
        self.assert_admits_nothing(self.open(), "WITNESS_NOT_BOUND")  # half done: denied, not latched
        self.chain.append = append
        self.store(self.connect("acc_runtime")).adopt()
        self.assertEqual(self.chain.entries[:len(before)], [tuple(r) for r in before])
        self.denied("ALREADY_ADOPTED", self.store(self.connect("acc_runtime")).adopt)
        s, halt = self.open()
        self.assertIsNone(halt)
        self.assertTrue(s.is_cancelled("job-45"))
        self.denied("DUPLICATE_START", self.claim, s, "job-44")

    def test_adoption_refuses_a_halted_unresolved_or_disagreeing_ledger_and_a_foreign_chain(self):
        def refused(code):
            self.denied(code, self.store(self.connect("acc_runtime")).adopt)
        self.as_deployed()
        self.chain.entries.append((1, "a" * 64))
        refused("WITNESS_NOT_EMPTY")
        self.chain.entries.clear()
        with open(self.anchor, "rb") as f:
            good = f.read()
        with open(self.anchor, "wb") as f:
            f.write(good.split(b"\n")[0] + b"\n")
        refused("ANCHOR_DISAGREES")
        with open(self.anchor, "wb") as f:
            f.write(good)
        self.sql("update coord.wlog set state='AMBIGUOUS' where gen=1")
        refused("LEDGER_NOT_CLEAN")
        self.sql("update coord.wlog set state='DONE' where gen=1")
        self.sql("insert into coord.cancels values('job-99')")        # a stop that never reached the ledger's chain
        refused("LEDGER_NOT_CLEAN")
        self.sql("delete from coord.cancels where job_id='job-99'")
        self.sql("insert into coord.whalt values(1,'X')")
        refused("LEDGER_NOT_CLEAN")
        self.assertEqual(self.chain.entries, [])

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
        self.assert_admits_nothing(self.open(), "UNRESOLVED_AT_RESTART")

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
