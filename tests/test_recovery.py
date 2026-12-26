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
from witnesslink import service

NOW = 1_800_000_000


class Death(BaseException):
    """The process dies here: nothing after this line runs, and its database connection is gone."""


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

    # -- the final adoption entry ---------------------------------------------------------------------------------------------

    def adopter(self):
        return self.store(self.connect("acc_runtime"))

    def bind_sends(self):
        """Count the writes of the final entry, whatever becomes of them."""
        sends, real, n = [], self.chain.append, len(self.sql("select 1 from coord.wlog")) + 1

        def append(gen, digest):
            if gen == n:
                sends.append(gen)
            real(gen, digest)
        self.chain.append = append
        return sends

    def interrupted_at(self, boundary):
        """Run `adopt` on a deployed-style ledger and stop it at one boundary of the final entry."""
        self.as_deployed()
        sends = self.bind_sends()
        n = len(self.sql("select 1 from coord.wlog")) + 1
        append, read, note = self.chain.append, self.chain.read_all, anchor.VolumeAnchor.append
        s = self.adopter()

        def die(*a):
            raise Death()
        if boundary == "committed, not sent":
            self.chain.append = lambda gen, digest: die() if gen == n else append(gen, digest)
        elif boundary == "sent, not read back":
            def sent(gen, digest):
                append(gen, digest)
                if gen == n:
                    die()
            self.chain.append = sent
        elif boundary == "read back, anchor not written":
            anchor.VolumeAnchor.append = lambda a, gen, digest: die()
        elif boundary == "anchor written, not marked":
            def noted(a, gen, digest):
                note(a, gen, digest)
                die()
            anchor.VolumeAnchor.append = noted
        elif boundary in ("mark fails", "commit uncertain"):
            def kill():
                self.sql("select pg_terminate_backend(pid) from pg_stat_activity where datname='%s' and usename='acc_runtime'"
                         % self.db, db="postgres")
            if boundary == "mark fails":
                def noted(a, gen, digest):
                    note(a, gen, digest)
                    kill()
                anchor.VolumeAnchor.append = noted
            else:
                execute, marked = s._db.execute, []

                def killing(sql, args=()):
                    if sql == "commit" and marked:
                        kill()
                    r = execute(sql, args)
                    if sql.startswith("update wlog set state='DONE'"):
                        marked.append(1)
                    return r
                s._db.execute = killing
        try:
            with self.assertRaises((Death, AdapterDenied)):
                s.adopt()
        finally:
            anchor.VolumeAnchor.append, self.chain.append = note, append
        s.close()
        return n, sends

    BOUNDARIES = {"committed, not sent": 0, "sent, not read back": 1, "read back, anchor not written": 1,
                  "anchor written, not marked": 1, "mark fails": 1, "commit uncertain": 1}

    def reconciles(self, boundary, sent_before):
        n, sends = self.interrupted_at(boundary)
        self.assertEqual(len(sends), sent_before)
        before = self.sql("select gen, hash, state from coord.wlog order by gen")
        self.assertEqual(before[-1][2], "PENDING_WITNESS")
        self.assert_admits_nothing(self.open(), "ADOPTION_UNFINISHED")
        self.assertEqual(self.sql("select count(*) from coord.whalt")[0][0], 0)          # not latched: it can be finished
        again = self.bind_sends_at(n)
        self.adopter().adopt()
        self.assertEqual(len(again), 1 - sent_before)                   # sent only if the chain showed it was never received
        after = self.sql("select gen, hash, state from coord.wlog order by gen")
        self.assertEqual(after, before[:-1] + [(n, before[-1][1], "DONE")])                 # nothing reset or added
        self.assertEqual(self.chain.entries, [(g, h) for g, h, _ in after])
        s, halt = self.open()
        self.assertIsNone(halt)
        self.assertTrue(s.is_cancelled("job-45"))
        self.denied("DUPLICATE_START", self.claim, s, "job-44")

    def bind_sends_at(self, n):
        sends, real = [], self.chain.append

        def append(gen, digest):
            if gen == n:
                sends.append(gen)
            real(gen, digest)
        self.chain.append = append
        return sends

    def test_interrupted_after_the_commit_before_the_send(self):
        self.reconciles("committed, not sent", 0)

    def test_interrupted_after_the_send_before_the_read_back(self):
        self.reconciles("sent, not read back", 1)

    def test_interrupted_after_the_read_back_before_the_anchor(self):
        self.reconciles("read back, anchor not written", 1)

    def test_interrupted_after_the_anchor_before_the_mark(self):
        self.reconciles("anchor written, not marked", 1)

    def test_the_mark_itself_fails(self):
        self.reconciles("mark fails", 1)

    def test_the_final_commit_is_uncertain(self):
        self.reconciles("commit uncertain", 1)

    def test_an_uncertain_answer_is_settled_only_by_reading(self):
        self.as_deployed()
        n = len(self.sql("select 1 from coord.wlog")) + 1
        real_read, real_append = self.chain.read_all, self.chain.append
        for fault in ("refused", "dropped"):                             # not applied, whatever the writer was told
            self.chain.append = lambda g, d, fault=fault: self.faulty(fault, real_append, g, d, n)
            self.denied("ADOPTION_UNFINISHED", self.adopter().adopt)
            self.assertEqual(len(self.chain.entries), n - 1)
        reads = []

        def blind(gen, digest):
            real_append(gen, digest)
            if gen == n:
                self.chain.down = True                                   # applied; the writer cannot see it
        self.chain.append = blind
        self.denied("ADOPTION_UNFINISHED", self.adopter().adopt)
        self.chain.down = False
        sends = self.bind_sends_at(n)
        self.adopter().adopt()
        self.assertEqual((sends, len(self.chain.entries)), ([], n))
        self.denied("ALREADY_ADOPTED", self.adopter().adopt)

    def faulty(self, fault, real, gen, digest, n):
        if gen == n:
            self.chain.fail_append = fault
        try:
            real(gen, digest)
        finally:
            self.chain.fail_append = None

    def test_a_lost_answer_is_resolved_in_the_same_run(self):
        self.as_deployed()
        n = len(self.sql("select 1 from coord.wlog")) + 1
        real = self.chain.append
        self.chain.append = lambda g, d: self.faulty("lost", real, g, d, n)
        self.adopter().adopt()
        self.assertEqual(self.sql("select state from coord.wlog order by gen desc limit 1")[0][0], "DONE")
        self.assertEqual(len(self.chain.entries), n)

    def test_reconciliation_refuses_a_chain_or_anchor_that_is_not_this_ledgers(self):
        n, _ = self.interrupted_at("committed, not sent")
        sends = self.bind_sends_at(n)
        self.chain.entries.append((n, "d" * 64))
        self.denied("ADOPTION_CONFLICT", self.adopter().adopt)
        self.chain.entries.pop()
        short = self.chain.entries.pop()
        self.denied("ADOPTION_CONFLICT", self.adopter().adopt)
        self.chain.entries.append(short)
        with open(self.anchor, "rb") as f:
            good = f.read()
        with open(self.anchor, "wb") as f:
            f.write(good.split(b"\n")[0] + b"\n")
        self.denied("ANCHOR_DISAGREES", self.adopter().adopt)
        self.assertEqual(self.sql("select state from coord.wlog order by gen desc limit 1")[0][0], "PENDING_WITNESS")
        self.assertEqual(sends, [n])                                     # the anchor was judged after the one send
        with open(self.anchor, "wb") as f:
            f.write(good)
        self.adopter().adopt()
        self.assertEqual(sends, [n])

    def test_two_reconciliations_at_once_send_the_entry_once(self):
        n, _ = self.interrupted_at("committed, not sent")
        sends, got = self.bind_sends_at(n), []
        stores = [self.adopter(), self.adopter()]

        def go(s):
            try:
                s.adopt()
                got.append("ok")
            except AdapterDenied as e:
                got.append(e.code)
        ts = [threading.Thread(target=go, args=(s,)) for s in stores]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(sends, [n])
        self.assertIn(sorted(got), (["ALREADY_ADOPTED", "ok"], ["ok", "ok"]))

    # -- holds ----------------------------------------------------------------------------------------------------------------

    def running_job(self):
        s, _ = self.open()
        lease = s.claim("job-1", "k1", "w", NOW, contract_sha256="c" * 64, timeout_seconds=3600, budget_cents=150)
        s.attempt(lease, NOW, "develop", "1", provider="anthropic", cents=60)
        self.assertIsNone(s.check(lease, NOW))
        return s, lease

    def test_a_hold_stops_a_running_job_and_every_later_admission_and_keeps_its_cost(self):
        s, lease = self.running_job()
        self.assertTrue(service.hold(self.chain))
        self.assertEqual(s.check(lease, NOW), "OPERATOR_HOLD")          # the step check of running work
        self.denied("OPERATOR_HOLD", s.attempt, lease, NOW, "review", "1", provider="openai", cents=10)
        self.denied("OPERATOR_HOLD", self.claim, s, "job-2")
        s.finish_attempt(lease, NOW, "develop", "1", result={"ok": True}, actual_cents=25)     # what ran is still recorded
        self.assertEqual(s.spend()["total_cents"], 25)
        with self.assertRaises(AdapterDenied):
            s.seal()
        s.close()
        self.assert_admits_nothing(self.open(), "OPERATOR_HOLD")

    def test_a_hold_denies_the_very_next_admission_by_name(self):
        s, lease = self.running_job()
        self.assertTrue(service.hold(self.chain))
        self.denied("OPERATOR_HOLD", s.attempt, lease, NOW, "review", "1", provider="openai", cents=10)
        self.assertEqual(s.integrity_halt(), "OPERATOR_HOLD")
        self.assertEqual(s.spend()["total_cents"], 60)

    def test_a_hold_that_lands_during_an_admission_refuses_it(self):
        s, _ = self.open()
        lease = self.claim(s)
        real, calls = self.chain.append, []

        def append(gen, digest):
            calls.append(gen)
            if len(calls) == 2:                                          # between the attempt entry and its effect start
                self.chain.append = real
                service.hold(self.chain)
            real(gen, digest)
        self.chain.append = append
        with self.assertRaises(AdapterDenied):
            s.attempt(lease, NOW, "develop", "1", provider="anthropic", cents=60)
        self.assertNotIn("EFFECT_STARTED", [r[0] for r in self.sql("select state from coord.wlog")])
        self.assertEqual(s.spend()["total_cents"], 60)

    def test_no_restore_and_no_grant_gets_past_a_hold(self):
        s, _ = self.open()
        self.claim(s)
        snap = self.snapshot()
        s = self.store_session_of(s)
        self.chain.down = True
        self.denied("STOP_NOT_DURABLE", s.cancel, "job-1")
        with self.assertRaises(wp.WitnessUnavailable):
            service.hold(self.chain)                                    # no false "held" during an outage
        s.close()
        self.chain.down = False
        self.restore(snap)                                              # the refused cancel is gone
        self.assertTrue(service.hold(self.chain))                       # the operator repeats the stop as a hold
        for grant in (None, self.grant()):
            s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest, self.chain, grant)
            self.addCleanup(s.close)
            self.assertEqual(halt, "OPERATOR_HOLD")
        self.restore(snap)
        self.assert_admits_nothing(self.open(), "OPERATOR_HOLD")

    def test_a_hold_is_recorded_once_follows_a_racing_writer_and_is_read_not_assumed(self):
        real = self.chain.append

        def raced(gen, digest):
            self.chain.append = real
            real(gen, "e" * 64)                                          # someone else takes the generation
            real(gen, digest)
        self.chain.append = raced
        n = len(self.chain.entries)
        self.assertTrue(service.hold(self.chain))
        self.assertEqual(len(self.chain.entries), n + 2)
        self.assertTrue(service.hold(self.chain))
        self.assertEqual(len(self.chain.entries), n + 2)
        del self.chain.entries[n:]
        self.chain.fail_append = "dropped"
        self.assertFalse(service.hold(self.chain))
        self.chain.fail_append = "lost"
        self.assertTrue(service.hold(self.chain))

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
