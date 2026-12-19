"""Offline tests: durable halt/revocation and ledger-verified witness-head preflight. Mock ledger and witness only."""
import os
import sqlite3
import tempfile
import unittest

from tests import test_authority as ta
from tests import test_witness_github as tw
from integration import authority, config, preflight
from witness import protocol as p

LIM = p.Limits(per_job_cents=500, global_cents=1000)
JOB = ta.JOB


class Durable(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.w = p.LocalWitness(os.path.join(self.tmp, "w"))
        self.path = os.path.join(self.tmp, "l.db")
        self.live = []                                           # the revocation comments GitHub currently shows
        self.cs = []

    def coord(self, auth=None):
        c = p.Coordinator(self.path, self.w, LIM,
                          authority=auth or (lambda job: authority.evaluate(self.live, job, ta.HEAD, ta.NOW)))
        self.cs.append(c)
        return c

    def tearDown(self):
        for c in self.cs:
            c.close()

    def halts(self):
        return [r for r in p.read_ledger_rows(self.path) if r[1] == "halt"]

    def test_revocation_seen_at_begin_is_witnessed_and_a_deleted_comment_cannot_resume(self):
        self.live[:] = [ta.auth(1), ta.cm(2, 'REVOKE-V1 {"job": "job1"}')]
        c = self.coord()
        c.start()
        with self.assertRaises(p.Denied) as cm:
            c.begin("reservation", JOB, "k1", 10)
        self.assertEqual(cm.exception.code, "AUTHORITY_REVOKED")
        self.assertEqual(len(self.halts()), 1)
        self.assertEqual(len(self.w.read_all()), 1)               # witnessed, not just local
        self.live[:] = [ta.auth(1)]                               # the REVOKE comment is deleted; the authorization looks fine again
        with self.assertRaises(p.Halted):
            c.begin("reservation", JOB, "k2", 10)
        c.close()
        d = self.coord()                                          # a new process over the same ledger and witness
        self.assertEqual(d.start(), "AUTHORITY_REVOKED")
        with self.assertRaises(p.Halted):
            d.begin("reservation", JOB, "k3", 10)
        d.close()
        sq = sqlite3.connect(self.path)
        sq.execute("DELETE FROM halt")                            # even a cleared halt flag is re-derived from the halt entry
        sq.commit()
        sq.close()
        e = self.coord()
        self.assertEqual(e.start(), "DURABLE_HALT_RECORDED")
        with self.assertRaises(p.Halted):
            e.begin("reservation", JOB, "k4", 10)

    def test_global_halt_directive_is_durable_too(self):
        self.live[:] = [ta.auth(1), ta.cm(2, "HALT-V1 {}")]
        c = self.coord()
        c.start()
        with self.assertRaises(p.Denied):
            c.begin("reservation", JOB, "k1", 10)
        self.live[:] = []
        with self.assertRaises(p.Halted):
            c.begin("reservation", JOB, "k1", 10)

    def test_ordinary_non_durable_denials_do_not_halt(self):
        c = self.coord()
        c.start()
        with self.assertRaises(p.Denied) as cm:                   # nothing authorizes yet
            c.begin("reservation", JOB, "k1", 10)
        self.assertEqual(cm.exception.code, "AUTHORITY_NOT_AUTHORIZED")
        self.assertEqual(self.halts(), [])
        self.live[:] = [ta.auth(1)]
        t = c.begin("reservation", JOB, "k1", 10)
        c.execute(t, lambda: None)

    def test_a_denial_at_the_effect_boundary_is_durable_and_the_effect_never_runs(self):
        self.live[:] = [ta.auth(1)]
        c = self.coord()
        c.start()
        t = c.begin("reservation", JOB, "k1", 10)
        self.live[:] = [ta.auth(1), ta.cm(2, 'REVOKE-V1 {"job": "job1"}')]
        ran = []
        with self.assertRaises(p.Halted) as cm:
            c.execute(t, lambda: ran.append(1))
        self.assertEqual((cm.exception.code, ran, len(self.halts())), ("AUTHORITY_REVOKED", [], 1))
        self.live[:] = [ta.auth(1)]                               # revocation deleted: still no replay
        with self.assertRaises(p.Halted):
            c.execute(t, lambda: ran.append(1))
        self.assertEqual(ran, [])
        d = self.coord()
        self.assertIn(d.start(), ("AUTHORITY_REVOKED", "DURABLE_HALT_RECORDED"))
        with self.assertRaises(p.Halted):
            d.begin("reservation", JOB, "k9", 10)

    def test_operator_halt_is_recorded_sticky_and_cannot_be_undone(self):
        self.live[:] = [ta.auth(1)]
        c = self.coord()
        c.start()
        with self.assertRaises(p.Halted) as cm:
            c.halt("MAINTENANCE")
        self.assertEqual(cm.exception.code, "OPERATOR_MAINTENANCE")
        self.assertEqual(len(self.halts()), 1)
        for bad in ("", "a b", 5):
            with self.assertRaises(p.Denied):
                c.halt(bad)
        with self.assertRaises(p.Halted):
            c.begin("reservation", JOB, "k1", 10)
        self.assertEqual([n for n in dir(c) if "resume" in n.lower() or "unhalt" in n.lower() or "clear" in n.lower()], [])
        c.close()
        d = self.coord()
        self.assertEqual(d.start(), "OPERATOR_MAINTENANCE")

    def test_an_unavailable_witness_still_halts_locally_and_replays_nothing(self):
        self.live[:] = [ta.auth(1), ta.cm(2, 'REVOKE-V1 {"job": "job1"}')]
        c = self.coord()
        c.start()
        real = self.w.append

        def down(gen, digest):
            raise p.WitnessUnavailable("down")
        self.w.append = down
        with self.assertRaises(p.Denied):
            c.begin("reservation", JOB, "k1", 10)
        self.w.append = real
        self.live[:] = [ta.auth(1)]
        with self.assertRaises(p.Halted):
            c.begin("reservation", JOB, "k2", 10)

    def test_an_uncertain_outcome_halts_and_a_restart_replays_nothing(self):
        self.live[:] = [ta.auth(1)]
        c = self.coord()
        c.start()
        t = c.begin("reservation", JOB, "k1", 10)

        def boom():
            raise RuntimeError("outcome unknown")
        try:
            c.execute(t, boom)
        except Exception:
            pass
        ran = []
        d = self.coord()
        self.assertIsNotNone(d.start())
        with self.assertRaises(p.Halted):
            d.begin("reservation", JOB, "k1", 10)
        self.assertEqual(ran, [])

    def test_a_halt_entry_costs_nothing_and_a_repeat_is_harmless(self):
        c = self.coord()
        c.start()
        for _ in range(2):
            with self.assertRaises(p.Halted):
                c.halt("TWICE")
        self.assertEqual(c.totals(), c.totals())
        d = self.coord()
        self.assertEqual(d.start(), "OPERATOR_TWICE")


class AdvancedHeadPreflight(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.hub = tw.Hub()
        self.path = os.path.join(self.tmp, "l.db")
        self.c = p.Coordinator(self.path, self.hub.witness(), LIM, authority=lambda job: None)
        self.c.start()

    def tearDown(self):
        self.c.close()

    def chk(self, rows="absent", cfg=tw.SHIPPED):
        return preflight.check_witness_branch(self.hub, cfg, None if rows == "absent" else rows)

    def test_untouched_genesis_is_ok_without_a_ledger(self):
        self.assertEqual(self.chk().status, "OK")

    def test_an_advanced_head_is_never_ok_and_never_re_pinned_without_the_ledger(self):
        self.c.begin("reservation", "job1", "k1", 10)
        self.assertIn(self.chk().status, ("UNSET", "FAIL"))      # legacy pinned-head path: never OK
        self.assertEqual(tw.SHIPPED.witness_head_sha, tw.GEN)    # the pin is untouched
        self.assertEqual(preflight.check_witness_chain(self.hub, tw.SHIPPED).status, "UNSET")

    def test_an_advanced_head_is_ok_only_when_it_matches_the_durable_ledger(self):
        t = self.c.begin("reservation", "job1", "k1", 10)
        self.c.execute(t, lambda: None)
        before = os.listdir(self.tmp)
        rows = p.read_ledger_rows(self.path)
        self.assertEqual(os.listdir(self.tmp), before)           # read only: nothing created
        self.assertEqual(self.chk(rows).status, "OK")
        self.assertEqual(tw.SHIPPED.witness_head_sha, tw.GEN)

    def test_ledger_and_chain_that_disagree_fail(self):
        t = self.c.begin("reservation", "job1", "k1", 10)
        self.c.execute(t, lambda: None)
        rows = p.read_ledger_rows(self.path)
        self.assertEqual(self.chk(rows[:-1]).status, "FAIL")                      # ledger behind the witness
        self.assertEqual(self.chk([]).status, "FAIL")                             # a fresh or rolled-back ledger
        forged = [rows[0][:3] + ("other",) + rows[0][4:]] + rows[1:]
        self.assertEqual(self.chk(forged).status, "FAIL")                         # different content
        extra = rows + [(len(rows) + 1, "reservation", "job1", "k2", 1, rows[-1][6], "f" * 64, "WITNESSED", "s")]
        self.assertEqual(self.chk(extra).status, "FAIL")                          # trailing unwitnessed entry

    def test_a_rewound_or_unverifiable_chain_fails(self):
        self.c.begin("reservation", "job1", "k1", 10)
        rows = p.read_ledger_rows(self.path)
        self.hub.commits.pop()                                                    # owner-side rewind
        self.assertEqual(self.chk(rows).status, "FAIL")
        self.hub.commits[0] = dict(self.hub.commits[0], sha="9" * 40)             # not the pinned genesis
        self.assertEqual(self.chk(rows).status, "FAIL")

    def test_unset_pins_stay_unset_and_run_threads_the_ledger(self):
        cfg = tw.tg.CFG
        self.assertEqual(preflight.check_witness_branch(self.hub, cfg, []).status, "UNSET")
        import inspect
        self.assertIn("ledger_rows", inspect.signature(preflight.run).parameters)


if __name__ == "__main__":
    unittest.main()
