"""P3C offline acceptance: bounded, deadline-first wait for a running session to settle, using the existing runner and fake
provider responses. Deadline, lease/cancel/halt are checked before every read; a still-running paid session is interrupted
and reconciled or left as a durable unresolved-spend halt; requires_action is guidance, never waited on."""
import unittest

from acc import assembly, store
from tests import effect_harness as eh
from tests.helpers import POL
from tests.test_assembly import (APP, FILES, JOB, KEY, OAI, FakeGit, Server, RealRig, body)
import tempfile

WAIT, POLL = 30, 10


class Boom(BaseException):
    pass


class WaitRig(RealRig):
    def __init__(self, tmp, server, waiter_hook=None, **kw):
        self.hook, self.slept = waiter_hook, []
        super().__init__(tmp, server, **kw)

    def _wait(self, secs):
        self.slept.append(secs)
        self.clock.t += secs
        if self.hook:
            self.hook(self)

    def boot(self, owner):
        self.store = store.Store(self.path, self.limits)
        self.ledger = store.DurableLedger(self.store)
        with eh.permitting():
            self.runner, self.dev, self.uploader = assembly.build_runner(
                self.store, self.ledger, self.clock, POL, owner=owner, anthropic_key=KEY, openai_key=OAI,
                github_get=FakeGit(FILES), sandbox=self.sandbox, remote=self.remote, checks=self.checks, gate_app=APP,
                poster=self.poster, anthropic_opener=self.server.anthropic, openai_opener=self.server.openai,
                waiter=self._wait, settle_wait_seconds=WAIT, settle_poll_seconds=POLL)


def rig(test, hook=None):
    d = tempfile.TemporaryDirectory()
    test.addCleanup(d.cleanup)
    r = WaitRig(d.name, Server(), hook)
    test.addCleanup(lambda: r.store.close())
    return r


def session_reads(srv):
    return len([1 for m, p, _ in srv.bodies if (m, p) == ("GET", "/v1/sessions/sesn_test1")])


class SettleWait(unittest.TestCase):
    def test_a_running_session_that_settles_resumes_and_completes_once(self):
        r = rig(self)
        r.server.running = True

        def settle_after_two(m, path):
            if (m, path) == ("GET", "/v1/sessions/sesn_test1") and session_reads(r.server) >= 3:
                r.server.running = False
        r.server.hook = settle_after_two
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("DONE", None), out)
        self.assertEqual(r.slept, [POLL, POLL])
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)             # one paid turn
        self.assertEqual(r.server.interrupts, 0)
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["state"], "DONE")
        self.assertEqual(r.store.spend(JOB)["by_provider"]["anthropic"], 60)
        self.assertIn("settle_deadline_0", r.store.job(JOB)["data"])                 # persisted before the first read

    def test_the_lease_and_cancel_flag_are_checked_immediately_before_every_read(self):
        r = rig(self)
        r.server.running = True
        order, real = [], r.store.check

        def spy(lease, now):
            order.append("check")
            return real(lease, now)
        r.store.check = spy
        r.server.hook = lambda m, p: order.append("read") if (m, p) == ("GET", "/v1/sessions/sesn_test1") else None
        r.start()
        reads = [i for i, x in enumerate(order) if x == "read"]
        self.assertTrue(reads)
        polls, reconcile = reads[:-1], reads[-1]                                          # the last read is the bounded reconcile
        self.assertTrue(all(order[i - 1] == "check" for i in polls), order)              # never a poll without a check first
        self.assertEqual(order[reconcile - 1], "read")

    def test_a_session_still_running_at_the_deadline_is_interrupted_reconciled_and_booked(self):
        r = rig(self)
        r.server.running = True
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "SESSION_SETTLE_TIMEOUT"))
        self.assertEqual(r.server.interrupts, 1)                                    # stopped once, never abandoned running
        self.assertFalse([x for x in r.server.reqs if "/files?scope_id" in x[1] or "responses" in x[1]])
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["state"], "DONE")  # reconciled, nothing left open
        self.assertEqual(r.restart()["code"], "JOB_FINISHED")                       # terminal: no second paid turn
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)

    def test_a_session_that_cannot_be_stopped_leaves_a_durable_unresolved_spend_halt(self):
        r = rig(self)
        r.server.running = True
        r.server.stuck = True
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "SPEND_UNRESOLVED"))
        self.assertEqual(r.server.interrupts, 1)
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["uncertain"], 1)
        with self.assertRaises(Exception):                                          # no further paid reservation, any job
            r.store.attempt(r.store.claim(JOB, "k9", "p", r.clock.now(), contract_sha256="x", timeout_seconds=60, budget_cents=1),
                            r.clock.now(), "probe", "0", provider="anthropic", cents=1)

    def test_usage_that_cannot_be_verified_is_not_waited_on_and_is_an_unresolved_spend(self):
        for mode in ("missing", "malformed"):
            r = rig(self)
            if mode == "missing":
                r.server.no_usage = True
            else:
                r.server.cost = "1.5"                                              # not an integer string of cents
            out = r.start()
            self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "SPEND_UNRESOLVED"), mode)
            self.assertEqual(r.slept, [], mode)
            self.assertEqual(r.server.interrupts, 0, mode)                          # the session is idle: nothing to interrupt
            self.assertFalse([x for x in r.server.reqs if "/files?scope_id" in x[1] or "responses" in x[1]])

    def test_a_crash_mid_wait_is_an_ambiguous_halt_not_a_second_paid_turn(self):
        def crash(rg):
            if len(rg.slept) == 1:
                raise Boom()
        r = rig(self, crash)
        r.server.running = True
        with self.assertRaises(Boom):
            r.start()
        deadline = r.store.job(JOB)["data"]["settle_deadline_0"]
        r.hook = None
        r.server.running = False                                                    # the session settled while down
        out = r.restart()
        self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "AMBIGUOUS_ATTEMPT"), out)
        self.assertEqual(r.store.job(JOB)["data"]["settle_deadline_0"], deadline)    # never extended by the restart
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)
        self.assertEqual(len(body(r.server, "POST", "/v1/files")), 1)
        self.assertEqual(r.store.spend(JOB)["by_provider"]["anthropic"], 60 + 20)    # develop + the open settle reservation

    def test_a_session_that_turns_idle_in_the_same_sleep_that_passes_the_deadline_is_not_accepted(self):
        def jump(rg):
            rg.clock.t += 100                                                       # long sleep, deadline passed
            rg.server.running = False                                              # and the session went idle meanwhile
        r = rig(self, jump)
        r.server.running = True
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "SESSION_SETTLE_TIMEOUT"))
        self.assertFalse([x for x in r.server.reqs if "/files?scope_id" in x[1] or "responses" in x[1]])

    def test_a_restart_after_the_deadline_never_polls_first(self):
        r = rig(self)
        r.server.running = True
        r.start()                                                                    # times out, terminal
        self.assertEqual(r.restart(wait=WAIT + 999)["code"], "JOB_FINISHED")

    def test_cancelling_mid_wait_interrupts_reconciles_and_stops(self):
        def cancel(rg):
            rg.store.cancel(JOB)
        r = rig(self, cancel)
        r.server.running = True
        try:
            out = r.start()
        except Exception as e:                                                       # the denial may surface as the stop
            out = {"outcome": "STOPPED", "code": getattr(e, "code", str(e))}
        self.assertIn(out["code"], ("JOB_CANCELLED", "SESSION_SETTLE_TIMEOUT"), out)
        self.assertEqual(r.server.interrupts, 1)
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["state"], "DONE")
        self.assertFalse([x for x in r.server.reqs if "/files?scope_id" in x[1] or "responses" in x[1]])

    # -- stop boundaries with a possibly running paid session (supervisor review 6433851874) --------------------------

    def _assert_cleaned_up(self, r, out, codes):
        self.assertIn(out["code"], codes, out)
        self.assertEqual(r.server.interrupts, 1)                                    # exactly one bounded interrupt
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["state"], "DONE")  # reconciled and booked, nothing open
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)            # no new paid session
        self.assertEqual(r.store.get_attempt(JOB, "develop", "1")["state"], "DONE")
        self.assertFalse([x for x in r.server.reqs if "/files?scope_id" in x[1] or "responses" in x[1]])

    def _expire(self, r):
        r.store._db.execute("update jobs set deadline=? where job_id=?", (r.clock.t + 1, JOB))
        r.clock.t += 2
        r.store._db.commit()

    def test_cancel_right_after_session_creation_still_interrupts_and_reconciles(self):
        r = rig(self)
        r.server.running = True
        r.server.hook = lambda m, p: r.store.cancel(JOB) if (m, p) == ("POST", "/v1/sessions/sesn_test1/events") else None
        out = r.start()
        self._assert_cleaned_up(r, out, ("JOB_CANCELLED",))

    def test_expiry_right_after_session_creation_still_interrupts_and_reconciles(self):
        r = rig(self)
        r.server.running = True
        r.server.hook = lambda m, p: self._expire(r) if (m, p) == ("POST", "/v1/sessions/sesn_test1/events") else None
        out = r.start()
        self._assert_cleaned_up(r, out, ("JOB_EXPIRED",))

    def _stop_before_first_read(self, how):
        r = rig(self)
        r.server.running = True
        state = {"created": False, "done": False}
        r.server.hook = lambda m, p: state.update(created=True) if (m, p) == ("POST", "/v1/sessions/sesn_test1/events") else None
        real = r.store.check

        def spy(lease, now):
            res = real(lease, now)
            if state["created"] and not state["done"]:
                state["done"] = True                                               # the COLLECT loop-top check just passed;
                how(r)                                                             # the stop lands before the first settle read
            return res
        r.store.check = spy
        return r, r.start()

    def test_cancel_immediately_before_the_first_settle_read_is_cleaned_up(self):
        r, out = self._stop_before_first_read(lambda rg: rg.store.cancel(JOB))
        self._assert_cleaned_up(r, out, ("JOB_CANCELLED",))
        self.assertEqual(session_reads(r.server), 1)                               # only the single reconcile read

    def test_expiry_immediately_before_the_first_settle_read_is_cleaned_up(self):
        r, out = self._stop_before_first_read(self._expire)
        self._assert_cleaned_up(r, out, ("JOB_EXPIRED",))

    def test_a_stuck_session_at_a_stop_boundary_becomes_a_durable_unresolved_spend_halt(self):
        r = rig(self)
        r.server.running = r.server.stuck = True
        r.server.hook = lambda m, p: r.store.cancel(JOB) if (m, p) == ("POST", "/v1/sessions/sesn_test1/events") else None
        out = r.start()
        self.assertEqual(r.server.interrupts, 1)
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["uncertain"], 1)
        self.assertEqual(r.store.job(JOB)["halt"], "AMBIGUOUS_ATTEMPT")
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)

    def test_requires_action_is_guidance_not_something_to_wait_for(self):
        r = rig(self)
        r.server.stop = "requires_action"
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "GUIDANCE_REQUIRED"), out)
        self.assertEqual(r.slept, [])
        self.assertEqual(r.server.interrupts, 0)
        self.assertEqual(r.store.job(JOB)["data"]["guidance"]["question"], "Reject or zero on empty input?")

    def test_without_a_waiter_a_running_session_is_interrupted_and_stopped(self):
        from tests.test_assembly import realrig
        r = realrig(self)
        r.server.running = True
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "SESSION_NOT_SETTLED"))
        self.assertEqual(r.server.interrupts, 1)


if __name__ == "__main__":
    unittest.main()
