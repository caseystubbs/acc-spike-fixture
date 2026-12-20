"""P3C offline acceptance: bounded wait for a running session to settle, using the existing runner and fake provider
responses. Three cases (settles and resumes, times out, usage cannot be verified) plus restart without a second paid turn."""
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
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["state"], "DONE")
        self.assertEqual(r.store.spend(JOB)["by_provider"]["anthropic"], 60)

    def test_a_session_that_never_settles_times_out_without_collecting_or_paying_again(self):
        r = rig(self)
        r.server.running = True
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "SESSION_SETTLE_TIMEOUT"))
        self.assertEqual(len(r.slept), WAIT // POLL)
        self.assertFalse([x for x in r.server.reqs if "/files?scope_id" in x[1] or "responses" in x[1]])
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)
        self.assertIsNone(r.store.get_attempt(JOB, "settle", "0"))
        self.assertEqual(r.restart()["code"], "JOB_FINISHED")                       # terminal: no second paid turn
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)

    def test_usage_that_cannot_be_verified_stops_at_once_without_waiting(self):
        for mode in ("missing", "malformed"):
            r = rig(self)
            if mode == "missing":
                r.server.no_usage = True
            else:
                r.server.cost = "1.5"                                              # not an integer string of cents
            out = r.start()
            self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "USAGE_UNREADABLE"), mode)
            self.assertEqual(r.slept, [], mode)
            self.assertFalse([x for x in r.server.reqs if "/files?scope_id" in x[1] or "responses" in x[1]])
            self.assertIsNone(r.store.get_attempt(JOB, "settle", "0"))

    def test_a_crash_mid_wait_resumes_without_a_second_paid_turn_and_keeps_the_original_deadline(self):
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
        self.assertEqual((out["outcome"], out["code"]), ("DONE", None), out)
        self.assertEqual(r.store.job(JOB)["data"]["settle_deadline_0"], deadline)    # never extended by the restart
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)
        self.assertEqual(len(body(r.server, "POST", "/v1/files")), 1)
        self.assertEqual(r.store.get_attempt(JOB, "develop", "1")["state"], "DONE")
        self.assertEqual(r.store.spend(JOB)["by_provider"]["anthropic"], 60)

    def test_a_restart_after_the_deadline_times_out_instead_of_waiting_again(self):
        def crash(rg):
            if len(rg.slept) == 1:
                raise Boom()
        r = rig(self, crash)
        r.server.running = True
        with self.assertRaises(Boom):
            r.start()
        r.hook = None
        out = r.restart(wait=WAIT + store.LEASE_SECONDS)                            # still running, past the stored deadline
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "SESSION_SETTLE_TIMEOUT"))
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)

    def test_without_a_waiter_the_accepted_stop_is_unchanged(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        from tests.test_assembly import realrig
        r = realrig(self)
        r.server.running = True
        self.assertEqual(r.start()["code"], "SESSION_NOT_SETTLED")


if __name__ == "__main__":
    unittest.main()
