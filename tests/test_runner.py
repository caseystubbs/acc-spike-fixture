"""P1E offline acceptance: durable store, atomic reservations, restart recovery and the integrated runner.
Everything external is a mock; the only real thing is a small SQLite file in a temporary directory."""
import dataclasses
import re
from unittest import mock
import tempfile
import threading
import unittest
from pathlib import Path

from acc import broker, runner, store
from tests import effect_harness as eh
from acc.agent import AdapterDenied
from tests.helpers import POL
from tests.test_agent_adapter import JC, SID, FakeAgents, artifacts, denied, patch_text
from tests.test_broker import BASE_FILES, FakeChecks, FakeRemote, apply_new_files, tree_hash
from tests.test_review import Reviewer, ScriptSandbox, finding

JOB = "job-7"
CSHA = JC.sha256()
APP = 6290994
LIMITS = store.Limits(per_job_cents=150, global_cents=1000, buffer_cents=5, providers=(("anthropic", 400), ("openai", 200)))


class Crash(BaseException):
    """A process dying mid-step: not an Exception, so nothing in the runner can catch and tidy up after it."""


class Clock:
    def __init__(self, t=10_000):
        self.t = t

    def now(self):
        return self.t


class TreeSandbox(ScriptSandbox):
    def evaluate(self, req):
        self.override["tree_sha256"] = tree_hash(apply_new_files(BASE_FILES, req["patch"]))
        return super().evaluate(req)


class Dev:
    """Mock developer service: writes the artifacts a real session would, counts every paid call."""

    def __init__(self, api):
        self.api, self.starts, self.revises, self.cost, self.rcost, self.hook = api, 0, 0, 20, 15, None

    def start(self, job_id, job):
        self.starts += 1
        self.api.files = artifacts(patch_text())
        if self.hook:
            self.hook("start")
        return {"session_id": SID, "cost_cents": self.cost}

    def revise(self, sid, findings):
        self.revises += 1
        self.api.files = artifacts(patch_text(extra=f"+# revision {self.revises}"))
        if self.hook:
            self.hook("revise")
        return {"cost_cents": self.rcost}


class SeqReviewer:
    """Scripted reviewer: the n-th call uses the n-th decision (the last one repeats)."""

    def __init__(self, *decisions, cost=2):
        self.decisions, self.calls, self.cost, self.hook = list(decisions), 0, cost, None

    def __call__(self, req):
        d = self.decisions[min(self.calls, len(self.decisions) - 1)]
        self.calls += 1
        if self.hook:
            self.hook()
        if d == "RAISE":
            raise TimeoutError("x")
        blocking = [finding()] if d in ("REVISE", "REJECT") else []
        return Reviewer(d, blocking=blocking, cost=self.cost)(req)


class Poster:
    def __init__(self):
        self.posts, self.fail = [], False

    def post(self, job_id, text):
        self.posts.append(text)
        if self.fail:
            raise TimeoutError("x")


class Rig:
    """One world (remote, checks, dev, reviewer...) and any number of runner processes on the same database file."""

    def __init__(self, tmp, reviewer=None, limits=LIMITS, **kw):
        self.path, self.limits, self.clock, self.kw = Path(tmp) / "acc.db", limits, Clock(), kw
        self.api, self.remote, self.checks, self.poster = FakeAgents(), FakeRemote(), FakeChecks(APP), Poster()
        self.dev, self.reviewer, self.sandbox = Dev(self.api), reviewer or SeqReviewer("APPROVE"), TreeSandbox()
        self.api.files = artifacts(patch_text())
        self.boot("proc-a")

    def boot(self, owner):
        self.store = store.Store(self.path, self.limits)
        self.ledger = store.DurableLedger(self.store)
        kw = dict(self.kw)
        gate = kw.pop("gate", None)
        with eh.permitting(gate):
            self.runner = runner.Runner(self.store, self.ledger, self.clock, POL, owner=owner, dev=self.dev, api=self.api,
                                        sandbox=self.sandbox, reviewer=self.reviewer, remote=self.remote, checks=self.checks,
                                        gate_app=APP, poster=self.poster, **kw)

    def start(self, job_id=JOB, key="issue-6-brief-1"):
        return self.runner.start(JC, job_id, key)

    def restart(self, owner="proc-b", wait=store.LEASE_SECONDS + 1, job=JC):
        self.store.close()
        self.clock.t += wait
        self.boot(owner)
        return self.runner.resume(job, JOB)

    def calls(self):
        return {"dev": self.dev.starts, "revise": self.dev.revises, "review": self.reviewer.calls,
                "branch": self.remote.count("create_branch_commit"), "pr": self.remote.count("open_pr"),
                "publish": self.checks.publishes, "posts": len(self.poster.posts)}


def rig(test, **kw):
    d = tempfile.TemporaryDirectory()
    test.addCleanup(d.cleanup)
    r = Rig(d.name, **kw)
    test.addCleanup(lambda: r.store.close())
    return r


class FlowTests(unittest.TestCase):
    def test_complete_successful_flow(self):
        r = rig(self)
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("DONE", None))
        rep = out["report"]
        self.assertEqual((rep["spent_cents"], rep["anthropic_cents"], rep["openai_cents"], rep["delivery"]), (22, 20, 2, "POSTED"))
        self.assertEqual((rep["revisions"], rep["review_rounds"], rep["pr_number"], rep["gate_published"]), (0, 1, 41, True))
        self.assertEqual(r.calls(), {"dev": 1, "revise": 0, "review": 1, "branch": 1, "pr": 1, "publish": 1, "posts": 1})
        self.assertEqual(r.store.job(JOB)["state"], "DONE")
        self.assertEqual(r.remote.main["head_sha"], JC.base_sha)  # nothing merged
        self.assertEqual(r.remote.count("merge_pr"), 0)
        self.assertIn("FINAL_REPORT", r.poster.posts[0])
        self.assertNotRegex(out["comment"], r"ACC (START|CHECK)|/spike t[0-5]")
        self.assertEqual(r.ledger.live_for_job(JOB)["gate"], "PUBLISHED")

    def test_a_revision_then_approval_completes_and_is_paid_and_counted_once(self):
        r = rig(self, reviewer=SeqReviewer("REVISE", "APPROVE"))
        out = r.start()
        self.assertEqual(out["outcome"], "DONE")
        self.assertEqual(r.calls(), {"dev": 1, "revise": 1, "review": 2, "branch": 1, "pr": 1, "publish": 1, "posts": 1})
        self.assertEqual((out["report"]["revisions"], out["report"]["spent_cents"]), (1, 20 + 15 + 2 + 2))

    def test_revisions_are_bounded_and_nothing_is_written(self):
        r = rig(self, reviewer=SeqReviewer("REVISE"))
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "REVISIONS_EXHAUSTED"))
        self.assertEqual((r.dev.revises, r.reviewer.calls), (3, 4))
        self.assertEqual((r.remote.count("create_branch_commit"), r.remote.count("open_pr"), r.checks.publishes), (0, 0, 0))
        self.assertEqual(len(r.poster.posts), 1)  # the failure is reported once

    def test_a_rejected_candidate_fails_without_any_write(self):
        r = rig(self, reviewer=SeqReviewer("REJECT"))
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("FAILED", "REVIEW_REJECTED"))
        self.assertEqual((r.remote.count("create_branch_commit"), r.checks.publishes), (0, 0))

    def test_failing_independent_tests_never_reach_the_broker(self):
        r = rig(self)
        r.sandbox.passing = False
        out = r.start()
        self.assertEqual(out["outcome"], "PAUSED")
        self.assertEqual(r.remote.count("create_branch_commit"), 0)

    def test_a_moved_base_fails_closed_before_any_write(self):
        r = rig(self)
        r.reviewer.hook = lambda: r.remote.main.update(head_sha="e" * 40)
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("FAILED", "STALE_BASE"))
        self.assertEqual((r.remote.count("create_branch_commit"), r.checks.publishes), (0, 0))


class StartAndAttemptTests(unittest.TestCase):
    def test_a_duplicate_start_is_denied_even_after_the_job_finished(self):
        r = rig(self)
        self.assertEqual(r.start()["outcome"], "DONE")
        before = r.calls()
        for job, key in ((JOB, "issue-6-brief-1"), (JOB, "another-key"), ("job-8", "issue-6-brief-1")):
            self.assertEqual(r.start(job, key), {"outcome": "DENIED", "code": "DUPLICATE_START"})
        self.assertEqual(r.calls(), before)

    def test_a_second_process_starting_the_same_job_is_denied_and_does_nothing(self):
        r = rig(self)
        other = store.Store(r.path, LIMITS)
        self.addCleanup(other.close)
        r.store.claim(JOB, "k1", "proc-a", r.clock.now(), contract_sha256=CSHA, timeout_seconds=100, budget_cents=100)
        denied("DUPLICATE_START", other.claim, JOB, "k2", "proc-b", r.clock.now(), contract_sha256=CSHA, timeout_seconds=100, budget_cents=100)
        denied("DUPLICATE_START", other.claim, "job-9", "k1", "proc-b", r.clock.now(), contract_sha256=CSHA, timeout_seconds=100, budget_cents=100)

    def test_an_attempt_is_single_use_and_cannot_be_charged_twice(self):
        r = rig(self)
        lease = r.store.claim(JOB, "k1", "proc-a", r.clock.now(), contract_sha256=CSHA, timeout_seconds=1000, budget_cents=150)
        r.store.attempt(lease, r.clock.now(), "review", "1", provider="openai", cents=10)
        denied("ATTEMPT_EXISTS", r.store.attempt, lease, r.clock.now(), "review", "1", provider="openai", cents=10)
        self.assertEqual(r.store.finish_attempt(lease, r.clock.now(), "review", "1", result={}, actual_cents=4),
                         {"unknown_cost": False, "overrun": False})
        denied("ATTEMPT_NOT_OPEN", r.store.finish_attempt, lease, r.clock.now(), "review", "1", result={}, actual_cents=4)
        denied("ATTEMPT_EXISTS", r.store.attempt, lease, r.clock.now(), "review", "1", provider="openai", cents=10)
        self.assertEqual(r.store.spend(JOB), {"total_cents": 4, "by_provider": {"openai": 4}})

    def test_unknown_or_malformed_cost_is_never_started_and_unknown_actual_keeps_the_reservation(self):
        r = rig(self)
        lease = r.store.claim(JOB, "k1", "proc-a", r.clock.now(), contract_sha256=CSHA, timeout_seconds=1000, budget_cents=150)
        denied("UNKNOWN_COST", r.store.attempt, lease, r.clock.now(), "review", "1", provider="openai", cents=None)
        for bad in (-1, 1.5, True, "10", 0):
            with self.subTest(cents=bad):
                denied("BAD_COST", r.store.attempt, lease, r.clock.now(), "review", "1", provider="openai", cents=bad)
        denied("BAD_COST", r.store.attempt, lease, r.clock.now(), "review", "1", provider="mystery", cents=5)
        denied("BAD_COST", r.store.attempt, lease, r.clock.now(), "review", "1", provider="none", cents=5)
        r.store.attempt(lease, r.clock.now(), "review", "2", provider="openai", cents=10)
        fin = r.store.finish_attempt(lease, r.clock.now(), "review", "2", result={}, actual_cents=None)
        self.assertEqual(fin, {"unknown_cost": True, "overrun": False})
        self.assertEqual(r.store.spend(JOB)["total_cents"], 10)  # fails closed: the whole reservation still counts

    def test_limits_cannot_be_loosened_by_reopening(self):
        r = rig(self)
        loose = store.Limits(per_job_cents=10_000, global_cents=10_000, buffer_cents=0, providers=(("anthropic", 9999), ("openai", 9999)))
        denied("LIMITS_CHANGED", store.Store, r.path, loose)


class RestartTests(unittest.TestCase):
    def test_crash_during_a_paid_call_is_never_replayed(self):
        r = rig(self)

        def die(_):
            raise Crash()
        r.dev.hook = die
        with self.assertRaises(Crash):
            r.start()
        self.assertEqual(r.runner.resume(JC, JOB), {"outcome": "DENIED", "code": "LEASE_HELD"})  # the lease is still live
        out = r.restart()
        self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "AMBIGUOUS_ATTEMPT"))
        self.assertEqual(r.calls()["dev"], 1)  # no second developer session
        self.assertEqual(r.store.spend(JOB)["by_provider"], {"anthropic": 60})  # the reservation stays counted
        self.assertEqual(r.store.get_attempt(JOB, "develop", "1")["state"], "AMBIGUOUS")
        self.assertEqual(r.restart("proc-c")["code"], "JOB_FINISHED")

    def test_crash_after_the_branch_write_is_reconciled_by_reading_and_opens_one_pr(self):
        r = rig(self)

        def die():
            raise Crash()
        r.remote.after_create = die
        with self.assertRaises(Crash):
            r.start()
        self.assertEqual(r.ledger.live_for_job(JOB)["state"], "WRITING")
        out = r.restart()
        self.assertEqual(out["outcome"], "DONE")
        self.assertEqual(r.calls(), {"dev": 1, "revise": 0, "review": 1, "branch": 1, "pr": 1, "publish": 1, "posts": 1})

    def test_crash_after_the_pr_was_created_finds_it_and_does_not_open_another(self):
        r = rig(self)
        orig = r.remote.open_pr

        def create_then_die(*a, **k):
            orig(*a, **k)
            raise Crash()
        r.remote.open_pr = create_then_die
        with self.assertRaises(Crash):
            r.start()
        out = r.restart()
        self.assertEqual(out["outcome"], "DONE")
        self.assertEqual((r.remote.count("create_branch_commit"), r.remote.count("open_pr"), r.checks.publishes), (1, 1, 1))

    def test_crash_during_the_gate_publish_reconciles_read_only_and_never_publishes_twice(self):
        r = rig(self)
        orig = r.checks.publish_check

        def publish_then_die(*a):
            orig(*a)
            raise Crash()
        r.checks.publish_check = publish_then_die
        with self.assertRaises(Crash):
            r.start()
        self.assertEqual(r.ledger.live_for_job(JOB)["gate"], "ATTEMPTED")
        out = r.restart()
        self.assertEqual(out["outcome"], "DONE")
        self.assertEqual(r.checks.publishes, 1)

    def test_crash_before_the_gate_check_was_created_stops_for_a_human_without_a_second_publish(self):
        r = rig(self)

        def die(*a):
            raise Crash()
        r.checks.publish_check = die
        with self.assertRaises(Crash):
            r.start()
        out = r.restart()
        self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "GATE_NOT_FOUND"))
        self.assertEqual(r.checks.publishes, 0)

    def test_crash_after_authorization_resumes_the_same_authorization(self):
        r = rig(self)
        orig = r.ledger.issue

        def issue_then_die(auth):
            orig(auth)
            raise Crash()
        r.ledger.issue = issue_then_die
        with self.assertRaises(Crash):
            r.start()
        out = r.restart()
        self.assertEqual(out["outcome"], "DONE")
        with r.store._tx() as db:
            self.assertEqual(db.execute("select count(*) from auths").fetchone()[0], 1)
        self.assertEqual(r.calls()["branch"], 1)

    def test_a_stale_process_cannot_record_anything_after_takeover(self):
        r = rig(self)
        lease = r.store.claim(JOB, "k1", "proc-a", r.clock.now(), contract_sha256=CSHA, timeout_seconds=100_000, budget_cents=150)
        r.store.attempt(lease, r.clock.now(), "develop", "1", provider="anthropic", cents=60)
        r.clock.t += store.LEASE_SECONDS + 1
        new = r.store.acquire(JOB, "proc-b", r.clock.now(), CSHA)
        self.assertEqual(new.epoch, 2)
        self.assertEqual(r.store.get_attempt(JOB, "develop", "1")["state"], "AMBIGUOUS")
        for call in (lambda: r.store.checkpoint(lease, r.clock.now(), {"step": "X"}),
                     lambda: r.store.finish_attempt(lease, r.clock.now(), "develop", "1", result={}, actual_cents=1),
                     lambda: r.store.attempt(lease, r.clock.now(), "review", "1", provider="openai", cents=5),
                     lambda: r.store.finish_job(lease, r.clock.now(), "DONE", {})):
            with self.assertRaises(AdapterDenied) as c:
                call()
            self.assertIn(c.exception.code, ("LEASE_LOST", "LEASE_EXPIRED"))

    def test_state_survives_reopening_and_cancellation_is_durable(self):
        r = rig(self)
        r.start()
        r.store.cancel("job-9")
        r.store.close()
        again = store.Store(r.path, LIMITS)
        self.addCleanup(again.close)
        self.assertEqual(again.job(JOB)["state"], "DONE")
        self.assertTrue(again.is_cancelled("job-9"))
        denied("JOB_CANCELLED", again.claim, "job-9", "k9", "proc-z", r.clock.now(), contract_sha256=CSHA, timeout_seconds=100, budget_cents=10)
        self.assertEqual(again.spend(JOB)["total_cents"], 22)


class StopAndCostTests(unittest.TestCase):
    def test_cancellation_stops_future_actions_and_still_reports(self):
        r = rig(self)
        r.reviewer.hook = lambda: r.runner.cancel(JOB)
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("CANCELLED", "JOB_CANCELLED"))
        self.assertEqual((r.calls()["branch"], r.calls()["pr"], r.calls()["publish"], r.calls()["posts"]), (0, 0, 0, 1))
        self.assertEqual(r.ledger.live_for_job(JOB), None)  # nothing was even authorized

    def test_cancelled_before_start_never_starts(self):
        r = rig(self)
        r.runner.cancel(JOB)
        self.assertEqual(r.start(), {"outcome": "DENIED", "code": "JOB_CANCELLED"})
        self.assertEqual(r.calls()["dev"], 0)

    def test_cancelling_a_job_cancels_its_unused_authorization(self):
        r = rig(self)
        r.store.claim(JOB, "k1", "p", r.clock.now(), contract_sha256=CSHA, timeout_seconds=1000, budget_cents=100)
        r.ledger.bind(store.Lease(JOB, "p", 1), r.clock)
        r.ledger.issue({"auth_id": "auth-" + "0" * 16, "job_id": JOB, "v": 1})
        r.runner.cancel(JOB)
        self.assertEqual(r.ledger.state("auth-" + "0" * 16), "CANCELLED")

    def test_the_job_deadline_stops_work_at_the_next_boundary(self):
        r = rig(self)
        short = dataclasses.replace(JC, timeout_minutes=1)  # deadline 60s after the claim, inside the 120s lease
        r.dev.hook = lambda _: setattr(r.clock, "t", r.clock.t + 61)
        out = r.runner.start(short, JOB, "k1")
        self.assertEqual((out["outcome"], out["code"]), ("EXPIRED", "JOB_EXPIRED"))
        self.assertEqual((r.reviewer.calls, r.calls()["branch"], r.calls()["posts"]), (0, 0, 1))

    def test_a_stalled_process_loses_its_lease_and_the_takeover_ends_the_expired_job(self):
        r = rig(self)
        r.dev.hook = lambda _: setattr(r.clock, "t", r.clock.t + 45 * 60 + 1)
        self.assertEqual(r.start(), {"outcome": "STOPPED", "code": "LEASE_EXPIRED"})
        self.assertEqual(r.reviewer.calls, 0)
        out = r.restart(wait=0)  # the developer call was in flight when the lease ran out: its outcome is unknown
        self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "AMBIGUOUS_ATTEMPT"))
        self.assertEqual((r.reviewer.calls, r.calls()["dev"], r.calls()["posts"]), (0, 1, 1))

    def test_a_clock_that_goes_backwards_stops_the_job_and_records_nothing(self):
        r = rig(self)
        r.dev.hook = lambda _: setattr(r.clock, "t", r.clock.t - 500)
        out = r.start()
        self.assertEqual(out, {"outcome": "STOPPED", "code": "CLOCK_REGRESSED"})
        self.assertEqual(r.reviewer.calls, 0)
        self.assertEqual(r.store.job(JOB)["state"], "RUNNING")
        r.clock.t = "soon"
        self.assertEqual(r.runner.resume(JC, JOB), {"outcome": "DENIED", "code": "BAD_CLOCK"})

    def test_unknown_developer_cost_pauses_with_the_reservation_counted(self):
        r = rig(self)
        r.dev.cost = None
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "COST_UNKNOWN"))
        self.assertEqual((out["report"]["anthropic_cents"], r.reviewer.calls), (60, 0))

    def test_overrun_pauses_and_is_counted_as_spent(self):
        r = rig(self)
        r.dev.cost = 75
        out = r.start()
        self.assertEqual((out["outcome"], out["code"], out["report"]["spent_cents"]), ("PAUSED", "COST_OVER_RESERVE", 75))
        self.assertEqual(r.reviewer.calls, 0)

    def test_exhausted_budget_denies_the_next_paid_action_before_it_starts(self):
        r = rig(self, limits=store.Limits(65, 1000, 5, (("anthropic", 400), ("openai", 200))))
        r.dev.cost = 60
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "BUDGET_EXHAUSTED"))
        self.assertEqual(r.reviewer.calls, 0)

    def test_an_ambiguous_reviewer_call_pauses_and_is_never_repeated(self):
        r = rig(self, reviewer=SeqReviewer("RAISE", "APPROVE"))
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "REVIEWER_FAILED"))
        self.assertEqual(r.store.get_attempt(JOB, "review", "1")["state"], "AMBIGUOUS")
        self.assertEqual(out["report"]["openai_cents"], 10)
        self.assertEqual(r.restart()["code"], "JOB_FINISHED")
        self.assertEqual(r.reviewer.calls, 1)

    def test_an_ambiguous_final_report_is_not_posted_twice(self):
        r = rig(self)
        r.poster.fail = True
        out = r.start()
        self.assertEqual((out["outcome"], out["report"]["delivery"]), ("DONE", "UNCONFIRMED"))
        self.assertEqual(len(r.poster.posts), 1)


def crash(*a, **k):
    raise Crash()


class RecoveryBlockerTests(unittest.TestCase):
    """The three recovery blockers of review 6423233849."""

    def crash_after_collect(self, r):
        with mock.patch.object(runner.Runner, "_step_review", crash), self.assertRaises(Crash):
            r.start()

    def test_an_unknown_or_overrun_cost_stays_a_stop_after_a_crash_before_the_job_could_stop(self):
        for name, cost, code, cents in (("unknown", None, "COST_UNKNOWN", 60), ("overrun", 61, "COST_OVER_RESERVE", 61)):
            with self.subTest(name):
                r = rig(self)
                r.dev.cost = cost
                with mock.patch.object(runner.Runner, "_cost_stop", crash), self.assertRaises(Crash):
                    r.start()  # crash right after the cost and the COLLECT checkpoint were recorded
                self.assertEqual(r.store.job(JOB)["halt"], code)  # written in the same transaction as the cost
                out = r.restart()
                self.assertEqual((out["outcome"], out["code"]), ("PAUSED", code))
                self.assertEqual((r.reviewer.calls, r.calls()["branch"], r.calls()["pr"], r.calls()["publish"]), (0, 0, 0, 0))
                self.assertEqual((out["report"]["halt"], out["report"]["anthropic_cents"]), (code, cents))

    def test_an_uncertain_provider_cost_stops_other_paid_actions_for_every_job(self):
        r = rig(self)
        r.dev.cost = None
        self.assertEqual(r.start()["code"], "COST_UNKNOWN")
        out = r.start("job-8", "another-issue-brief")
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "COST_UNCERTAIN"))
        self.assertEqual(r.dev.starts, 1)

    def test_unknown_cost_with_one_provider_blocks_paid_reservations_on_every_provider(self):
        r = rig(self)
        r.dev.cost = None
        self.assertEqual(r.start()["code"], "COST_UNKNOWN")
        lease = r.store.claim("job-8", "k8", "p", r.clock.now(), contract_sha256=CSHA, timeout_seconds=1000, budget_cents=100)
        denied("COST_UNCERTAIN", r.store.attempt, lease, r.clock.now(), "review", "1", provider="openai", cents=5)
        denied("COST_UNCERTAIN", r.store.attempt, lease, r.clock.now(), "develop", "1", provider="anthropic", cents=5)
        r.store.attempt(lease, r.clock.now(), "report", "1", provider="none", cents=0, stop=False)  # free records still work

    def test_pr_and_gate_claims_are_single_use_and_need_a_fresh_authorization(self):
        r = rig(self)
        lease = r.store.claim(JOB, "k1", "p", r.clock.now(), contract_sha256=CSHA, timeout_seconds=1000, budget_cents=100)
        r.ledger.bind(lease, r.clock)
        now = r.clock.now()
        auth = {"auth_id": "auth-" + "4" * 16, "job_id": JOB, "v": 1, "issued_at": now, "expires_at": now + 30}
        r.ledger.issue(auth)
        r.ledger.consume(auth, now)
        aid = auth["auth_id"]
        r.ledger.set(aid, "WRITING", pr_attempted=True)
        denied("ATTEMPT_EXISTS", r.ledger.set, aid, "WRITING", pr_attempted=True)
        r.ledger.set(aid, "WRITTEN", proof_sha256="0" * 64)
        r.ledger.set(aid, "WRITTEN", gate="ATTEMPTED")
        denied("BAD_TRANSITION", r.ledger.set, aid, "WRITTEN", gate="ATTEMPTED")
        r.ledger.set(aid, "WRITTEN", gate="PUBLISHED")
        denied("BAD_TRANSITION", r.ledger.set, aid, "WRITTEN", gate="ATTEMPTED")
        r2 = rig(self)
        lease2 = r2.store.claim(JOB, "k1", "p", r2.clock.now(), contract_sha256=CSHA, timeout_seconds=1000, budget_cents=100)
        r2.ledger.bind(lease2, r2.clock)
        n2 = r2.clock.now()
        a2 = {"auth_id": "auth-" + "5" * 16, "job_id": JOB, "v": 1, "issued_at": n2, "expires_at": n2 + 30}
        r2.ledger.issue(a2)
        r2.ledger.consume(a2, n2)
        r2.clock.t += 31  # the lease is still live, the authorization is not
        denied("AUTHORIZATION_EXPIRED", r2.ledger.set, a2["auth_id"], "WRITING", pr_attempted=True)
        r2.ledger.set(a2["auth_id"], "WRITTEN", proof_sha256="0" * 64)
        denied("AUTHORIZATION_EXPIRED", r2.ledger.set, a2["auth_id"], "WRITTEN", gate="ATTEMPTED")

    def test_a_recovered_report_step_rechecks_the_exact_context_before_claiming_success(self):
        for closed in (False, True):
            with self.subTest(pr_closed=closed):
                r = rig(self)
                with mock.patch.object(runner.Runner, "_step_report", crash), self.assertRaises(Crash):
                    r.start()  # crash right after the REPORT checkpoint
                if closed:
                    r.remote.prs["agent/job-7"]["state"] = "closed"
                out = r.restart()
                self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "PR_MISMATCH") if closed else ("DONE", None))
                self.assertEqual((r.checks.publishes, r.calls()["pr"]), (1, 1))

    def test_a_changed_contract_cannot_resume_and_nothing_external_happens(self):
        r = rig(self)
        self.crash_after_collect(r)
        before = r.calls()
        for name, bad in (("goal", dataclasses.replace(JC, goal="NEW UNAUTHORIZED TASK")),
                          ("paths", dataclasses.replace(JC, allowed_paths=("**",))),
                          ("base", dataclasses.replace(JC, base_sha="b" * 40)),
                          ("budget", dataclasses.replace(JC, budget_cents=1))):
            with self.subTest(name):
                self.assertEqual(r.restart(job=bad), {"outcome": "DENIED", "code": "CONTRACT_MISMATCH"})
                self.assertEqual(r.calls(), before)
        out = r.restart()  # the exact claimed contract still resumes
        self.assertEqual(out["outcome"], "DONE")

    def takeover_during(self, r, target, attr):
        orig = getattr(target, attr)
        done = []

        def hooked(*a, **k):
            if not done:
                done.append(1)
                r.clock.t += store.LEASE_SECONDS + 1
                other = store.Store(r.path, LIMITS)
                other.acquire(JOB, "proc-b", r.clock.now(), CSHA)  # another process takes the job over right now
                other.close()
            return orig(*a, **k)
        setattr(target, attr, hooked)

    def test_a_lease_taken_over_during_prepare_tree_leaves_the_old_owner_unable_to_write(self):
        r = rig(self)
        self.takeover_during(r, r.remote, "prepare_tree")
        self.assertEqual(r.start(), {"outcome": "STOPPED", "code": "LEASE_LOST"})
        self.assertEqual((r.calls()["branch"], r.calls()["pr"], r.calls()["publish"]), (0, 0, 0))
        self.assertEqual(r.ledger.live_for_job(JOB)["state"], "ISSUED")
        out = r.restart("proc-c")  # the new owner does it exactly once
        self.assertEqual(out["outcome"], "DONE")
        self.assertEqual((r.calls()["branch"], r.calls()["pr"], r.calls()["publish"]), (1, 1, 1))

    def test_a_lease_taken_over_before_the_pr_request_stops_the_old_owner_and_the_pr_is_opened_once(self):
        r = rig(self)
        self.takeover_during(r, r.remote, "find_pr")  # first find_pr happens after the branch write, before the PR claim
        self.assertEqual(r.start(), {"outcome": "STOPPED", "code": "LEASE_LOST"})
        self.assertEqual((r.calls()["branch"], r.calls()["pr"]), (1, 0))
        out = r.restart("proc-c")
        self.assertEqual(out["outcome"], "DONE")
        self.assertEqual((r.calls()["branch"], r.calls()["pr"], r.calls()["publish"]), (1, 1, 1))

    def test_a_lease_taken_over_before_the_gate_claim_stops_the_old_owner_and_publishes_once(self):
        r = rig(self)
        self.takeover_during(r, r.checks, "identity")
        self.assertEqual(r.start(), {"outcome": "STOPPED", "code": "LEASE_LOST"})
        self.assertEqual(r.checks.publishes, 0)
        self.assertEqual(r.restart("proc-c")["outcome"], "DONE")
        self.assertEqual(r.checks.publishes, 1)

    def test_deadline_and_cancellation_at_the_last_boundary_stop_the_write(self):
        r = rig(self)
        short = dataclasses.replace(JC, timeout_minutes=1)
        orig = r.remote.prepare_tree
        r.remote.prepare_tree = lambda *a: (setattr(r.clock, "t", r.clock.t + 61), orig(*a))[1]
        out = r.runner.start(short, JOB, "k1")
        self.assertEqual((out["outcome"], out["code"], r.calls()["branch"]), ("EXPIRED", "JOB_EXPIRED", 0))
        r2 = rig(self)
        orig2 = r2.remote.prepare_tree
        r2.remote.prepare_tree = lambda *a: (r2.runner.cancel(JOB), orig2(*a))[1]
        out = r2.start()
        self.assertEqual((out["outcome"], out["code"], r2.calls()["branch"]), ("CANCELLED", "JOB_CANCELLED", 0))

    def test_a_recovered_published_record_claims_success_only_if_the_context_still_holds(self):
        for moved in (False, True):
            with self.subTest(main_moved=moved):
                r = rig(self)
                orig = r.ledger.set

                def set_then_die(aid, st, **kw):
                    orig(aid, st, **kw)
                    if kw.get("gate") == "PUBLISHED":
                        raise Crash()
                r.ledger.set = set_then_die
                with self.assertRaises(Crash):
                    r.start()
                if moved:
                    r.remote.main["head_sha"] = "e" * 40
                out = r.restart()
                self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "STALE_BASE") if moved else ("DONE", None))
                self.assertEqual(r.checks.publishes, 1)

    def test_ledger_changes_need_the_current_lease_and_a_legal_transition(self):
        r = rig(self)
        lease = r.store.claim(JOB, "k1", "proc-a", r.clock.now(), contract_sha256=CSHA, timeout_seconds=1000, budget_cents=100)
        r.ledger.bind(lease, r.clock)
        auth = {"auth_id": "auth-" + "2" * 16, "job_id": JOB, "v": 1, "issued_at": 1, "expires_at": 99_999_999}
        r.ledger.issue(auth)
        denied("BAD_TRANSITION", r.ledger.set, auth["auth_id"], "WRITING", gate="PUBLISHED")  # never published before attempted
        r.ledger.set(auth["auth_id"], "FAILED")
        denied("BAD_TRANSITION", r.ledger.set, auth["auth_id"], "WRITING")  # a finished record cannot be revived
        r.clock.t += store.LEASE_SECONDS + 1
        r.store.acquire(JOB, "proc-b", r.clock.now(), CSHA)
        for call in (lambda: r.ledger.issue({**auth, "auth_id": "auth-" + "3" * 16}),
                     lambda: r.ledger.consume(auth, r.clock.now()),
                     lambda: r.ledger.set(auth["auth_id"], "FAILED")):
            with self.assertRaises(AdapterDenied) as c:
                call()
            self.assertEqual(c.exception.code, "LEASE_LOST")
        unbound = store.DurableLedger(r.store)
        denied("LEDGER_UNBOUND", unbound.set, auth["auth_id"], "FAILED")


class RaceTests(unittest.TestCase):
    def run_threads(self, path, n, fn):
        out, bar = [], threading.Barrier(n)

        def work(i):
            s = store.Store(path, LIMITS)
            try:
                bar.wait()
                out.append(fn(s, i))
            finally:
                s.close()
        ts = [threading.Thread(target=work, args=(i,)) for i in range(n)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        return out

    def test_concurrent_reservations_cannot_exceed_a_cap(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "acc.db"
            store.Store(path, LIMITS).close()

            def reserve(s, i):  # six jobs each reserve 40 openai cents; the cap is 200 with a buffer of 5 -> four fit
                job = f"job-{i + 1}"
                lease = s.claim(job, f"k{i}", f"p{i}", 100, contract_sha256=CSHA, timeout_seconds=1000, budget_cents=150)
                try:
                    s.attempt(lease, 100, "review", "1", provider="openai", cents=40)
                    return True
                except AdapterDenied as x:
                    return x.code
            res = self.run_threads(path, 6, reserve)
            self.assertEqual((res.count(True), res.count("BUDGET_EXHAUSTED")), (4, 2))
            s = store.Store(path, LIMITS)
            self.assertEqual(s.spend()["by_provider"], {"openai": 160})
            s.close()

    def test_exactly_one_of_many_concurrent_claims_wins(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "acc.db"
            store.Store(path, LIMITS).close()

            def claim(s, i):
                try:
                    s.claim(JOB, "same-key", f"p{i}", 100, contract_sha256=CSHA, timeout_seconds=1000, budget_cents=100)
                    return True
                except AdapterDenied as x:
                    return x.code
            res = self.run_threads(path, 6, claim)
            self.assertEqual((res.count(True), res.count("DUPLICATE_START")), (1, 5))

    def test_exactly_one_of_many_concurrent_attempts_with_one_key_wins(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "acc.db"
            s0 = store.Store(path, LIMITS)
            lease = s0.claim(JOB, "k", "p", 100, contract_sha256=CSHA, timeout_seconds=1000, budget_cents=150)
            s0.close()

            def attempt(s, i):
                try:
                    s.attempt(lease, 100, "develop", "1", provider="anthropic", cents=30)
                    return True
                except AdapterDenied as x:
                    return x.code
            res = self.run_threads(path, 6, attempt)
            self.assertEqual((res.count(True), res.count("ATTEMPT_EXISTS")), (1, 5))

    def test_two_processes_cannot_both_consume_one_authorization(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "acc.db"
            s0 = store.Store(path, LIMITS)
            auth = {"auth_id": "auth-" + "1" * 16, "job_id": JOB, "v": 1, "issued_at": 100, "expires_at": 900}
            lease = s0.claim(JOB, "k", "p", 100, contract_sha256=CSHA, timeout_seconds=1000, budget_cents=100)
            led = store.DurableLedger(s0)
            led.bind(lease, Clock(150))
            led.issue(auth)
            s0.close()

            def consume(s, i):
                try:
                    led = store.DurableLedger(s)
                    led.bind(lease, Clock(200))
                    led.consume(auth, 200)
                    return True
                except AdapterDenied as x:
                    return x.code
            res = self.run_threads(path, 6, consume)
            self.assertEqual((res.count(True), res.count("AUTHORIZATION_USED")), (1, 5))


class ProposalTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent

    def test_the_old_trigger_retirement_is_a_proposal_not_a_workflow_change(self):
        prop = (self.ROOT / "acc/PROPOSAL_RETIRE_OLD_TRIGGERS.md").read_text()
        self.assertIn("issue_comment", prop)
        self.assertIn("NOT applied", prop)
        self.assertFalse(list((self.ROOT / ".github/workflows").glob("*retire*")))

    def test_the_readme_separates_local_durability_from_runner_persistence_and_proposes_an_anchor(self):
        text = (self.ROOT / "acc/README.md").read_text()
        for needle in ("Local durability is not runner persistence", "Durable anchor proposal", "create-only"):
            self.assertIn(needle, text)

    def test_runner_and_store_hold_no_credentials_network_or_environment(self):
        for name in ("runner.py", "store.py"):
            src = (self.ROOT / "acc" / name).read_text()
            self.assertNotRegex(src, r"os\.environ|getenv|import (urllib|socket|http|requests)|from (urllib|socket|http|requests)")


if __name__ == "__main__":
    unittest.main()
