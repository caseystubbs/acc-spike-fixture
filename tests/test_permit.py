"""Offline tests for acc/permit.py: default stopped, and nothing but a fresh owner comment naming this process's nonce admits an
effect. GitHub is a fake; no network, key or provider."""
import json
import os
import subprocess
import sys
import threading
import unittest

from acc import permit as pm
from acc.agent import AdapterDenied
from integration import activation, http

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO, SHA = "caseystubbs/acc-spike-fixture", "a" * 64
T0 = 1_800_000_000


class Owner:
    authorized_owner = "caseystubbs"
    max_budget_cents = 300


def stamp(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class GitHub:
    def __init__(self):
        self.down, self.state, self.comments, self.reads, self.next = False, "open", [], 0, 100
        self.control_comments = []

    control = "open"

    def json(self, path):
        self.reads += 1
        if self.down:
            raise http.TransportError("NETWORK")
        if "/comments?" in path:
            page = int(path.rsplit("page=", 1)[1])
            rows = self.control_comments if "/issues/6/" in path else self.comments
            return [dict(c) if type(c) is dict else c for c in rows[(page - 1) * 100:page * 100]]
        number = int(path.rsplit("/", 1)[1])
        return {"number": number, "state": self.control if number == 6 else self.state}

    def post(self, body, at, login="caseystubbs", kind="User", app=None):
        self.next += 1
        c = {"id": self.next, "body": body, "created_at": stamp(at), "updated_at": stamp(at),
             "user": {"login": login, "type": kind}, "performed_via_github_app": app}
        self.comments.append(c)
        return c


def fresh_process():
    """What a new interpreter starts with. Tests only: production code never resets these."""
    pm._HELD, pm._IN_FLIGHT, pm._BOUNDARY = False, False, None


class Case(unittest.TestCase):
    def setUp(self):
        fresh_process()
        self.gh, self.now, self.mono, self.ran = GitHub(), T0, 50.0, []
        self.p = self.process()

    def process(self):
        """A new permit object: a new nonce, as every restart, redeploy, rollback or restore produces."""
        return pm.RunPermit(self.gh, Owner(), REPO, 9, SHA, control_issue=6, clock=lambda: self.now, monotonic=lambda: self.mono)

    def grant(self, p=None, calls=1, cents=100, ttl=600, at=None, **kw):
        p = p or self.p
        return self.gh.post(f"PERMIT-V1 job-9 {SHA} {p.nonce} {calls} {cents} {ttl}", self.now if at is None else at, **kw)

    def deny(self, code, cents=1, p=None):
        with self.assertRaises(AdapterDenied) as cm:
            (p or self.p).admit(cents)
        self.assertEqual(cm.exception.code, code)

    def gate(self, inner=None, health=None, permit=None):
        class Run:
            def call(_, kind, fn, *a):
                return fn(*a)
        pm._BOUNDARY = None                                               # each test builds its own single boundary
        return pm.PermitGate(permit or self.p, inner or Run(), health or (lambda: None))

    def effect(self, gate, cents=10, fn=None):
        return gate.call("provider_developer", cents, fn or (lambda: self.ran.append(cents)))

    def refused(self, gate, code, **kw):
        ran = list(self.ran)
        with self.assertRaises(AdapterDenied) as cm:
            self.effect(gate, **kw)
        self.assertEqual((cm.exception.code, self.ran), (code, ran))


class DefaultStopped(Case):
    def test_nothing_is_admitted_without_a_permit(self):
        nonce = self.p.nonce
        self.deny("PERMIT_ABSENT")
        self.assertEqual(self.p.nonce, nonce)                             # still waiting for the owner

    def test_a_permit_is_single_use(self):
        self.grant()
        self.effect(self.gate())
        self.refused(self.gate(), "PERMIT_ABSENT")                        # the comment is still posted and unexpired
        self.assertEqual(self.ran, [10])

    def test_a_second_admission_without_sending_is_refused_too(self):
        self.grant()
        self.p.admit(1)
        self.deny("PERMIT_CONSUMED")
        self.deny("PERMIT_ABSENT")

    def test_the_reserved_cost_is_explicit_and_capped(self):
        for cents in (0, -1, True, 1.5, None):
            self.deny("BAD_COST", cents=cents)
        self.grant(cents=25)
        self.deny("COST_OVER_PERMIT", cents=26)
        self.deny("PERMIT_ABSENT", cents=1)
        self.grant(cents=301)                                             # over the policy ceiling of 300
        self.deny("PERMIT_INVALID")

    def test_only_one_call_can_be_written(self):
        for calls in (0, 2, 20):
            self.grant(calls=calls)
            self.deny("PERMIT_INVALID")

    def test_only_the_owner_typing_an_unedited_exact_line_counts(self):
        def line():
            return f"PERMIT-V1 job-9 {SHA} {self.p.nonce} 1 10 600"
        invalid = [lambda: self.gh.post(line(), T0, app={"slug": "claude", "id": 1236702}),
                   lambda: self.gh.post(line(), T0, app={"slug": "chatgpt-codex-connector", "id": 1144995}),
                   lambda: self.gh.post(line(), T0, app={}), lambda: self.gh.post(line(), T0, kind="Bot"),
                   lambda: self.gh.post(line(), T0).update(updated_at=stamp(T0 + 1)),
                   lambda: self.gh.post(line() + " please", T0), lambda: self.gh.post("note\n" + line(), T0),
                   lambda: self.gh.post(line().replace("job-9", "job-8"), T0),
                   lambda: self.gh.post(line().replace(SHA, "b" * 64), T0),
                   lambda: self.gh.post(line().replace(" 600", " 901"), T0)]
        for make in invalid:
            self.gh.comments = []
            nonce = self.p.nonce
            make()
            self.deny("PERMIT_INVALID")
            self.assertNotEqual(self.p.nonce, nonce)
        self.gh.comments = []
        self.gh.post(line(), T0, login="someone")                         # another account is not evidence at all
        self.gh.post(line().replace(self.p.nonce, "0" * 32), T0)
        self.deny("PERMIT_ABSENT")

    def test_ambiguity_voids_the_nonce_for_good(self):
        for second in (dict(), dict(cents=99), dict(app={"slug": "claude", "id": 1})):
            self.gh.comments = []
            first, other = self.grant(), self.grant(**second)
            nonce = self.p.nonce
            self.deny("PERMIT_AMBIGUOUS")
            self.gh.comments.remove(other)
            self.assertNotEqual(self.p.nonce, nonce)
            self.deny("PERMIT_ABSENT")
            self.assertEqual(self.gh.comments, [first])

    def test_ambiguity_arriving_during_the_health_check(self):
        self.grant()
        self.refused(self.gate(health=lambda: self.grant() and None), "PERMIT_AMBIGUOUS")
        self.gh.comments.pop()
        self.refused(self.gate(), "PERMIT_ABSENT")

    def test_expiry_is_bounded_by_both_clocks(self):
        for wall, mono, at in ((61, 0, 0), (0, 0, -61), (0, 0, 120)):
            self.gh.comments = []
            self.now = T0 + wall
            self.grant(ttl=60, at=T0 + at)
            self.deny("PERMIT_EXPIRED")


class Boundary(Case):
    """Freshness, identity and stop state are read again where the effect is sent, after everything slow."""

    def slow(self, wall=0.0, mono=0.0):
        def health():
            self.now, self.mono = self.now + wall, self.mono + mono
        return health

    def test_expiry_during_the_health_check_on_either_clock(self):
        for wall, mono in ((61, 61), (61, 0), (0, 61)):
            self.now, self.gh.comments = T0, []
            self.grant(ttl=60)
            self.refused(self.gate(health=self.slow(wall, mono)), "PERMIT_EXPIRED")

    def test_expiry_during_a_slow_inner_gate(self):
        case = self

        class Slow:
            def call(_, kind, fn, *a):
                case.now, case.mono = case.now + 61, case.mono + 61
                return fn(*a)
        self.grant(ttl=60)
        self.refused(self.gate(inner=Slow()), "PERMIT_EXPIRED")

    def test_anything_that_changes_during_the_health_check_is_seen(self):
        for change, code in (
                (lambda: self.gh.post("HOLD-V1", T0), "OWNER_HOLD"),
                (lambda: setattr(self.gh, "control", "closed"), "GLOBAL_STOP"),
                (lambda: setattr(self.gh, "state", "closed"), "ISSUE_NOT_OPEN"),
                (lambda: self.gh.comments.clear(), "PERMIT_REVOKED"),
                (lambda: self.gh.comments[0].update(updated_at=stamp(T0 + 2)), "PERMIT_INVALID"),
                (lambda: setattr(self.gh, "down", True), "STOP_STATE_UNKNOWN")):
            fresh_process()
            self.gh, self.p = GitHub(), None
            self.p = self.process()
            self.grant()
            self.refused(self.gate(health=lambda: change() and None), code)

    def test_a_replaced_permit_is_not_the_admitted_one(self):
        self.grant()

        def swap():
            body = self.gh.comments.pop()["body"]
            self.gh.post(body, T0)                                        # same words, another comment
        self.refused(self.gate(health=swap), "PERMIT_REVOKED")

    def test_a_slow_final_read_is_not_used(self):
        self.grant()
        real, reads = self.gh.json, []

        def late(path):
            reads.append(path)
            if len(reads) > 4:                                            # the admission read is four requests
                self.mono += pm.MAX_SEND_GAP
            return real(path)
        self.gh.json = late
        self.refused(self.gate(), "BOUNDARY_SLOW")

    def test_the_health_check_is_required_and_must_answer_none(self):
        with self.assertRaises(TypeError):
            pm.PermitGate(self.p, activation.new_gate())
        with self.assertRaises(TypeError):
            pm.PermitGate(self.p, activation.new_gate(), None)

        def boom():
            raise OSError()
        for health, code in ((lambda: "WITNESS_UNAVAILABLE", "WITNESS_UNAVAILABLE"), (lambda: False, "DEPENDENCY_UNKNOWN"),
                             (boom, "DEPENDENCY_UNKNOWN")):
            self.gh.comments = []
            self.grant()
            self.refused(self.gate(health=health), code)
            self.refused(self.gate(), "PERMIT_ABSENT")

    def test_an_inner_gate_cannot_send_twice_or_later(self):
        kept = []

        class Retry:
            def call(_, kind, fn, *a):
                kept.append(fn)
                fn(*a)
                return fn(*a)

        class Defer:
            def call(_, kind, fn, *a):
                kept.append(fn)
        for inner, sent in ((Retry(), [10]), (Defer(), [])):
            self.ran.clear()
            self.grant()
            asked = []
            try:
                self.effect(self.gate(inner=inner, health=lambda: asked.append(1) and None))
            except AdapterDenied as e:
                self.assertEqual(e.code, "PERMIT_CONSUMED")
            with self.assertRaises(AdapterDenied):
                kept[-1]()
            self.assertEqual((self.ran, len(asked)), (sent, len(sent)))  # a closed send is refused before anything runs
            self.gh.comments = []

    def test_the_permit_is_spent_before_the_effect_starts(self):
        self.grant()
        nonce, seen = self.p.nonce, []
        self.effect(self.gate(), fn=lambda: seen.append(self.p.nonce))
        self.assertNotEqual(seen, [nonce])


class Stops(Case):
    def test_a_global_stop_kills_a_sibling_that_was_not_polling(self):
        for stop, lift, code in (
                (lambda: setattr(self.gh, "control", "closed"), lambda: setattr(self.gh, "control", "open"), "GLOBAL_STOP"),
                (lambda: setattr(self.gh, "down", True), lambda: setattr(self.gh, "down", False), "STOP_STATE_UNKNOWN")):
            sibling = self.process()
            self.grant(p=sibling)
            nonce = sibling.nonce
            stop()
            self.deny(code)                                               # only self.p looks
            lift()
            self.assertNotEqual(sibling.nonce, nonce)
            self.deny("PERMIT_ABSENT", p=sibling)                         # its posted, unexpired permit is dead
            self.gh.comments = []

    def test_every_kind_of_stop_advances_the_epoch(self):
        def ambiguous():
            self.grant()
            self.grant()

        def health():
            self.grant()
            self.refused(self.gate(health=lambda: "DOWN"), "DOWN")

        def unknown_outcome():
            self.grant()

            def lost():
                raise TimeoutError()
            with self.assertRaises(TimeoutError):
                self.effect(self.gate(), fn=lost)

        def close_issue():
            self.gh.state = "closed"
            self.deny("ISSUE_NOT_OPEN")
            self.gh.state = "open"
        for act in (lambda: (ambiguous(), self.deny("PERMIT_AMBIGUOUS")), health, unknown_outcome, close_issue,
                    lambda: self.p.void()):
            self.gh.comments = []
            sibling = self.process()
            nonce = sibling.nonce
            act()
            self.assertNotEqual(sibling.nonce, nonce)

    def test_the_epoch_only_rises(self):
        seen = [pm._EPOCH]
        for _ in range(3):
            self.p.void()
            seen.append(pm._EPOCH)
        self.assertEqual(seen, sorted(set(seen)))

    def test_a_hold_holds_the_whole_process_after_it_is_deleted(self):
        sibling = self.process()
        hold = self.gh.post("HOLD-V1 stop", T0, app={"slug": "chatgpt-codex-connector", "id": 1})
        self.deny("OWNER_HOLD")
        self.gh.comments.remove(hold)
        for p in (self.p, sibling, self.process()):
            self.grant(p=p)
            self.deny("OWNER_HOLD", p=p)
            self.gh.comments = []

    def test_a_stop_asked_during_an_observed_outage_holds_after_reconnect(self):
        self.grant()
        self.gh.down = True
        self.deny("STOP_STATE_UNKNOWN")
        self.gh.down = False
        self.deny("PERMIT_ABSENT")

    def test_an_outage_nobody_observed_is_bounded_only_by_expiry(self):
        self.grant(ttl=600)
        self.gh.down = True
        self.gh.down = False
        self.effect(self.gate())                                          # the stated limit of this design
        self.assertEqual(self.ran, [10])

    def test_unreadable_unbounded_or_malformed_history_voids(self):
        def broken(**change):
            c = self.gh.post("x", T0)
            c.update(change)
        bad = [lambda: self.gh.comments.append("junk"), lambda: broken(user="someone"), lambda: broken(user=None),
               lambda: broken(user={"login": 7, "type": "User"}), lambda: broken(body=None), lambda: broken(id="1"),
               lambda: broken(id=True), lambda: broken(created_at=None), lambda: broken(created_at="yesterday"),
               lambda: broken(performed_via_github_app="claude"),
               lambda: self.gh.post("x", T0).pop("performed_via_github_app"),
               lambda: self.gh.comments.append(dict(self.gh.comments[0]))]
        for make in bad:
            self.gh.comments = []
            permit = self.grant()
            make()
            self.deny("STOP_STATE_UNKNOWN")
            self.gh.comments = [permit]
            self.deny("PERMIT_ABSENT")
        self.gh.comments = []
        for _ in range(1000):
            self.gh.post("x", T0)
        self.deny("TOO_MANY_PAGES")

    def test_an_issue_answer_for_another_number_or_state_is_unknown(self):
        real = self.gh.json
        for answer in ({"number": 8, "state": "open"}, {"number": 9, "state": "weird"}, None, []):
            self.grant()
            self.gh.json = lambda path: real(path) if "/comments?" in path or path.endswith("/6") else answer
            self.deny("STOP_STATE_UNKNOWN")
            self.gh.json, self.gh.comments = real, []


class Restarts(Case):
    def test_restart_and_replay_across_real_processes(self):
        """A second interpreter is given this process's posted, valid permit."""
        self.grant()
        child = ("import json,sys\n"
                 "from tests.test_permit import *\n"
                 "nonce, body = json.load(sys.stdin)\n"
                 "gh = GitHub(); gh.post(body, T0)\n"
                 "p = pm.RunPermit(gh, Owner(), REPO, 9, SHA, control_issue=6, clock=lambda: T0)\n"
                 "try:\n    p.admit(1); out = 'ADMITTED'\n"
                 "except AdapterDenied as e:\n    out = e.code\n"
                 "print(out, p.nonce == nonce)\n")
        r = subprocess.run([sys.executable, "-B", "-c", child], input=json.dumps([self.p.nonce, self.gh.comments[0]["body"]]),
                           capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(r.stdout.split(), ["PERMIT_ABSENT", "False"], r.stderr)

    def test_restoring_the_comment_history_replays_nothing(self):
        self.grant()
        before = [dict(c) for c in self.gh.comments]
        self.effect(self.gate())
        self.gh.comments = before                                         # the remote view rolled back
        self.refused(self.gate(), "PERMIT_ABSENT")
        self.refused(self.gate(permit=self.process()), "PERMIT_ABSENT")

    def test_it_depends_on_nothing_that_can_be_restored(self):
        with open(pm.__file__, encoding="utf-8") as f:
            text = f.read()
        for word in ("sqlite", "psycopg", "environ", "open(", "anchor", "pgstore", "import os"):
            self.assertNotIn(word, text)

    def test_process_death_mid_call_leaves_no_resumable_authority(self):
        class Death(BaseException):
            pass

        def die():
            self.ran.append("sent")
            raise Death()
        self.grant()
        with self.assertRaises(Death):
            self.effect(self.gate(), fn=die)
        self.refused(self.gate(), "PERMIT_ABSENT")
        self.refused(self.gate(permit=self.process()), "PERMIT_ABSENT")

    def test_an_unknown_outcome_is_never_retried(self):
        def lost():
            self.ran.append("sent")
            raise TimeoutError()
        self.grant()
        with self.assertRaises(TimeoutError):
            self.effect(self.gate(), fn=lost)
        self.refused(self.gate(), "PERMIT_ABSENT")
        self.assertEqual(self.ran, ["sent"])


class OneAtATime(Case):
    def test_one_effect_boundary_per_process(self):
        self.gate()
        first = pm.PermitGate
        other = self.process()
        with self.assertRaises(AdapterDenied) as cm:
            first(other, activation.new_gate(), lambda: None)
        self.assertEqual(cm.exception.code, "ONE_JOB_PER_PROCESS")

    def test_concurrent_attempts_send_once(self):
        self.grant()
        gate, go = self.gate(), threading.Barrier(20)

        def one():
            go.wait()
            try:
                self.effect(gate)
            except AdapterDenied:
                pass
        ts = [threading.Thread(target=one) for _ in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(self.ran, [10])

    def test_an_effect_cannot_start_another_inside_itself(self):
        self.grant()
        gate, seen = self.gate(), []

        def nested():
            self.grant()                                                  # even with a fresh permit for the new nonce
            try:
                self.effect(gate)
            except AdapterDenied as e:
                seen.append(e.code)
        self.effect(gate, fn=nested)
        self.assertEqual((seen, self.ran), (["EFFECT_IN_FLIGHT"], []))

    def test_nothing_is_sent_after_the_process_has_seen_a_stop(self):
        self.grant()
        paused, resume, order = threading.Event(), threading.Event(), []

        def send():
            paused.set()
            resume.wait(5)
            order.append("sent")

        def observe():
            try:
                self.p.admit(1)
            except AdapterDenied as e:
                order.append(e.code)
        sender = threading.Thread(target=self.effect, args=(self.gate(),), kwargs={"fn": send})
        sender.start()
        self.assertTrue(paused.wait(5))
        self.gh.post("HOLD-V1", T0)
        watcher = threading.Thread(target=observe)
        watcher.start()
        watcher.join(0.2)
        self.assertEqual(order, [])
        resume.set()
        sender.join(5)
        watcher.join(5)
        self.assertEqual(order, ["sent", "OWNER_HOLD"])


class DenyOnlyWiring(Case):
    """The pilot boundary as it would be wired, with the real production gate and a fake provider."""

    def test_the_fake_provider_is_never_reached(self):
        self.grant()
        with self.assertRaises(activation.EffectDenied) as cm:
            self.effect(self.gate(inner=activation.new_gate()))
        self.assertEqual((cm.exception.code, self.ran), ("LIVE_DISABLED", []))

    def test_the_permit_is_spent_even_though_the_gate_denied(self):
        self.grant()
        with self.assertRaises(activation.EffectDenied):
            self.effect(self.gate(inner=activation.new_gate()))
        self.refused(self.gate(inner=activation.new_gate()), "PERMIT_ABSENT")


if __name__ == "__main__":
    unittest.main()
