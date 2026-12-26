"""Offline tests for acc/permit.py: default stopped, and nothing but a fresh owner comment naming this process's nonce admits an
effect. GitHub is a fake; no network, key or provider."""
import threading
import unittest

from acc import permit as pm
from acc.agent import AdapterDenied
from integration import activation, http

REPO, SHA = "caseystubbs/acc-spike-fixture", "a" * 64
T0 = 1_800_000_000


class Owner:
    authorized_owner = "caseystubbs"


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


class Case(unittest.TestCase):
    def setUp(self):
        self.gh, self.now, self.mono, self.ran = GitHub(), T0, 50.0, []
        self.p = self.process()

    def process(self):
        """A new process: what every restart, redeploy, rollback or restore produces."""
        return pm.RunPermit(self.gh, Owner(), REPO, 9, SHA, control_issue=6, clock=lambda: self.now, monotonic=lambda: self.mono)

    def grant(self, p=None, calls=3, cents=100, ttl=600, at=None, **kw):
        p = p or self.p
        return self.gh.post(f"PERMIT-V1 job-9 {SHA} {p.nonce} {calls} {cents} {ttl}", self.now if at is None else at, **kw)

    def deny(self, code, cents=1, p=None):
        with self.assertRaises(AdapterDenied) as cm:
            (p or self.p).admit(cents)
        self.assertEqual(cm.exception.code, code)

    def gate(self, inner=None, health=None):
        class Run:
            def call(_, kind, fn, *a):
                return fn(*a)
        return pm.PermitGate(self.p, inner or Run(), health or (lambda: None))

    def effect(self, gate, cents=10, fn=None):
        return gate.call("provider_developer", cents, fn or (lambda: self.ran.append(cents)))


class DefaultStopped(Case):
    def test_nothing_is_admitted_without_a_permit(self):
        self.deny("PERMIT_ABSENT")

    def test_a_permit_bounds_calls_and_cents_and_every_admission_reads_again(self):
        self.grant(calls=3, cents=25)
        self.p.admit(10)
        seen = self.gh.reads
        self.p.admit(10)
        self.assertGreaterEqual(self.gh.reads - seen, 2)
        self.deny("PERMIT_EXHAUSTED", cents=6)
        self.deny("PERMIT_ABSENT", cents=0)                              # used up: a new nonce, a new permit

    def test_the_call_count_is_a_bound_of_its_own(self):
        self.grant(calls=1)
        self.p.admit(0)
        self.deny("PERMIT_EXHAUSTED", cents=0)

    def test_only_the_owner_typing_an_unedited_exact_line_counts(self):
        line = f"PERMIT-V1 job-9 {SHA} {self.p.nonce} 1 10 600"
        for app in ({"slug": "claude", "id": 1236702}, {"slug": "chatgpt-codex-connector", "id": 1144995}, {}):
            self.gh.post(line, T0, app=app)
        self.gh.post(line, T0, login="someone")
        self.gh.post(line, T0, kind="Bot")
        self.gh.post(line, T0)["updated_at"] = stamp(T0 + 1)
        for body in (line + " please", "note\n" + line, line.replace("job-9", "job-8"), line.replace(SHA, "b" * 64),
                     line.replace(self.p.nonce, "0" * 32), line.replace(" 600", " 901"), line.replace(" 1 10", " 21 10")):
            self.gh.post(body, T0)
        self.deny("PERMIT_ABSENT")

    def test_two_permits_for_one_nonce_admit_nothing(self):
        self.grant()
        self.grant(cents=9000)
        self.deny("PERMIT_AMBIGUOUS")

    def test_expiry_is_bounded_by_both_clocks(self):
        self.grant(ttl=60)
        self.p.admit(1)
        self.mono += 61                                                   # wall clock held back
        self.deny("PERMIT_EXPIRED")
        self.grant(ttl=60, at=T0 - 61)
        self.deny("PERMIT_EXPIRED")
        self.grant(ttl=60, at=T0 + 120)
        self.deny("PERMIT_EXPIRED")

    def test_bad_cost_is_refused(self):
        self.grant()
        for bad in (-1, True, 1.5, None):
            self.deny("BAD_COST", cents=bad)


class Stops(Case):
    def test_a_stop_asked_during_an_outage_holds_after_reconnect(self):
        self.grant()
        self.p.admit(1)
        nonce = self.p.nonce
        self.gh.down = True                                               # the owner cannot record anything
        self.deny("STOP_STATE_UNKNOWN")
        self.gh.down = False                                              # the old permit is still posted and unexpired
        self.assertNotEqual(self.p.nonce, nonce)
        self.deny("PERMIT_ABSENT")
        self.grant()                                                      # only a fresh authorization resumes
        self.p.admit(1)

    def test_an_outage_nobody_observed_is_bounded_only_by_expiry(self):
        self.grant(ttl=600)
        self.p.admit(1)
        self.gh.down = True
        self.gh.down = False                                              # came and went between two effects
        self.p.admit(1)                                                   # the stated limit of this design
        self.now, self.mono = T0 + 601, self.mono + 601
        self.deny("PERMIT_EXPIRED")

    def test_another_dependency_failing_also_voids_the_permit(self):
        state = {"code": None}

        def health():
            if state["code"] == "raise":
                raise OSError()
            return state["code"]
        for failure in ("WITNESS_UNAVAILABLE", "raise"):
            self.grant()
            gate = self.gate(health=health)
            self.effect(gate)
            state["code"] = failure
            with self.assertRaises(AdapterDenied):
                self.effect(gate)
            state["code"] = None
            with self.assertRaises(AdapterDenied) as cm:
                self.effect(gate)
            self.assertEqual(cm.exception.code, "PERMIT_ABSENT")
        self.assertEqual(self.ran, [10, 10])

    def test_a_hold_from_any_owner_origin_is_final_for_this_process_and_outlives_a_restart(self):
        self.grant()
        self.p.admit(1)
        hold = self.gh.post("HOLD-V1 stop", T0, app={"slug": "chatgpt-codex-connector", "id": 1144995})
        self.deny("OWNER_HOLD")
        self.grant(p=self.process())
        self.deny("OWNER_HOLD", p=self.process())
        self.gh.comments.remove(hold)
        self.deny("OWNER_HOLD")                                           # deleting it does not revive this process
        self.deny("PERMIT_ABSENT", p=self.process())                      # and a new one still needs its own permit

    def test_closing_the_issue_voids(self):
        self.grant()
        self.p.admit(1)
        self.gh.state = "closed"
        self.deny("ISSUE_NOT_OPEN")
        self.gh.state = "open"
        self.deny("PERMIT_ABSENT")

    def test_a_deleted_or_edited_permit_is_revoked_and_stays_revoked(self):
        for change in (lambda c: self.gh.comments.remove(c), lambda c: c.update(updated_at=stamp(T0 + 5))):
            c = self.grant()
            self.p.admit(1)
            kept = dict(c)
            change(c)
            self.deny("PERMIT_REVOKED")
            self.gh.comments = [kept]
            self.deny("PERMIT_ABSENT")
            self.gh.comments = []

    def test_unreadable_or_unbounded_history_is_unknown(self):
        self.grant()
        for i in range(1000):
            self.gh.post("x", T0)
        self.deny("TOO_MANY_PAGES")

    def test_any_malformed_record_voids_the_permit_for_good(self):
        def broken(**change):
            c = self.gh.post("x", T0)
            c.update(change)
            return c
        bad = [lambda: self.gh.comments.append("junk"), lambda: broken(user="someone"), lambda: broken(user=None),
               lambda: broken(user={"login": 7, "type": "User"}), lambda: broken(body=None), lambda: broken(id="1"),
               lambda: broken(id=True), lambda: broken(created_at=None), lambda: broken(created_at="yesterday"),
               lambda: broken(performed_via_github_app="claude"), lambda: broken().pop("performed_via_github_app"),
               lambda: self.gh.comments.append(dict(self.gh.comments[0]))]      # the same id twice
        for make in bad:
            self.gh.comments = []
            permit = self.grant()
            self.p.admit(1)
            nonce = self.p.nonce
            make()
            self.deny("STOP_STATE_UNKNOWN")
            self.assertNotEqual(self.p.nonce, nonce)
            self.gh.comments = [permit]                                   # the history reads cleanly again
            self.deny("PERMIT_ABSENT")

    def test_an_issue_answer_for_another_number_or_state_is_unknown(self):
        real = self.gh.json
        for answer in ({"number": 8, "state": "open"}, {"number": 9, "state": "weird"}, None, []):
            self.grant()
            self.gh.json = lambda path: real(path) if "/comments?" in path or path.endswith("/6") else answer
            self.deny("STOP_STATE_UNKNOWN")
            self.gh.json, self.gh.comments = real, []

    def test_the_control_issue_stops_every_job(self):
        for stop, code, undo in (
                (lambda: setattr(self.gh, "control", "closed"), "GLOBAL_STOP", lambda: setattr(self.gh, "control", "open")),
                (lambda: self.gh.control_comments.append(self.gh.comments.pop()), "OWNER_HOLD",
                 lambda: self.gh.control_comments.clear())):
            self.p = self.process()
            self.gh.comments = []
            self.grant()
            self.p.admit(1)
            if code == "OWNER_HOLD":
                self.gh.post("HOLD-V1 everything", T0)
            stop()
            self.deny(code)
            undo()
            with self.assertRaises(AdapterDenied):                        # lifting it revives nothing
                self.p.admit(0)


class Restarts(Case):
    def test_restart_redeploy_rollback_and_restore_need_a_new_permit(self):
        """The permit reads no database, anchor, file or variable, so restoring any of them restores nothing here."""
        self.grant()
        self.p.admit(1)
        after = self.process()
        self.assertNotEqual(after.nonce, self.p.nonce)
        self.deny("PERMIT_ABSENT", p=after)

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
        self.grant(calls=1)
        with self.assertRaises(Death):
            self.effect(self.gate(), fn=die)
        self.deny("PERMIT_ABSENT", p=self.process())

    def test_an_unknown_outcome_voids_and_the_reservation_is_never_returned(self):
        def lost():
            self.ran.append("sent")
            raise TimeoutError()
        self.grant(calls=5, cents=10)
        with self.assertRaises(TimeoutError):
            self.effect(self.gate(), cents=10, fn=lost)
        with self.assertRaises(AdapterDenied) as cm:
            self.effect(self.gate(), cents=0)
        self.assertEqual((cm.exception.code, self.ran), ("PERMIT_ABSENT", ["sent"]))


class Effects(Case):
    def test_nothing_is_sent_after_the_process_has_seen_a_stop(self):
        """The reviewed race: an admitted effect paused before sending while another thread reads a new hold."""
        self.grant(calls=5)
        paused, resume, order = threading.Event(), threading.Event(), []

        class Slow:
            def call(_, kind, fn, *a):
                paused.set()
                resume.wait(5)
                return fn(*a)

        def observe():
            try:
                self.p.admit(1)
            except AdapterDenied as e:
                order.append(e.code)
        sender = threading.Thread(target=self.effect, args=(self.gate(inner=Slow()),), kwargs={"fn": lambda: order.append("sent")})
        sender.start()
        self.assertTrue(paused.wait(5))
        self.gh.post("HOLD-V1", T0)
        watcher = threading.Thread(target=observe)
        watcher.start()
        watcher.join(0.2)
        self.assertEqual(order, [])                                       # it cannot see the stop while a send is pending
        resume.set()
        sender.join(5)
        watcher.join(5)
        self.assertEqual(order, ["sent", "OWNER_HOLD"])
        with self.assertRaises(AdapterDenied):
            self.effect(self.gate())

    def test_one_jobs_send_holds_back_another_jobs_reading(self):
        other, order = self.process(), []
        self.grant()
        resume, paused = threading.Event(), threading.Event()

        def send():
            paused.set()
            resume.wait(5)
            order.append("sent")

        def observe():
            try:
                other.admit(1)
            except AdapterDenied:
                order.append("read")
        sender = threading.Thread(target=self.effect, args=(self.gate(),), kwargs={"fn": send})
        sender.start()
        self.assertTrue(paused.wait(5))
        watcher = threading.Thread(target=observe)
        watcher.start()
        watcher.join(0.2)
        resume.set()
        sender.join(5)
        watcher.join(5)
        self.assertEqual(order, ["sent", "read"])

    def test_the_health_check_cannot_be_left_out(self):
        with self.assertRaises(TypeError):
            pm.PermitGate(self.p, activation.new_gate())
        with self.assertRaises(TypeError):
            pm.PermitGate(self.p, activation.new_gate(), None)

    def test_concurrent_attempts_never_pass_the_bound(self):
        self.grant(calls=5, cents=50)
        got, go = [], threading.Barrier(20)

        def one():
            go.wait()
            try:
                self.p.admit(10)
                got.append(1)
            except AdapterDenied:
                pass
        ts = [threading.Thread(target=one) for _ in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(len(got), 5)

    def test_the_production_effect_gate_still_denies_behind_a_permit(self):
        self.grant()
        with self.assertRaises(activation.EffectDenied):
            self.effect(self.gate(inner=activation.new_gate()))
        self.assertEqual(self.ran, [])


if __name__ == "__main__":
    unittest.main()
