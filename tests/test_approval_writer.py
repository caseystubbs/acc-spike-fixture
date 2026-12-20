"""Essential acceptance tests for the live approval writer. Ephemeral keys, mocked transports; no network, no real check is created."""
import io
import json
import unittest
from contextlib import redirect_stdout

from deploy import approval_writer as aw
from integration import config
from signing import jwt as sjwt
from tests import test_signing as ts
import hashlib

from tests.test_gate_verifier import BASE, HEAD, OTHER, SPIKE_DIFF
from tests.test_integration import FakeGH, R, comment, pr_routes

CFG = config.Config(app_b_id=ts.B_ID, app_b_installation_id=ts.B_INST, app_c_id=ts.C_ID, app_c_installation_id=ts.C_INST)
RUNS = f"/repos/{R}/commits/{HEAD}/check-runs?per_page=100"
OPEN = f"/repos/{R}/pulls?state=open&per_page=100"


class Poster:
    def __init__(self, gh, app=ts.B_ID, fail=None, readback=True):
        self.gh, self.app, self.fail, self.readback, self.bodies, self.tokens = gh, app, fail, readback, [], []

    def create(self, header, body):
        if self.fail:
            raise sjwt.SigningError(self.fail)
        self.bodies.append(body)
        self.tokens.append(header)
        runs = self.gh.routes.setdefault(RUNS, {"total_count": 0, "check_runs": []})
        if self.readback:
            runs["check_runs"].append({"id": 1, "name": body["name"], "head_sha": body["head_sha"], "conclusion": "success",
                                       "app": {"id": self.app}})
            runs["total_count"] = len(runs["check_runs"])
        return {}


def rig(comments=None, head=HEAD, **kw):
    gh = pr_routes(comments if comments is not None else [comment(1)], head=head)
    gh.routes[OPEN] = [{"number": 12}]
    gh.routes[RUNS] = {"total_count": 0, "check_runs": []}
    gh.routes[f"/repos/{R}/commits/{OTHER}/check-runs?per_page=100"] = {"total_count": 0, "check_runs": []}
    t = ts.Fake(ts.B_ID, ts.KEY_B, ts.B_INST, ts.PERM_B)
    return gh, t, Poster(gh, **kw)


def go(gh, t, p):
    return aw.run(CFG, ts.PB, gh, t, p, lambda: ts.NOW)


class Writer(unittest.TestCase):
    def test_a_verified_receipt_gets_exactly_one_acc_gate_check_on_that_exact_head_with_readback(self):
        gh, t, p = rig()
        self.assertEqual(go(gh, t, p), [{"pr": 12, "head": HEAD, "outcome": "WRITTEN"}])
        self.assertEqual([(b["name"], b["head_sha"], b["status"], b["conclusion"]) for b in p.bodies], [("acc/gate", HEAD, "completed", "success")])
        self.assertEqual(go(gh, t, p)[0]["code"], "ALREADY_PRESENT")                       # idempotent: never a second run
        self.assertEqual(len([c for c in t.calls if c[0] == "POST"]), 1)                   # and no token minted for it
        self.assertEqual(len(p.bodies), 1)
        self.assertTrue(all(m == "GET" or "/access_tokens" in path for m, path, _ in t.calls))   # only the vetted token path writes

    def test_no_trusted_receipt_a_moved_pr_or_a_halt_means_no_check_and_no_token(self):
        for kw, want in (({"comments": []}, "NO_TRUSTED_RECEIPT"), ({"comments": [comment(1)], "head": OTHER}, "RECEIPT_REFS_MISMATCH")):
            gh, t, p = rig(**kw)
            r = go(gh, t, p)
            self.assertEqual((r[0]["outcome"], p.bodies, t.calls), ("DENIED", [], []), want)
        for halt in ('HALT-V1 {}', ' > HALT-V1 {}'):
            gh, t, p = rig([comment(1), comment(2, halt, app={"id": 1, "slug": "x"})])
            self.assertEqual((go(gh, t, p), p.bodies, t.calls), ([{"outcome": "HALTED_OR_UNREADABLE"}], [], []))
        gh, t, p = rig()
        gh.routes[f"/repos/{R}/issues/6/comments?per_page=100&page=1"] = None
        self.assertEqual(go(gh, t, p), [{"outcome": "HALTED_OR_UNREADABLE"}])

    def test_unbounded_unreadable_or_mismatched_sources_and_failures_fail_closed(self):
        gh, t, p = rig()
        gh.routes[OPEN] = [{"number": n} for n in range(100)]
        self.assertEqual(go(gh, t, p), [{"outcome": "PR_LIST_UNREADABLE_OR_UNBOUNDED"}])
        gh, t, p = rig()
        gh.routes[RUNS] = None
        self.assertEqual(go(gh, t, p)[0]["code"], "CHECKS_UNREADABLE")
        gh, t, p = rig(readback=False)
        self.assertEqual(go(gh, t, p)[0]["outcome"], "READBACK_MISMATCH")
        gh, t, p = rig(app=999)
        self.assertEqual(go(gh, t, p)[0]["outcome"], "READBACK_MISMATCH")                  # a run from another app does not count
        gh, t, p = rig(fail="HTTP_403")
        self.assertEqual(go(gh, t, p)[0], {"pr": 12, "head": HEAD, "outcome": "FAILED", "code": "HTTP_403"})
        gh, t, _ = rig()
        t.over["tok"] = {"permissions": {"checks": "write", "contents": "write"}}
        self.assertEqual(go(gh, t, Poster(gh))[0]["outcome"], "FAILED")                    # a token with extra permissions is refused

    def test_the_only_write_is_a_fixed_shape_check_run_and_the_process_refuses_unsafe_environments(self):
        poster = aw.CheckPoster(opener=lambda *a, **k: self.fail("sent"))
        base = {"name": "acc/gate", "head_sha": HEAD, "status": "completed", "conclusion": "success", "output": {}}
        for bad in (dict(base, name="other"), dict(base, conclusion="failure"), dict(base, status="in_progress"),
                    dict(base, head_sha="main"), {**base, "extra": 1}, {k: v for k, v in base.items() if k != "output"}, "x"):
            with self.assertRaises(sjwt.SigningError):
                poster.create("Bearer t", bad)
        with self.assertRaises(sjwt.SigningError):
            poster.create("t", base)
        env = {"ACC_APP_B_PRIVATE_KEY": "k", "ACC_READONLY_TOKEN": "t"}
        self.assertIsNone(aw.refusal(["x", aw.CONFIRM], env))
        for argv, e, why in ((["x"], env, "USAGE"), (["x", aw.CONFIRM], dict(env, ACC_APP_C_PRIVATE_KEY="k"), "OTHER_ROLE_KEY_PRESENT"),
                             (["x", aw.CONFIRM], {"ACC_READONLY_TOKEN": "t"}, "NO_ROLE_KEY"),
                             (["x", aw.CONFIRM], {"ACC_APP_B_PRIVATE_KEY": "k"}, "NO_READONLY_TOKEN")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(aw.main(argv, e), 2)
            self.assertEqual(json.loads(buf.getvalue()), {"error": why})


class Racing(ts.Fake):
    """A transport whose token request (the moment between the decision and the effect) changes the world once."""

    def __init__(self, change, *a, **k):
        super().__init__(*a, **k)
        self.change, self.fired = change, False

    def request(self, method, path, bearer, body=None):
        if method == "POST" and not self.fired:
            self.fired = True
            self.change()
        return super().request(method, path, bearer, body)


PR_PATH = f"/repos/{R}/pulls/12"
COMMENTS = f"/repos/{R}/issues/6/comments?per_page=100&page=1"
DIFF = (PR_PATH, "application/vnd.github.diff")


class Race(unittest.TestCase):
    def test_anything_that_changes_between_the_decision_and_the_effect_denies_it(self):
        pr = lambda gh: gh.routes[PR_PATH]
        cases = {
            "head moved": (lambda gh: pr(gh)["head"].update(sha=OTHER), "CHANGED_BEFORE_EFFECT"),
            "base moved": (lambda gh: pr(gh)["base"].update(sha=OTHER), "CHANGED_BEFORE_EFFECT"),
            "main moved": (lambda gh: gh.routes.update({f"/repos/{R}/git/ref/heads/main": {"object": {"sha": OTHER}}}), "CHANGED_BEFORE_EFFECT"),
            "pr closed": (lambda gh: pr(gh).update(state="closed"), "CHANGED_BEFORE_EFFECT"),
            "now draft": (lambda gh: pr(gh).update(draft=True), "CHANGED_BEFORE_EFFECT"),
            "diff changed": (lambda gh: gh.raws.update({DIFF: SPIKE_DIFF + b"\n"}), "CHANGED_BEFORE_EFFECT"),
            "receipt gone": (lambda gh: gh.routes.update({COMMENTS: []}), "CHANGED_BEFORE_EFFECT"),
            "receipt edited": (lambda gh: gh.routes.update({COMMENTS: [comment(1, edited=True)]}), "CHANGED_BEFORE_EFFECT"),
            "halt posted": (lambda gh: gh.routes.update({COMMENTS: [comment(1), comment(2, "HALT-V1 {}", app={"id": 1, "slug": "x"})]}),
                            "HALTED_OR_UNREADABLE"),
            "check appeared": (lambda gh: gh.routes.update({RUNS: {"total_count": 1, "check_runs": [{"name": "acc/gate"}]}}), "ALREADY_PRESENT"),
        }
        for name, (change, code) in cases.items():
            gh, _, p = rig()
            t = Racing(lambda gh=gh, change=change: change(gh), ts.B_ID, ts.KEY_B, ts.B_INST, ts.PERM_B)
            r = go(gh, t, p)
            self.assertEqual((r[0].get("outcome"), r[0].get("code"), p.bodies), ("DENIED", code, []), name)

    def test_the_check_is_posted_to_exactly_the_head_the_verifier_allowed_even_when_the_listed_head_differs_later(self):
        gh, t, p = rig()
        self.assertEqual(go(gh, t, p)[0]["outcome"], "WRITTEN")
        self.assertEqual(p.bodies[0]["head_sha"], HEAD)
