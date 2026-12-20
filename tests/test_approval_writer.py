"""Essential acceptance tests for the live approval writer. Ephemeral keys, mocked transports; no network, no real check is created."""
import io
import json
import unittest
from contextlib import redirect_stdout

from deploy import approval_writer as aw
from integration import config
from signing import jwt as sjwt
from tests import test_signing as ts
from tests.test_gate_verifier import HEAD, OTHER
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
        self.assertEqual(go(gh, t, p)[0]["outcome"], "ALREADY_PRESENT")                    # idempotent: never a second run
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
        self.assertEqual(go(gh, t, p)[0]["outcome"], "CHECKS_UNREADABLE")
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
