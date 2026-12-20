"""Offline tests for live candidate revalidation and the composed effect authority. Mocked GitHub reads only."""
import hashlib
import json
import os
import tempfile
import unittest

from tests import test_authority as ta
from tests import test_integration as ti
from integration import candidate, config
from witness import protocol as p

R = config.REPO
BASE, HEAD = "b" * 40, ta.HEAD
DIFF = b"diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"
JOB = ta.JOB
REPO = {"full_name": R, "id": 1502138610}
RID = 1502138610
BIND = candidate.Binding(JOB, 12, BASE, HEAD, hashlib.sha256(DIFF).hexdigest(), RID)
ISSUE = f"/repos/{R}/issues/6/comments?per_page=100&page=1"


def world(**over):
    gh = ti.FakeGH({
        f"/repos/{R}": {"full_name": R, "id": RID, "default_branch": "main"},
        f"/repos/{R}/pulls/12": {"number": 12, "state": "open", "draft": False, "merged": False,
                                 "base": {"ref": "main", "sha": BASE, "repo": REPO}, "head": {"sha": HEAD, "repo": REPO}},
        f"/repos/{R}/git/ref/heads/main": {"object": {"sha": BASE}},
        ISSUE: [ta.auth(1)]},
        {(f"/repos/{R}/pulls/12", "application/vnd.github.diff"): DIFF})
    for k, v in over.items():
        gh.routes[k] = v
    return gh


class Revalidate(unittest.TestCase):
    def test_exact_live_candidate_passes(self):
        self.assertIsNone(candidate.revalidate(world(), BIND))

    def test_every_mismatch_or_unavailable_read_denies(self):
        pr = world().routes[f"/repos/{R}/pulls/12"]
        cases = {
            "CANDIDATE_REPO_MISMATCH": [(f"/repos/{R}", {"full_name": "x/y", "id": RID, "default_branch": "main"}),
                                        (f"/repos/{R}", {"full_name": R, "id": 5, "default_branch": "main"}),
                                        (f"/repos/{R}", {"full_name": R, "id": True, "default_branch": "main"}),
                                        (f"/repos/{R}", {"full_name": R, "id": RID, "default_branch": "dev"}), (f"/repos/{R}", None)],
            "CANDIDATE_UNAVAILABLE": [(f"/repos/{R}/pulls/12", None), (f"/repos/{R}/pulls/12", dict(pr, head=None)),
                                      (f"/repos/{R}/pulls/12", dict(pr, base="x"))],
            "CANDIDATE_NOT_OPEN": [(f"/repos/{R}/pulls/12", dict(pr, state="closed")), (f"/repos/{R}/pulls/12", dict(pr, draft=True)),
                                   (f"/repos/{R}/pulls/12", dict(pr, merged=True)), (f"/repos/{R}/pulls/12", dict(pr, number=13)),
                                   (f"/repos/{R}/pulls/12", {k: v for k, v in pr.items() if k != "draft"})],
            "CANDIDATE_FORK": [(f"/repos/{R}/pulls/12", dict(pr, head={"sha": HEAD, "repo": {"full_name": "evil/fork", "id": 5}})),
                               (f"/repos/{R}/pulls/12", dict(pr, head={"sha": HEAD, "repo": None})),
                               (f"/repos/{R}/pulls/12", dict(pr, head={"sha": HEAD})),
                               (f"/repos/{R}/pulls/12", dict(pr, head={"sha": HEAD, "repo": {"full_name": R, "id": 5}})),   # same name, other id
                               (f"/repos/{R}/pulls/12", dict(pr, base={"ref": "main", "sha": BASE, "repo": {"full_name": R, "id": True}}))],
            "CANDIDATE_BASE_MISMATCH": [(f"/repos/{R}/pulls/12", dict(pr, base={"ref": "main", "sha": "c" * 40, "repo": REPO})),
                                        (f"/repos/{R}/pulls/12", dict(pr, base={"ref": "dev", "sha": BASE, "repo": REPO})),
                                        (f"/repos/{R}/git/ref/heads/main", {"object": {"sha": "c" * 40}}),   # main moved on
                                        (f"/repos/{R}/git/ref/heads/main", None)],
            "CANDIDATE_HEAD_MISMATCH": [(f"/repos/{R}/pulls/12", dict(pr, head={"sha": "d" * 40, "repo": REPO}))],
        }
        for code, variants in cases.items():
            for path, value in variants:
                self.assertEqual(candidate.revalidate(world(**{path: value}), BIND), code, (code, path, value))

    def test_diff_changes_missing_or_oversize_diff_deny(self):
        d = f"/repos/{R}/pulls/12"
        for raw, code in ((DIFF + b"+x\n", "CANDIDATE_DIFF_MISMATCH"), (None, "CANDIDATE_UNAVAILABLE"), (b"", "CANDIDATE_UNAVAILABLE"),
                          (b"x" * (candidate.MAX_DIFF + 1), "CANDIDATE_UNAVAILABLE"), ("text", "CANDIDATE_UNAVAILABLE")):
            gh = world()
            gh.raws[(d, "application/vnd.github.diff")] = raw
            self.assertEqual(candidate.revalidate(gh, BIND), code)

    def test_any_change_while_the_diff_is_read_denies(self):
        pr = lambda **kw: dict(world().routes[f"/repos/{R}/pulls/12"], **kw)
        changes = {
            "head moved": (f"/repos/{R}/pulls/12", pr(head={"sha": "d" * 40, "repo": REPO}), "CANDIDATE_HEAD_MISMATCH"),
            "closed with the same shas": (f"/repos/{R}/pulls/12", pr(state="closed"), "CANDIDATE_NOT_OPEN"),
            "became draft": (f"/repos/{R}/pulls/12", pr(draft=True), "CANDIDATE_NOT_OPEN"),
            "merged": (f"/repos/{R}/pulls/12", pr(merged=True, state="closed"), "CANDIDATE_NOT_OPEN"),
            "head repo swapped": (f"/repos/{R}/pulls/12", pr(head={"sha": HEAD, "repo": {"full_name": "e/f", "id": 5}}), "CANDIDATE_FORK"),
            "main advanced": (f"/repos/{R}/git/ref/heads/main", {"object": {"sha": "c" * 40}}, "CANDIDATE_BASE_MISMATCH"),
            "main unreadable": (f"/repos/{R}/git/ref/heads/main", None, "CANDIDATE_BASE_MISMATCH"),
            "repo changed": (f"/repos/{R}", {"full_name": R, "id": 7, "default_branch": "main"}, "CANDIDATE_REPO_MISMATCH"),
        }
        for name, (path, value, code) in changes.items():
            gh = world()
            real = gh.raw

            def raw(p_, accept, real=real, gh=gh, path=path, value=value):
                out = real(p_, accept)
                gh.routes[path] = value
                return out
            gh.raw = raw
            self.assertEqual(candidate.revalidate(gh, BIND), code, name)

    def test_a_read_that_raises_denies_and_binding_is_validated(self):
        gh = world()
        gh.json = lambda path: (_ for _ in ()).throw(OSError("Bearer SECRETVALUE"))
        self.assertEqual(candidate.revalidate(gh, BIND), "CANDIDATE_UNAVAILABLE")
        for kw in ({"job": ""}, {"job": "a|b"}, {"pr": 0}, {"pr": True}, {"base_sha": "x"}, {"head_sha": "B" * 40},
                   {"diff_sha256": "1" * 63}, {"repo_id": -1}, {"repo_id": "1"}):
            with self.assertRaises(ValueError):
                candidate.Binding(**dict(BIND.__dict__, **kw))


class ComposedAuthority(unittest.TestCase):
    def authority(self, gh, now=ta.NOW):
        return candidate.make_effect_authority(gh, BIND, lambda: now)

    def test_pass_requires_job_authorization_and_live_candidate_together(self):
        gh = world()
        a = self.authority(gh)
        self.assertIsNone(a(JOB))
        self.assertEqual(a("other"), "JOB_MISMATCH")
        gh.routes[ISSUE] = []
        self.assertEqual(a(JOB), "NOT_AUTHORIZED")
        gh.routes[ISSUE] = [ta.auth(1, head="e" * 40)]                       # authorization for another head
        self.assertEqual(a(JOB), "NOT_AUTHORIZED")
        gh.routes[ISSUE] = [ta.auth(1)]
        gh.routes[f"/repos/{R}/git/ref/heads/main"] = {"object": {"sha": "c" * 40}}
        self.assertEqual(a(JOB), "CANDIDATE_BASE_MISMATCH")
        with self.assertRaises(ValueError):
            candidate.make_effect_authority(world(), {"job": JOB}, lambda: 0)

    def test_head_change_or_revocation_between_reservation_and_effect_halts_with_no_effect(self):
        for change, code in ((lambda gh: gh.routes.update({f"/repos/{R}/pulls/12": dict(
                gh.routes[f"/repos/{R}/pulls/12"], head={"sha": "d" * 40, "repo": REPO})}), "AUTHORITY_CANDIDATE_HEAD_MISMATCH"),
                             (lambda gh: gh.routes.update({f"/repos/{R}/git/ref/heads/main": {"object": {"sha": "c" * 40}}}),
                              "AUTHORITY_CANDIDATE_BASE_MISMATCH"),
                             (lambda gh: gh.raws.update({(f"/repos/{R}/pulls/12", "application/vnd.github.diff"): DIFF + b"+"}),
                              "AUTHORITY_CANDIDATE_DIFF_MISMATCH"),
                             (lambda gh: gh.routes[ISSUE].append(ta.cm(2, 'REVOKE-V1 {"job": "job1"}')), "AUTHORITY_REVOKED")):
            tmp = tempfile.mkdtemp()
            gh = world()
            c = p.Coordinator(os.path.join(tmp, "l.db"), p.LocalWitness(os.path.join(tmp, "w")), p.Limits(500, 1000),
                              authority=self.authority(gh))
            c.start()
            t = c.begin("reservation", JOB, "k1", 10)
            change(gh)
            ran = []
            with self.assertRaises(p.Halted) as cm:
                c.execute(t, lambda: ran.append(1))
            self.assertEqual((cm.exception.code, ran), (code, []))
            c.close()

    def test_authority_that_changes_while_the_candidate_is_read_denies(self):
        for name, change, code in (
                ("revoked", lambda gh: gh.routes[ISSUE].append(ta.cm(2, 'REVOKE-V1 {"job": "job1"}')), "REVOKED"),
                ("halted", lambda gh: gh.routes[ISSUE].append(ta.cm(2, "HALT-V1 {}")), "HALTED"),
                ("deleted", lambda gh: gh.routes.update({ISSUE: []}), "NOT_AUTHORIZED")):
            gh = world()
            real = gh.raw

            def raw(p_, accept, real=real, gh=gh, change=change):
                out = real(p_, accept)
                change(gh)
                return out
            gh.raw = raw
            self.assertEqual(self.authority(gh)(JOB), code, name)
        gh = world()                                              # the authorization expires while the candidate is read
        t = [ta.NOW]
        real = gh.raw

        def raw(p_, accept):
            t[0] = ta.NOW + 10_000
            return real(p_, accept)
        gh.raw = raw
        self.assertEqual(candidate.make_effect_authority(gh, BIND, lambda: t[0])(JOB), "EXPIRED")


if __name__ == "__main__":
    unittest.main()
