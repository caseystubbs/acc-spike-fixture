"""Offline tests for the live authorization / revocation / halt check and its hook at the effect boundary. Mocked comments only.
A pass here is not an authorization and posts nothing."""
import json
import os
import tempfile
import time
import unittest

from tests import test_integration as ti
from integration import authority, config
from witness import protocol as p

NOW = 1_800_000_000
HEAD = "a" * 40
JOB = "job1"
LIM = p.Limits(per_job_cents=500, global_cents=1000)


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def cm(cid, line, at=NOW - 100, **kw):
    edited = kw.pop("edited", False)
    c = ti.comment(cid=cid, body=line, **kw)
    c["created_at"], c["updated_at"] = iso(at), iso(at + (7 if edited else 0))
    return c


def auth(cid, job=JOB, head=HEAD, ttl=600, at=NOW - 100, **kw):
    return cm(cid, "AUTH-V1 " + json.dumps({"job": job, "head_sha": head, "expires_at": at + ttl}), at, **kw)


def ev(comments, job=JOB, head=HEAD, now=NOW):
    return authority.evaluate(comments, job, head, now)


class Evaluate(unittest.TestCase):
    def test_current_authorization_is_the_only_pass(self):
        self.assertIsNone(ev([auth(1)]))
        self.assertIsNone(ev([cm(3, "chatter"), auth(1), cm(2, "more chatter about HALT-V1 mid sentence")]))

    def test_absent_stale_or_mismatched_authority_is_denied(self):
        self.assertEqual(ev([]), "NOT_AUTHORIZED")
        self.assertEqual(ev([cm(1, "just talk")]), "NOT_AUTHORIZED")
        self.assertEqual(ev([auth(1, ttl=50)], now=NOW), "EXPIRED")                       # expired at created+50 < now
        self.assertEqual(ev([auth(1)], now=NOW - 100 + 600), "EXPIRED")                   # exactly at expiry is expired
        self.assertEqual(ev([auth(1, head="b" * 40)]), "NOT_AUTHORIZED")                  # another head
        self.assertEqual(ev([auth(1, job="other")]), "NOT_AUTHORIZED")                    # another job
        self.assertEqual(ev([auth(1, ttl=authority.MAX_TTL + 1)]), "NOT_AUTHORIZED")      # valid for too long
        self.assertEqual(ev([auth(1, ttl=0)]), "NOT_AUTHORIZED")
        self.assertEqual(ev([auth(1, ttl=-5)]), "NOT_AUTHORIZED")
        for bad in ({"job": JOB, "head_sha": HEAD, "expires_at": True}, {"job": JOB, "head_sha": HEAD, "expires_at": "9"},
                    {"job": JOB, "head_sha": HEAD}, {"job": JOB, "head_sha": HEAD, "expires_at": NOW + 5, "extra": 1}):
            self.assertEqual(ev([cm(1, "AUTH-V1 " + json.dumps(bad))]), "NOT_AUTHORIZED", bad)

    def test_untrusted_authorizations_do_not_authorize(self):
        for kw in ({"app": ti.WORKER}, {"app": None}, {"user": "someone"}, {"edited": True}, {"app": {"id": 9, "slug": "x"}}):
            self.assertEqual(ev([auth(1, **kw)]), "NOT_AUTHORIZED", kw)
        self.assertEqual(ev([cm(1, "AUTH-V1 {nope")]), "NOT_AUTHORIZED")
        self.assertEqual(ev([cm(1, "AUTH-V1 {}\nand more")]), "NOT_AUTHORIZED")

    def test_revocation_is_final_for_the_job_and_halt_is_final_for_everything(self):
        self.assertEqual(ev([auth(1), cm(2, 'REVOKE-V1 {"job": "job1"}')]), "REVOKED")
        self.assertEqual(ev([cm(1, 'REVOKE-V1 {"job": "job1"}'), auth(2)]), "REVOKED")     # a later AUTH does not undo it
        self.assertIsNone(ev([auth(1), cm(2, 'REVOKE-V1 {"job": "other"}')]))                # another job's revoke is not ours
        self.assertEqual(ev([auth(1), cm(2, "HALT-V1 {}")]), "HALTED")
        self.assertEqual(ev([cm(1, "HALT-V1 {}"), auth(2)]), "HALTED")
        self.assertEqual(ev([cm(1, "HALT-V1 {}")], job="anything"), "HALTED")

    def test_revoke_or_halt_that_cannot_be_trusted_denies_instead_of_being_ignored(self):
        for line in ('REVOKE-V1 {"job": "job1"}', "HALT-V1 {}"):
            for kw in ({"app": ti.WORKER}, {"app": None}, {"user": "someone"}, {"edited": True}):
                self.assertEqual(ev([auth(1), cm(2, line, **kw)]), "UNTRUSTED_REVOCATION_OR_HALT", (line, kw))
        for line in ("REVOKE-V1 {nope", "REVOKE-V1 {}", 'REVOKE-V1 {"job": 5}', 'REVOKE-V1 {"job": "job1", "x": 1}',
                     'HALT-V1 {"scope": "x"}', "HALT-V1 nonsense", "HALT-V1 {}\nextra line", "REVOKE-V1"):
            self.assertEqual(ev([auth(1), cm(2, line)]), "UNTRUSTED_REVOCATION_OR_HALT", line)

    def test_review_6427083279_reproductions_all_deny(self):
        future = auth(2, at=NOW + 500, ttl=600)                                     # created after "now", otherwise fully trusted
        self.assertEqual(ev([future]), "NOT_AUTHORIZED")
        self.assertEqual(ev([auth(1), future]), None)                               # a future one never replaces a current one
        halt_no_id = cm(2, "HALT-V1 {}")
        del halt_no_id["id"]
        self.assertEqual(ev([auth(1), halt_no_id]), "UNREADABLE")                   # missing id: never silently filtered
        for bad_id in (None, 0, -3, True, "7", 2.0):
            self.assertEqual(ev([auth(1), dict(cm(2, "HALT-V1 {}"), id=bad_id)]), "UNREADABLE", bad_id)
        self.assertEqual(ev([auth(1), cm(1, "HALT-V1 {}")]), "UNREADABLE")          # duplicate ids
        self.assertEqual(ev([auth(1), "junk"]), "UNREADABLE")
        self.assertEqual(ev([auth(1), cm(2, "see below\nHALT-V1 {}")]), "UNTRUSTED_REVOCATION_OR_HALT")   # halt on a second line
        for dressed in ("> HALT-V1 {}", "`HALT-V1 {}`", "**revoke-v1** {}", "halt-v1 {}\nHALT-V1 {}", "- REVOKE-V1 {}"):
            self.assertEqual(ev([auth(1), cm(2, "note\n" + dressed)]), "UNTRUSTED_REVOCATION_OR_HALT", dressed)

    def test_duplicate_keys_and_malformed_attribution_deny_or_do_not_authorize_without_crashing(self):
        dup = '{"job": "job1", "job": "other", "head_sha": "%s", "expires_at": %d}' % (HEAD, NOW + 400)
        self.assertEqual(ev([cm(1, "AUTH-V1 " + dup)]), "NOT_AUTHORIZED")
        self.assertEqual(ev([auth(1), cm(2, 'REVOKE-V1 {"job": "x", "job": "job1"}')]), "UNTRUSTED_REVOCATION_OR_HALT")
        self.assertEqual(ev([auth(1), cm(2, "HALT-V1 {}"[:-2] + '{"a": 1, "a": 2}')]), "UNTRUSTED_REVOCATION_OR_HALT")
        self.assertEqual(ev([auth(1), cm(2, 'REVOKE-V1 {"job": NaN}')]), "UNTRUSTED_REVOCATION_OR_HALT")
        for field, value in (("user", "caseystubbs"), ("user", None), ("performed_via_github_app", "x"), ("created_at", None),
                             ("created_at", 5), ("updated_at", None)):
            for line, want in (('REVOKE-V1 {"job": "job1"}', "UNTRUSTED_REVOCATION_OR_HALT"), ("AUTH-V1 " + json.dumps(
                    {"job": JOB, "head_sha": HEAD, "expires_at": NOW + 400}), "NOT_AUTHORIZED")):
                self.assertEqual(ev([dict(cm(1, line), **{field: value})]), want, (field, value, line))

    def test_unreadable_inputs_deny(self):
        for args in ((None, JOB, HEAD, NOW), ([], "", HEAD, NOW), ([], JOB, "xyz", NOW), ([], JOB, HEAD, True), ([], JOB, HEAD, "9"),
                     ({}, JOB, HEAD, NOW)):
            self.assertEqual(authority.evaluate(*args), "UNREADABLE", args)


class Source(unittest.TestCase):
    class GH:
        def __init__(self, pages):
            self.pages, self.reads = pages, 0

        def json(self, path):
            self.reads += 1
            return self.pages.get(path)

    def path(self, n=1):
        return f"/repos/{config.REPO}/issues/6/comments?per_page=100&page={n}"

    def test_every_call_reads_fresh_and_unreadable_or_unexhausted_denies(self):
        gh = self.GH({self.path(): [auth(1)]})
        a = authority.make_authority(gh, HEAD, lambda: NOW)
        self.assertIsNone(a(JOB))
        gh.pages[self.path()] = [auth(1), cm(2, 'REVOKE-V1 {"job": "job1"}')]
        self.assertEqual(a(JOB), "REVOKED")                    # the change is seen on the very next call
        self.assertEqual(gh.reads, 2)
        gh.pages[self.path()] = None
        self.assertEqual(a(JOB), "UNAVAILABLE")
        full = {self.path(n): [cm(n * 1000 + i, "x") for i in range(100)] for n in range(1, 11)}
        self.assertEqual(authority.make_authority(self.GH(full), HEAD, lambda: NOW)(JOB), "UNAVAILABLE")


class AtTheEffectBoundary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = {"comments": [auth(1)], "now": NOW}
        self.coords = []

    def tearDown(self):
        for c in self.coords:
            c.close()

    def coord(self, authority_fn="live", name="l.db"):
        if authority_fn == "live":
            authority_fn = lambda job: authority.evaluate(self.state["comments"], job, HEAD, self.state["now"])   # noqa: E731
        c = p.Coordinator(os.path.join(self.tmp, name), p.LocalWitness(os.path.join(self.tmp, name + ".w")), LIM, authority=authority_fn)
        self.coords.append(c)
        c.start()
        return c

    def test_authorized_effect_runs_and_the_default_mock_path_is_unchanged(self):
        ran = []
        c = self.coord()
        c.execute(c.begin("reservation", JOB, "k1", 10), lambda: ran.append(1))
        c2 = self.coord(None, "m.db")
        c2.execute(c2.begin("reservation", JOB, "k1", 10), lambda: ran.append(2))        # no authority configured: mock only
        self.assertEqual(ran, [1, 2])

    def test_no_current_authorization_means_no_reservation_at_all(self):
        for comments, code in (([], "NOT_AUTHORIZED"), ([auth(1, head="b" * 40)], "NOT_AUTHORIZED"), ([auth(1), cm(2, "HALT-V1 {}")], "HALTED")):
            self.state["comments"] = comments
            c = self.coord(name=f"{code}{len(comments)}.db")
            with self.assertRaises(p.Denied) as cm_:
                c.begin("reservation", JOB, "k1", 10)
            self.assertEqual(cm_.exception.code, "AUTHORITY_" + code)
            self.assertEqual(c.totals(), 0)

    def test_revocation_between_reservation_and_effect_stops_the_effect_with_a_sticky_halt(self):
        c = self.coord()
        t = c.begin("reservation", JOB, "k1", 10)
        self.state["comments"].append(cm(2, 'REVOKE-V1 {"job": "job1"}'))
        ran = []
        with self.assertRaises(p.Halted) as cm_:
            c.execute(t, lambda: ran.append(1))
        self.assertEqual((cm_.exception.code, ran), ("AUTHORITY_REVOKED", []))
        self.state["comments"] = [auth(3, job="job9")]                                   # another job is authorized
        with self.assertRaises(p.Halted):
            c.begin("reservation", "job9", "k2", 10)                                     # but the halt is sticky: no un-halt
        self.state["comments"] = [auth(1)]
        with self.assertRaises(p.Halted):
            c.execute(t, lambda: ran.append(2))
        self.assertEqual(ran, [])

    def test_expiry_halt_comment_and_unreadable_authority_stop_the_effect(self):
        for change, code in ((lambda: self.state.update(now=NOW + 3000), "AUTHORITY_EXPIRED"),
                             (lambda: self.state["comments"].append(cm(2, "HALT-V1 {}")), "AUTHORITY_HALTED")):
            self.state.update(comments=[auth(1)], now=NOW)
            c = self.coord(name=code + ".db")
            t = c.begin("reservation", JOB, "k1", 10)
            change()
            ran = []
            with self.assertRaises(p.Halted) as cm_:
                c.execute(t, lambda: ran.append(1))
            self.assertEqual((cm_.exception.code, ran), (code, []))

        def broken(job):
            raise OSError("Bearer SECRETVALUE")
        c = self.coord(broken, "b.db")
        with self.assertRaises(p.Denied) as cm_:
            c.begin("reservation", JOB, "k1", 10)
        self.assertEqual(cm_.exception.code, "AUTHORITY_UNAVAILABLE")
        self.assertNotIn("SECRETVALUE", str(cm_.exception))
        for weird in (lambda job: "bad code!", lambda job: 5, lambda job: ""):
            c = self.coord(weird, f"w{id(weird)}.db")
            with self.assertRaises((p.Denied, p.Halted)):
                c.execute(c.begin("reservation", JOB, "k1", 10), lambda: self.fail("must not run"))

    def test_authority_is_checked_again_after_the_witnessed_start_just_before_the_effect(self):
        calls = []

        def fn(job):
            calls.append(1)
            return None
        c = self.coord(fn)
        t = c.begin("reservation", JOB, "k1", 10)
        ran = []
        c.execute(t, lambda: ran.append(1))
        self.assertEqual((len(calls), ran), (2, [1]))            # once at begin, once immediately before the effect started


if __name__ == "__main__":
    unittest.main()
