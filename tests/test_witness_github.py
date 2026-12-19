"""Offline tests for the GitHub-backed witness and the live authority hook. Mocked HTTP only; mocked success proves local logic,
not GitHub's behavior. Nothing here is a gate or an authorization."""
import hashlib
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path

from tests import test_genesis as tg
from tests import test_integration as ti
from tests import test_signing as ts
from deploy import genesis
from integration import authority, config
from witness import github_witness as gw
from witness import protocol as p

R = config.REPO
SHIPPED = tg.SHIPPED
GEN = genesis.EXPECTED_COMMIT
LIM = p.Limits(per_job_cents=500, global_cents=1000)
HEAD = "d" * 40


class Resp(tg.Resp):
    pass


def indep_sha(parent, message, who):
    """Independent git commit id of a witness commit body (own implementation, not the module's)."""
    from calendar import timegm
    ts_ = timegm(time_struct(who["date"]))
    line = f"{who['name']} <{who['email']}> {ts_} +0000"
    raw = f"tree {genesis.TREE_SHA}\nparent {parent}\nauthor {line}\ncommitter {line}\n\n{message}".encode()
    return hashlib.sha1(b"commit %d\0" % len(raw) + raw).hexdigest()


def time_struct(iso):
    import time as _t
    return _t.strptime(iso, "%Y-%m-%dT%H:%M:%SZ")


class Hub:
    """GitHub stand-in: a linear acc-state branch, read routes for the read-only credential, scripted POST/PATCH for App C."""

    def __init__(self, extra_routes=None, fail=None, move_before_patch=None):
        self.commits = [{"sha": GEN, "parents": [], "commit": {"message": genesis.MESSAGE, "tree": {"sha": genesis.TREE_SHA},
                                                              "author": dict(genesis.AUTHOR), "committer": dict(genesis.AUTHOR)}}]
        self.objects, self.after_commit, self.wrong_sha, self.object_override = {}, None, None, None
        self.base = tg.routes()
        self.base.update(extra_routes or {})
        self.fail, self.move, self.calls, self.patches, self.on_patch = fail or {}, move_before_patch, [], 0, None
        self.n = 0

    # reads
    def json(self, path):
        head = self.commits[-1]["sha"]
        if path == f"/repos/{R}/branches/acc-state":
            return {"name": "acc-state", "commit": {"sha": head}}
        if path.startswith(f"/repos/{R}/commits?sha="):
            q = dict(kv.split("=") for kv in path.split("?")[1].split("&"))
            lo = (int(q["page"]) - 1) * int(q["per_page"])
            chain = self.chain_from(q["sha"])
            return chain[lo: lo + int(q["per_page"])] if chain is not None else None
        if path.startswith(f"/repos/{R}/git/commits/"):
            o = self.objects.get(path.rsplit("/", 1)[1])
            if o is None:
                return None
            c = o["commit"]
            out = {"sha": o["sha"], "message": c["message"], "tree": c["tree"], "parents": o["parents"],
                   "author": c["author"], "committer": c["committer"]}
            return dict(out, **(self.object_override or {}))
        return self.base.get(path)

    def chain_from(self, sha):
        idx = next((i for i, c in enumerate(self.commits) if c["sha"] == sha), None)
        return list(reversed(self.commits[: idx + 1])) if idx is not None else None

    # writes (through the real WitnessTransport allowlist)
    def opener(self, req, timeout):
        body = json.loads(req.data)
        kind = "commit" if req.full_url.endswith("/commits") else "patch"
        self.calls.append((req.get_method(), kind, body))
        if kind in self.fail:
            if self.fail[kind] == "network":
                raise urllib.error.URLError("Bearer SECRETVALUE")
            raise urllib.error.HTTPError(req.full_url, self.fail[kind], "x", {}, None)
        if kind == "commit":
            self.n += 1
            sha = indep_sha(body["parents"][0], body["message"], body["author"])
            self.objects[sha] = {"sha": sha, "parents": [{"sha": body["parents"][0]}],
                                 "commit": {"message": body["message"], "tree": {"sha": body["tree"]},
                                            "author": body["author"], "committer": body["committer"]}}
            if self.after_commit:
                self.after_commit(self)
            return Resp(201, {"sha": self.wrong_sha or sha})
        self.patches += 1
        if self.move:
            self.move(self)
        if self.on_patch:
            self.on_patch(self)
        new = self.objects[body["sha"]]
        if new["parents"][0]["sha"] != self.commits[-1]["sha"]:
            raise urllib.error.HTTPError(req.full_url, 422, "not a fast forward", {}, None)
        self.commits.append(new)
        return Resp(200, {"ref": "refs/heads/acc-state", "object": {"sha": body["sha"]}})

    def witness(self, cfg=SHIPPED, bearer=lambda: "ghs_FAKE_TEST_TOKEN_VALUE"):
        return gw.GitHubWitness(cfg, self, gw.WitnessTransport(self.opener), bearer, lambda: ts.NOW)


def dig(i):
    return hashlib.sha256(str(i).encode()).hexdigest()


class Roundtrip(unittest.TestCase):
    def test_empty_then_append_and_read_back_exactly(self):
        h = Hub()
        w = h.witness()
        self.assertEqual(w.read_all(), [])
        for i in (1, 2, 3):
            w.append(i, dig(i))
        self.assertEqual(w.read_all(), [(1, dig(1)), (2, dig(2)), (3, dig(3))])
        self.assertEqual([m for m, *_ in h.calls], ["POST", "PATCH"] * 3)
        self.assertTrue(all(b["force"] is False for m, k, b in h.calls if k == "patch"))
        self.assertEqual([c["parents"] for c in h.commits[1:]][0], [{"sha": GEN}])

    def test_construction_requires_the_pinned_verified_genesis(self):
        for kw in ({"witness_genesis_sha": None}, {"witness_genesis_sha": "1" * 40}, {"witness_branch": "other"}, {"app_c_id": None}):
            with self.assertRaises(p.WitnessUnavailable):
                Hub().witness(config.Config.from_json(json.dumps(dict(SHIPPED.__dict__, **kw))))

    def test_gen_must_be_exactly_next_and_digest_well_formed(self):
        h = Hub()
        w = h.witness()
        for gen, d in ((2, dig(2)), (0, dig(0)), (True, dig(1)), ("1", dig(1)), (1, "x"), (1, "A" * 64), (1, None)):
            with self.assertRaises(p.WitnessRejected):
                w.append(gen, d)
        self.assertEqual(h.calls, [])


class FailClosed(unittest.TestCase):
    def tamper(self, mutate):
        h = Hub()
        w = h.witness()
        w.append(1, dig(1))
        w.append(2, dig(2))
        mutate(h)
        with self.assertRaises(p.WitnessUnavailable):
            w.read_all()
        n = len(h.calls)
        with self.assertRaises(p.WitnessUnavailable):
            w.append(3, dig(3))
        self.assertEqual(len(h.calls), n)                       # never writes on top of an unverifiable chain

    def test_unverifiable_branches(self):
        self.tamper(lambda h: h.commits[1]["commit"].update(message="hello"))
        self.tamper(lambda h: h.commits[2]["commit"].update(tree={"sha": "1" * 40}))
        self.tamper(lambda h: h.commits[2].update(parents=[{"sha": GEN}]))                       # skipped a link
        self.tamper(lambda h: h.commits[2].update(parents=[h.commits[1] and {"sha": h.commits[1]["sha"]}, {"sha": "2" * 40}]))
        self.tamper(lambda h: h.commits[1]["commit"].update(message=f"ACCW1 5 {dig(1)}"))        # generation gap
        self.tamper(lambda h: h.commits[0].update(sha="3" * 40))                                 # wrong genesis
        self.tamper(lambda h: h.commits[0].update(parents=[{"sha": "4" * 40}]))                  # genesis with a parent
        self.tamper(lambda h: h.commits.append({"sha": "5" * 40, "parents": [{"sha": h.commits[-1]["sha"]}],
                                                 "commit": {"message": "someone else pushed", "tree": {"sha": genesis.TREE_SHA}}}))

    def test_unreadable_or_unprotected_branch(self):
        for over in ({f"/repos/{R}/rulesets/30000415": None},
                     {f"/repos/{R}/rulesets/30000468": tg.ref_rule(["creation", "update"], [
                         {"actor_id": 1, "actor_type": "Integration", "bypass_mode": "always"}])}):
            h = Hub(over)
            with self.assertRaises(p.WitnessUnavailable):
                h.witness().append(1, dig(1))
            self.assertEqual(h.calls, [])
        weak = ti.main_ruleset()
        weak["rules"] = weak["rules"][:2]
        h = Hub({f"/repos/{R}/rulesets/{config.PROTECTED_MAIN_RULESET_ID}": weak})
        with self.assertRaises(p.WitnessUnavailable):
            h.witness().append(1, dig(1))
        h = Hub()
        h.json = lambda path: None
        with self.assertRaises(p.WitnessUnavailable):
            h.witness().read_all()

    def test_unknown_outcome_is_unavailable_with_exactly_one_attempt_and_no_leak(self):
        for fail in ({"commit": "network"}, {"commit": 500}, {"patch": "network"}, {"patch": 500}, {"patch": 403}):
            h = Hub(fail=fail)
            with self.assertRaises(p.WitnessUnavailable) as cm:
                h.witness().append(1, dig(1))
            self.assertNotIn("SECRETVALUE", repr(cm.exception) + str(cm.exception.__cause__))
            self.assertEqual([k for _, k, _ in h.calls].count("commit"), 1)
            self.assertEqual([k for _, k, _ in h.calls].count("patch"), 1 if "patch" in fail else 0)

    def test_lost_race_is_a_rejection_not_a_retry(self):
        def other_writer(h):
            h.commits.append({"sha": "6" * 40, "parents": [{"sha": h.commits[-1]["sha"]}],
                              "commit": {"message": f"ACCW1 1 {dig(9)}", "tree": {"sha": genesis.TREE_SHA}}})
        h = Hub(move_before_patch=other_writer)
        with self.assertRaises(p.WitnessRejected):
            h.witness().append(1, dig(1))
        self.assertEqual((h.patches, len(h.calls)), (1, 2))


class TransportScope(unittest.TestCase):
    def test_only_the_two_exact_writes_are_possible(self):
        sent = []
        t = gw.WitnessTransport(lambda req, timeout: sent.append(req) or Resp(200, {}))
        who = dict(genesis.AUTHOR, date="2027-01-15T08:00:00Z")
        good = {"message": f"ACCW1 1 {dig(1)}", "tree": genesis.TREE_SHA, "parents": [GEN], "author": who, "committer": who}
        G = f"/repos/{R}/git"
        bad = [("POST", f"{G}/commits", dict(good, tree="1" * 40)), ("POST", f"{G}/commits", dict(good, parents=[])),
               ("POST", f"{G}/commits", dict(good, parents=[GEN, GEN])), ("POST", f"{G}/commits", dict(good, message="x")),
               ("POST", f"{G}/commits", dict(good, message=f"ACCW1 01 {dig(1)}")), ("POST", f"{G}/commits", dict(good, extra=1)),
               ("POST", f"{G}/commits", dict(good, committer=dict(who, name="x"))), ("POST", f"{G}/commits", dict(good, author=dict(who, name="x"), committer=dict(who, name="x"))),
               ("POST", f"{G}/commits", dict(good, author=dict(who, date="yesterday"), committer=dict(who, date="yesterday"))),
               ("POST", f"{G}/trees", {"tree": [genesis.MARKER_ENTRY]}), ("POST", f"{G}/refs", {"ref": "refs/heads/acc-state", "sha": GEN}),
               ("PATCH", f"{G}/refs/heads/acc-state", {"sha": GEN, "force": True}), ("PATCH", f"{G}/refs/heads/acc-state", {"sha": GEN}),
               ("PATCH", f"{G}/refs/heads/acc-state", {"sha": GEN, "force": 0}), ("PATCH", f"{G}/refs/heads/acc-state", {"sha": "x", "force": False}),
               ("PATCH", f"{G}/refs/heads/main", {"sha": GEN, "force": False}), ("PATCH", f"{G}/refs/heads/acc-state2", {"sha": GEN, "force": False}),
               ("DELETE", f"{G}/refs/heads/acc-state", None), ("PUT", f"{G}/refs/heads/acc-state", {"sha": GEN, "force": False}),
               ("PATCH", f"{G}/refs/heads/acc-state\n", {"sha": GEN, "force": False}),
               ("POST", f"/repos/caseystubbs/other/git/commits", good), ("POST", f"/repos/{R}/check-runs", {"name": "x"})]
        for m, path, body in bad:
            with self.assertRaises(ts.st.sjwt.SigningError) as cm:
                t.request(m, path, "tok", body)
            self.assertEqual(cm.exception.code, "REQUEST_NOT_ALLOWED", (m, path))
        self.assertEqual(sent, [])
        t.request("POST", f"{G}/commits", "tok", good)
        t.request("PATCH", f"{G}/refs/heads/acc-state", "tok", {"sha": GEN, "force": False})
        self.assertEqual([r.get_method() for r in sent], ["POST", "PATCH"])

    def test_source_cannot_force_or_delete(self):
        text = (Path(__file__).resolve().parent.parent / "witness/github_witness.py").read_text()
        for lit in ('"DELETE"', '"PUT"', "force=True", '"force": True'):
            self.assertNotIn(lit, text)


class WithTheCoordinator(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.closers = []

    def coord(self, hub, name="ledger.db", authority_fn=lambda job: None):
        c = p.Coordinator(os.path.join(self.tmp, name), hub.witness(), LIM, authority=authority_fn)
        self.closers.append(c)
        return c

    def tearDown(self):
        for c in self.closers:
            c.close()

    def test_a_full_effect_cycle_runs_over_the_github_witness(self):
        h = Hub()
        c = self.coord(h)
        self.assertIsNone(c.start())
        t = c.begin("reservation", "job1", "k1", 50)
        ran = []
        c.execute(t, lambda: ran.append(1))
        self.assertEqual(ran, [1])
        self.assertEqual(len(h.witness().read_all()), 2)       # the reservation and the witnessed effect start

    def test_lease_conflict_second_process_loses_the_append_race_and_halts_before_its_effect(self):
        h = Hub()
        a, b = self.coord(h, "a.db"), self.coord(h, "b.db")
        a.start()
        b.start()                                               # both believe the witness is empty
        ta = a.begin("reservation", "job1", "k1", 10)
        with self.assertRaises(p.Halted) as cm:
            b.begin("reservation", "job1", "k2", 10)            # b's generation 1 is not the next witness generation
        self.assertEqual(cm.exception.code, "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")   # caught before any write
        self.assertEqual(len([1 for _, k, _ in h.calls if k == "commit"]), 1)
        ran = []
        with self.assertRaises(p.Halted):
            b.begin("reservation", "job2", "k3", 10)            # sticky
        a.execute(ta, lambda: ran.append("a"))
        self.assertEqual(ran, ["a"])

    def test_a_write_race_that_slips_past_the_pre_check_is_stopped_by_the_fast_forward_rule(self):
        def other_writer(h):
            h.commits.append({"sha": "6" * 40, "parents": [{"sha": h.commits[-1]["sha"]}],
                              "commit": {"message": f"ACCW1 1 {dig(9)}", "tree": {"sha": genesis.TREE_SHA}}})
        h = Hub(move_before_patch=other_writer)
        c = self.coord(h)
        c.start()
        with self.assertRaises(p.Halted) as cm:
            c.begin("reservation", "job1", "k1", 10)
        self.assertEqual(cm.exception.code, "WITNESS_REJECTED")
        self.assertEqual(h.commits[-1]["sha"], "6" * 40)        # our commit never became the head

    def test_restart_with_a_fresh_ledger_behind_the_witness_halts_and_replays_nothing(self):
        h = Hub()
        a = self.coord(h, "a.db")
        a.start()
        a.begin("reservation", "job1", "k1", 10)
        fresh = self.coord(h, "fresh.db")                       # restarted process, empty local ledger, witness ahead
        fresh.start()
        with self.assertRaises(p.Halted) as cm:
            fresh.begin("reservation", "job1", "k1", 10)
        self.assertEqual(cm.exception.code, "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")
        self.assertEqual(len(h.witness().read_all()), 1)

    def test_rewound_branch_is_detected_as_unwitnessed_ledger(self):
        h = Hub()
        c = self.coord(h)
        c.start()
        c.begin("reservation", "job1", "k1", 10)
        h.commits.pop()                                         # owner-side rewind of the witness head
        with self.assertRaises(p.Halted) as cm:
            c.begin("reservation", "job1", "k2", 10)
        self.assertEqual(cm.exception.code, "LEDGER_UNWITNESSED")

    def test_unknown_append_outcome_halts_with_no_retry(self):
        h = Hub(fail={"patch": "network"})
        c = self.coord(h)
        c.start()
        with self.assertRaises(p.Halted) as cm:
            c.begin("reservation", "job1", "k1", 10)
        self.assertEqual(cm.exception.code, "WITNESS_UNAVAILABLE")
        self.assertEqual(len([1 for _, k, _ in h.calls if k == "patch"]), 1)


class ExactObjectBeforePatch(unittest.TestCase):
    def no_patch(self, h, exc=p.WitnessUnavailable, gen=1):
        with self.assertRaises(exc):
            h.witness().append(gen, dig(gen))
        self.assertEqual([k for _, k, _ in h.calls].count("patch"), 0, "the ref must never be moved")
        self.assertEqual(h.commits[-1]["sha"], GEN)

    def test_a_valid_looking_but_wrong_returned_sha_never_reaches_the_ref(self):
        h = Hub()
        h.wrong_sha = "7" * 40
        self.no_patch(h)
        h = Hub()                                                    # an unrelated object that exists under the returned id
        evil = "8" * 40
        h.after_commit = lambda hub: hub.objects.update({evil: {"sha": evil, "parents": [{"sha": GEN}], "commit": {
            "message": "not a witness entry", "tree": {"sha": genesis.TREE_SHA}, "author": dict(genesis.AUTHOR),
            "committer": dict(genesis.AUTHOR)}}})
        h.wrong_sha = evil
        self.no_patch(h)

    def test_the_object_read_back_must_match_every_field_even_with_the_canonical_id(self):
        who = dict(genesis.AUTHOR, date=gw._iso(ts.NOW))
        for over in ({"message": "other"}, {"tree": {"sha": "1" * 40}}, {"parents": []}, {"parents": [{"sha": "1" * 40}]},
                     {"parents": [{"sha": GEN}, None]}, {"parents": [{"sha": GEN}, {"sha": GEN}]}, {"author": dict(who, name="x")},
                     {"committer": dict(who, email="x@y.z")}, {"author": dict(who, date="2020-01-01T00:00:00Z")},
                     {"sha": "1" * 40}, {"author": None}):
            h = Hub()
            h.object_override = over
            self.no_patch(h)

    def test_drift_between_create_and_patch_blocks_the_patch(self):
        h = Hub()
        h.after_commit = lambda hub: hub.base.pop(f"/repos/{R}/rulesets/30000415")             # protection removed after create
        self.no_patch(h)
        h = Hub()
        h.after_commit = lambda hub: hub.base.update({f"/repos/{R}/rulesets/30000468": tg.ref_rule(["creation", "update"], [
            {"actor_id": 1, "actor_type": "Integration", "bypass_mode": "always"}])})
        self.no_patch(h)

        def move(hub):                                                                      # another writer moved the head
            hub.commits.append({"sha": "6" * 40, "parents": [{"sha": GEN}], "commit": {
                "message": f"ACCW1 1 {dig(9)}", "tree": {"sha": genesis.TREE_SHA}, "author": dict(genesis.AUTHOR),
                "committer": dict(genesis.AUTHOR)}})
        h = Hub()
        h.after_commit = move
        with self.assertRaises(p.WitnessRejected):
            h.witness().append(1, dig(1))
        self.assertEqual([k for _, k, _ in h.calls].count("patch"), 0)

    def test_post_write_readback_and_protection_are_rechecked_and_failures_halt_without_retry(self):
        def wrong_landing(hub):                                                              # the ref lands on another commit
            hub.commits.append({"sha": "9" * 40, "parents": [{"sha": GEN}], "commit": {
                "message": f"ACCW1 1 {dig(8)}", "tree": {"sha": genesis.TREE_SHA}, "author": dict(genesis.AUTHOR),
                "committer": dict(genesis.AUTHOR)}})
        for mutate in (lambda hub: hub.base.pop(f"/repos/{R}/rulesets/30000415"), wrong_landing,
                       lambda hub: hub.commits[-1]["commit"].update(message="ACCW1 1 " + dig(7))):
            h = Hub()
            real = h.opener

            def opener(req, timeout, h=h, real=real, mutate=mutate):
                resp = real(req, timeout)
                if req.get_method() == "PATCH":
                    if mutate is wrong_landing:
                        h.commits.pop()
                    mutate(h)
                return resp
            h.opener = opener
            with self.assertRaises(p.WitnessUnavailable):
                gw.GitHubWitness(SHIPPED, h, gw.WitnessTransport(opener), lambda: "ghs_FAKE_TEST_TOKEN_VALUE", lambda: ts.NOW).append(1, dig(1))
            self.assertEqual([k for _, k, _ in h.calls].count("patch"), 1)                  # no retry

    def test_canonical_id_is_what_git_computes(self):
        who = dict(genesis.AUTHOR, date=gw._iso(ts.NOW))
        self.assertEqual(gw.canonical_commit_sha(GEN, f"ACCW1 1 {dig(1)}", ts.NOW), indep_sha(GEN, f"ACCW1 1 {dig(1)}", who))


class StrictChainRows(unittest.TestCase):
    def broken(self, mutate, read=True):
        h = Hub()
        w = h.witness()
        w.append(1, dig(1))
        mutate(h)
        n = len(h.calls)
        with self.assertRaises(p.WitnessUnavailable):
            w.read_all()
        with self.assertRaises(p.WitnessUnavailable):
            w.append(2, dig(2))
        self.assertEqual(len(h.calls), n, "no write may follow an unverifiable chain")

    def test_malformed_rows_deny_before_any_write(self):
        top = lambda h: h.commits[-1]       # noqa: E731
        good_p = lambda h: {"sha": h.commits[-2]["sha"]}   # noqa: E731
        for mutate in (
                lambda h: top(h).update(parents=[good_p(h), None]),                       # the reviewer's null extra parent
                lambda h: top(h).update(parents=[good_p(h), {"sha": GEN}]),
                lambda h: top(h).update(parents=[good_p(h), {}]),
                lambda h: top(h).update(parents=[{"sha": "zz"}]), lambda h: top(h).update(parents="x"),
                lambda h: top(h).update(parents=[None]), lambda h: top(h).pop("parents"),
                lambda h: top(h).update(sha="nothex"), lambda h: top(h).update(sha=None),
                lambda h: top(h).update(commit=None), lambda h: top(h)["commit"].update(message=None),
                lambda h: top(h)["commit"].pop("author"), lambda h: top(h)["commit"].update(committer={"name": "x"}),
                lambda h: top(h)["commit"].update(tree={}), lambda h: top(h)["commit"].update(tree={"sha": "1" * 40}),
                lambda h: h.commits[0].update(parents=[None]), lambda h: h.commits[0].update(parents=[{"sha": "1" * 40}]),
                lambda h: h.commits[0].pop("parents"), lambda h: h.commits[0]["commit"].update(message="ACC witness genesis v2"),
                lambda h: h.commits[0]["commit"].update(tree={"sha": "1" * 40}),
                lambda h: h.commits[0]["commit"].update(author=dict(genesis.AUTHOR, date="2020-01-01T00:00:00Z")),
                lambda h: h.commits[0]["commit"].update(committer=dict(genesis.AUTHOR, name="other"))):
            self.broken(mutate)

    def test_a_duplicated_commit_row_denies(self):
        h = Hub()
        h.witness().append(1, dig(1))
        real = h.json

        def dup(path):
            d = real(path)
            return [d[0], d[0]] + d[1:] if "/commits?sha=" in path else d
        h.json = dup
        with self.assertRaises(p.WitnessUnavailable):
            h.witness().read_all()

    def test_a_non_list_page_or_non_dict_row_denies(self):
        h = Hub()
        h.witness().append(1, dig(1))
        real = h.json
        h.json = lambda path: ["junk"] if "/commits?sha=" in path else real(path)
        with self.assertRaises(p.WitnessUnavailable):
            h.witness().read_all()


class RealWitnessRequiresAuthority(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_omitted_or_noncallable_authority_is_refused_before_anything_can_happen(self):
        for bad in (None, "yes", True, 5, {}):
            h = Hub()
            with self.assertRaises(p.Denied) as cm:
                p.Coordinator(os.path.join(self.tmp, f"{id(bad)}.db"), h.witness(), LIM, authority=bad)
            self.assertIn(cm.exception.code, ("AUTHORITY_REQUIRED", "AUTHORITY_NOT_CALLABLE"))
            self.assertEqual(h.calls, [])

    def test_a_witness_without_the_mock_flag_is_real_and_a_flag_that_is_not_true_is_not_mock(self):
        class Plain:
            def read_all(self):
                return []

            def append(self, g, d):
                pass
        for w in (Plain(), type("W", (Plain,), {"MOCK": "yes"})(), type("W", (Plain,), {"MOCK": 1})()):
            with self.assertRaises(p.Denied):
                p.Coordinator(os.path.join(self.tmp, f"{id(w)}.db"), w, LIM)

    def test_removing_the_authority_afterwards_still_denies_and_never_runs_the_effect(self):
        h = Hub()
        c = p.Coordinator(os.path.join(self.tmp, "x.db"), h.witness(), LIM, authority=lambda job: None)
        c.start()
        t = c.begin("reservation", "job1", "k1", 10)
        before = len(h.calls)
        c.authority = None                                       # state tampered with after construction
        ran = []
        with self.assertRaises(p.Halted) as cm:
            c.execute(t, lambda: ran.append(1))
        self.assertEqual((cm.exception.code, ran), ("AUTHORITY_REQUIRED", []))
        with self.assertRaises(p.Halted):                         # the effect-time denial is now a durable sticky halt, which wins
            c.begin("reservation", "job2", "k2", 10)
        self.assertEqual([k for _, k, _ in h.calls][before:].count("commit"), 2)       # the effect-start witness and the witnessed halt, nothing else
        c.close()

    def test_workers_inherit_the_authority_and_the_mock_default_is_local_only(self):
        seen = []
        h = Hub()
        c = p.Coordinator(os.path.join(self.tmp, "w.db"), h.witness(), LIM, authority=lambda job: seen.append(job))
        c.start()
        w = c.worker()
        self.assertIs(w.authority, c.authority)
        w.begin("reservation", "job1", "k1", 10)
        self.assertEqual(seen, ["job1"])
        w.close()
        c.close()
        m = p.Coordinator(os.path.join(self.tmp, "m.db"), p.LocalWitness(os.path.join(self.tmp, "m.w")), LIM)    # local mock only
        m.start()
        ran = []
        m.execute(m.begin("reservation", "job1", "k1", 10), lambda: ran.append(1))
        self.assertEqual(ran, [1])
        m.close()


class TokenSource(unittest.TestCase):
    def test_token_source_uses_the_signing_client_and_exposes_only_the_bearer_string(self):
        c, t = ts.client("C")
        self.assertEqual(gw.token_source(c)(), "ghs_FAKE_TEST_TOKEN_VALUE")
        self.assertEqual([m for m, *_ in t.calls], ["GET", "POST"])


if __name__ == "__main__":
    unittest.main()
