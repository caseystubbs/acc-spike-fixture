"""Offline tests for the one-shot witness genesis operation. Mocked HTTP only: no network, no real key, no GitHub write."""
import hashlib
import io
import json
import time
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path

from tests import test_integration as ti
from tests import test_signing as ts
from deploy import entry, genesis, genesis_cli
from integration import config

ROOT = Path(__file__).resolve().parent.parent
R = config.REPO
SHIPPED = config.Config.from_json((ROOT / "deploy/config.json").read_text())
CFG = config.Config.from_json(json.dumps(dict(SHIPPED.__dict__, witness_head_sha=None, witness_genesis_sha=None)))   # pre-genesis view
REF = "refs/heads/acc-state"
REPO_ID = 1502138610
EID = 9001
GIT = f"/repos/{R}/git"


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def evidence_comment(age=60, observed_gap=30, body=None, app=ti.CONNECTOR, user="caseystubbs", edited=False, issue=6, **over):
    d = {"app_id": CFG.app_c_id, "installation_id": CFG.app_c_installation_id, "repository_id": REPO_ID,
         "repositories": [R], "observed_at": iso(ts.NOW - age - observed_gap)}
    d.update(over)
    created = iso(ts.NOW - age)
    return {"id": EID, "issue_url": f"https://api.github.com/repos/{R}/issues/{issue}", "performed_via_github_app": app,
            "user": {"login": user}, "created_at": created, "updated_at": iso(ts.NOW - age + 5) if edited else created,
            "body": body if body is not None else "MEMBERSHIP-V1 " + json.dumps(d)}


def ref_rule(rules, bypass=()):
    return ti.ruleset(rules, [REF], list(bypass))


def routes():
    return {f"/repos/{R}/rulesets/{config.PROTECTED_MAIN_RULESET_ID}": ti.main_ruleset(),
            f"/repos/{R}": {"default_branch": "main", "full_name": R, "id": REPO_ID},
            f"/repos/{R}/rulesets/30000468": ref_rule(["creation", "update"], [
                {"actor_id": CFG.app_c_id, "actor_type": "Integration", "bypass_mode": "always"}]),
            f"/repos/{R}/rulesets/30000415": ref_rule(["deletion", "non_fast_forward"]),
            f"/repos/{R}/issues/comments/{EID}": evidence_comment()}


def indep_commit_sha(b):
    """Independent git commit hash of a submitted API body (written separately from the module under test)."""
    ts_ = int(time.mktime(time.strptime(b["author"]["date"], "%Y-%m-%dT%H:%M:%SZ"))) - time.timezone
    who = f"{b['author']['name']} <{b['author']['email']}> {ts_} +0000"
    raw = f"tree {b['tree']}\nauthor {who}\ncommitter {who}\n\n{b['message']}".encode()
    return hashlib.sha1(b"commit %d\0" % len(raw) + raw).hexdigest()


def indep_tree_sha(entries):
    """Independent git tree hash of API entries (own implementation: blob hash of content, then tree object)."""
    raw = b""
    for e in entries:
        blob = hashlib.sha1(b"blob %d\0" % len(e["content"].encode()) + e["content"].encode()).digest()
        raw += f"{e['mode']} {e['path']}".encode() + b"\0" + blob
    return hashlib.sha1(b"tree %d\0" % len(raw) + raw).hexdigest()


class Resp:
    def __init__(self, status, data):
        self.status, self._d = status, json.dumps(data).encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        return self._d


class World:
    """GitHub stand-in: read routes for the read-only credential, scripted POST handlers for App C's write transport."""

    def __init__(self, route_over=None, tree_sha=None, commit_sha=None, fail=None, readback=None, signing=None, after=None):
        self.after, self.now = after or {}, [ts.NOW]
        self.routes = routes()
        self.routes.update(route_over or {})
        self.gh = ti.FakeGH(self.routes)
        self.posts, self.tree_sha, self.commit_sha, self.fail, self.readback = [], tree_sha, commit_sha, fail or {}, readback or {}
        self.refs = set()
        self.signing = signing or ts.Fake(CFG.app_c_id, ts.KEY_C, CFG.app_c_installation_id, ts.PERM_C)
        self.write = genesis.GenesisTransport(self.opener)

    def opener(self, req, timeout):
        body = json.loads(req.data)
        step = req.full_url.rsplit("/", 1)[-1]
        self.posts.append((req.get_method(), step, body))
        if step in self.fail:
            kind = self.fail[step]
            if kind == "network":
                raise urllib.error.URLError("Bearer SECRETVALUE")
            raise urllib.error.HTTPError(req.full_url, kind, "x", {}, None)
        resp = self.respond(req, step, body)
        if step in self.after:
            self.after[step](self)
        return resp

    def respond(self, req, step, body):
        if step == "trees":
            return Resp(201, {"sha": self.tree_sha or indep_tree_sha(body["tree"])})
        if step == "commits":
            return Resp(201, {"sha": self.commit_sha or indep_commit_sha(body)})
        if body["ref"] in self.refs:
            raise urllib.error.HTTPError(req.full_url, 422, "exists", {}, None)
        self.refs.add(body["ref"])
        sha = body["sha"]
        self.routes[f"/repos/{R}/branches/acc-state"] = {"name": "acc-state", "commit": {"sha": self.readback.get("head", sha)}}
        who = {"name": genesis.AUTHOR["name"], "email": genesis.AUTHOR["email"], "date": genesis.AUTHOR["date"]}
        self.routes[f"/repos/{R}/git/trees/{genesis.TREE_SHA}"] = self.readback.get("tree", {
            "sha": genesis.TREE_SHA, "truncated": False,
            "tree": [{"path": "GENESIS", "mode": "100644", "type": "blob", "sha": genesis.BLOB_SHA, "size": 23}]})
        self.routes[f"/repos/{R}/git/commits/{sha}"] = dict({"sha": sha, "parents": [], "tree": {"sha": genesis.TREE_SHA},
                                                              "message": genesis.MESSAGE, "author": who, "committer": who},
                                                             **self.readback.get("commit", {}))
        self.routes[f"/repos/{R}/commits?sha={sha}&per_page=100&page=1"] = [{"sha": sha, "parents": []}]
        return Resp(201, {"ref": body["ref"], "object": {"sha": sha}})

    def run(self, cfg=CFG, key=None, evidence=EID, expected=None):
        return genesis.run(cfg, key or ts.PC, self.gh, self.signing, self.write, lambda: self.now[0], evidence,
                           expected or genesis.EXPECTED_COMMIT)


class Canonical(unittest.TestCase):
    def test_canonical_commit_is_deterministic_parentless_marker_tree_and_matches_independent_and_real_git_hashes(self):
        # constants below were produced by real git (hash-object, mktree, commit-tree) offline; this does not test GitHub's API
        self.assertEqual(genesis.BLOB_SHA, "3eeac8ae09a37ad627aad288b77d0c090811ac43")
        self.assertEqual(genesis.TREE_SHA, "f04fcad1e5caf8ac0019465fbcd0b575c91c33dd")
        self.assertEqual(indep_tree_sha([genesis.MARKER_ENTRY]), genesis.TREE_SHA)
        self.assertNotEqual(genesis.TREE_SHA, "4b825dc642cb6eb9a060e54bf8d69288fbee4904")     # no longer the empty tree
        self.assertEqual(genesis.EXPECTED_COMMIT, "0c943003ed8711a9c5f53a0b1af365a21743722a")
        body = {"message": genesis.MESSAGE, "tree": genesis.TREE_SHA, "parents": [], "author": genesis.AUTHOR,
                "committer": genesis.AUTHOR}
        self.assertEqual(indep_commit_sha(body), genesis.EXPECTED_COMMIT)


class HappyPath(unittest.TestCase):
    def test_exactly_three_create_only_writes_then_independent_readback_and_pin(self):
        w = World()
        r = w.run()
        self.assertEqual((r["status"], r["step"], r["live_enabled"]), ("OK", "readback", False), r)
        self.assertEqual(r["writes_sent"], ["tree", "commit", "ref"])
        self.assertEqual([(m, s) for m, s, _ in w.posts], [("POST", "trees"), ("POST", "commits"), ("POST", "refs")])
        self.assertEqual(w.posts[0][2], {"tree": [genesis.MARKER_ENTRY]})
        self.assertEqual(w.posts[2][2], {"ref": REF, "sha": genesis.EXPECTED_COMMIT})
        self.assertEqual(r["pin"], {"witness_head_sha": genesis.EXPECTED_COMMIT, "witness_genesis_sha": genesis.EXPECTED_COMMIT})
        self.assertNotIn("SECRET", json.dumps(r))
        self.assertNotIn("ghs_FAKE_TEST_TOKEN_VALUE", json.dumps(r))


class PrerequisitesFailClosedWithoutAnyTokenOrWrite(unittest.TestCase):
    def blocked(self, code, w=None, **kw):
        w = w or World()
        r = w.run(**kw)
        self.assertEqual((r["status"], r["code"]), ("FAIL", code), r)
        self.assertEqual((w.posts, w.signing.calls, r["writes_sent"], r["pin"]), ([], [], [], None))

    def test_wrong_expected_commit_config_and_pins(self):
        self.blocked("COMMIT_NOT_THE_REVIEWED_CANONICAL", expected="a" * 40)
        self.blocked("CONFIG_NOT_READY", cfg=config.Config.from_json(json.dumps(dict(CFG.__dict__, witness_branch="other"))))
        self.blocked("CONFIG_NOT_READY", cfg=config.Config.from_json(json.dumps(dict(CFG.__dict__, app_c_id=None))))
        self.blocked("ALREADY_PINNED", cfg=config.Config.from_json(json.dumps(dict(CFG.__dict__, witness_head_sha="1" * 40))))
        self.assertEqual(SHIPPED.witness_genesis_sha, genesis.EXPECTED_COMMIT)         # the verified live genesis is pinned
        self.blocked("ALREADY_PINNED", cfg=SHIPPED)                                    # so the one-shot can never run again

    def test_rulesets_must_be_freshly_exact(self):
        bad = ref_rule(["creation", "update"], [{"actor_id": 1, "actor_type": "Integration", "bypass_mode": "always"}])
        self.blocked("WITNESS_RULESETS_NOT_VERIFIED", World({f"/repos/{R}/rulesets/30000468": bad}))
        self.blocked("WITNESS_RULESETS_NOT_VERIFIED", World({f"/repos/{R}/rulesets/30000415": ref_rule(
            ["deletion", "non_fast_forward"], [{"actor_id": 1, "actor_type": "User", "bypass_mode": "always"}])}))
        self.blocked("WITNESS_RULESETS_NOT_VERIFIED", World({f"/repos/{R}/rulesets/30000415": None}))
        self.blocked("WITNESS_RULESETS_NOT_VERIFIED", World({f"/repos/{R}/rulesets/30000468": ti.ruleset(
            ["creation", "update"], ["refs/heads/main"], [{"actor_id": CFG.app_c_id, "actor_type": "Integration", "bypass_mode": "always"}])}))
        weak = ti.main_ruleset()
        weak["rules"] = weak["rules"][:2]
        self.blocked("MAIN_RULESET_CHANGED", World({f"/repos/{R}/rulesets/{config.PROTECTED_MAIN_RULESET_ID}": weak}))

    def test_branch_must_be_absent(self):
        self.blocked("BRANCH_ALREADY_EXISTS", World({f"/repos/{R}/branches/acc-state": {"name": "acc-state", "commit": {"sha": "1" * 40}}}))
        self.blocked("BRANCH_ALREADY_EXISTS", World({f"/repos/{R}/git/ref/heads/acc-state": {"ref": REF}}))

    def test_owner_side_membership_evidence_is_mandatory_fresh_attributed_and_exact(self):
        c = evidence_comment
        self.blocked("EVIDENCE_MISSING", evidence=None)
        self.blocked("EVIDENCE_MISSING", evidence=True)
        self.blocked("EVIDENCE_NOT_ATTRIBUTED", World({f"/repos/{R}/issues/comments/{EID}": None}))
        for bad, code in ((c(app=None), "EVIDENCE_NOT_ATTRIBUTED"), (c(app=ti.WORKER), "EVIDENCE_NOT_ATTRIBUTED"),
                          (c(app={"id": 5, "slug": "other"}), "EVIDENCE_NOT_ATTRIBUTED"), (c(user="someone"), "EVIDENCE_NOT_ATTRIBUTED"),
                          (c(edited=True), "EVIDENCE_NOT_ATTRIBUTED"), (c(issue=7), "EVIDENCE_WRONG_ISSUE"),
                          (c(body="installation looks fine"), "EVIDENCE_MALFORMED"),
                          (c(body="MEMBERSHIP-V1 {not json}"), "EVIDENCE_MALFORMED"),
                          (c(body="MEMBERSHIP-V1 {}"), "EVIDENCE_MALFORMED"),
                          (c(body="MEMBERSHIP-V1 " + json.dumps({"app_id": 1})), "EVIDENCE_MALFORMED"),
                          (c(body="two\nlines"), "EVIDENCE_MALFORMED"),
                          (c(app_id=CFG.app_b_id), "EVIDENCE_MISMATCH"), (c(installation_id=CFG.app_b_installation_id), "EVIDENCE_MISMATCH"),
                          (c(repository_id=5), "EVIDENCE_MISMATCH"), (c(repository_id=True), "EVIDENCE_MISMATCH"),
                          (c(repositories=[R, "caseystubbs/other"]), "EVIDENCE_MISMATCH"), (c(repositories=[]), "EVIDENCE_MISMATCH"),
                          (c(age=genesis.MAX_EVIDENCE_AGE + 1), "EVIDENCE_STALE"), (c(age=1799, observed_gap=1799), "EVIDENCE_STALE"),
                          (c(age=900, observed_gap=901), "EVIDENCE_STALE"), (c(age=-10), "EVIDENCE_STALE"),
                          (c(observed_gap=genesis.MAX_EVIDENCE_AGE + 1), "EVIDENCE_STALE"), (c(observed_gap=-5), "EVIDENCE_STALE"),
                          (c(observed_at="yesterday"), "EVIDENCE_MALFORMED")):
            with self.subTest(code=code, comment=bad["body"][:60]):
                self.blocked(code, World({f"/repos/{R}/issues/comments/{EID}": bad}))
        w = World({f"/repos/{R}/issues/comments/{EID}": evidence_comment(age=900, observed_gap=900)})   # exactly the bound: allowed
        self.assertEqual(w.run()["status"], "OK")
        self.blocked("EVIDENCE_MISMATCH", World({f"/repos/{R}": {"default_branch": "main", "full_name": R, "id": 77}}))


class Drift(unittest.TestCase):
    NOBYPASS = f"/repos/{R}/rulesets/30000415"

    def before_ref(self, hook, code):
        w = World(after={"commits": hook})
        r = w.run()
        self.assertEqual((r["status"], r["step"], r["writes_sent"], r["pin"]), ("FAIL", "pre_ref_recheck", ["tree", "commit"], None), r)
        self.assertEqual(r["code"], "DRIFT_BEFORE_REF_" + code)
        self.assertEqual([s for _, s, _ in w.posts], ["trees", "commits"])       # the ref was never posted
        self.assertEqual(r["outcome"], "NO_REF_WRITTEN_UNREFERENCED_OBJECTS_ONLY")

    def test_drift_after_the_commit_post_blocks_the_ref(self):
        self.before_ref(lambda w: w.routes.pop(self.NOBYPASS), "WITNESS_RULESETS_NOT_VERIFIED")
        self.before_ref(lambda w: w.routes.update({self.NOBYPASS: ref_rule(["deletion", "non_fast_forward"], [
            {"actor_id": 1, "actor_type": "User", "bypass_mode": "always"}])}), "WITNESS_RULESETS_NOT_VERIFIED")
        weak = ti.main_ruleset()
        weak["rules"] = weak["rules"][:2]
        self.before_ref(lambda w: w.routes.update({f"/repos/{R}/rulesets/{config.PROTECTED_MAIN_RULESET_ID}": weak}), "MAIN_RULESET_CHANGED")
        self.before_ref(lambda w: w.routes.update({f"/repos/{R}/branches/acc-state": {"name": "acc-state", "commit": {"sha": "1" * 40}}}),
                        "BRANCH_ALREADY_EXISTS")
        self.before_ref(lambda w: w.routes.update({f"/repos/{R}/git/ref/heads/acc-state": {"ref": REF}}), "BRANCH_ALREADY_EXISTS")
        self.before_ref(lambda w: w.routes.pop(f"/repos/{R}/issues/comments/{EID}"), "EVIDENCE_NOT_ATTRIBUTED")

    def test_evidence_that_goes_stale_during_the_run_blocks_the_ref(self):
        age = genesis.MAX_EVIDENCE_AGE
        self.before_ref(lambda w: w.now.__setitem__(0, ts.NOW + age), "EVIDENCE_STALE")

    def test_drift_after_the_ref_is_reported_for_manual_reconciliation_with_no_pin(self):
        weak = ti.main_ruleset()
        weak["rules"] = weak["rules"][:2]
        for hook in (lambda w: w.routes.pop(self.NOBYPASS),
                     lambda w: w.routes.update({f"/repos/{R}/rulesets/{config.PROTECTED_MAIN_RULESET_ID}": weak})):
            w = World(after={"refs": hook})
            r = w.run()
            self.assertEqual((r["status"], r["code"], r["pin"]), ("FAIL", "DRIFT_AFTER_REF_MANUAL_RECONCILIATION", None), r)
            self.assertEqual((r["writes_sent"], r["outcome"]), (["tree", "commit", "ref"], "REF_WRITTEN_UNKNOWN_PROTECTION_STATE_NO_RETRY"))
            self.assertEqual([s for _, s, _ in w.posts].count("refs"), 1)


class IdentityAndWrites(unittest.TestCase):
    def test_wrong_installation_or_key_stops_before_any_write(self):
        for kw in ({"inst": {"permissions": dict(ts.PERM_C, administration="write")}}, {"inst": {"repository_selection": "all"}},
                   {"inst": {"app_id": 1}}, {"tok": {"repositories": [{"full_name": R}, {"full_name": "caseystubbs/other"}]}}):
            w = World(signing=ts.Fake(CFG.app_c_id, ts.KEY_C, CFG.app_c_installation_id, ts.PERM_C, **kw))
            r = w.run()
            self.assertEqual((r["status"], r["step"], w.posts, r["pin"]), ("FAIL", "identity", [], None), kw)
        w = World()
        r = w.run(key=ts.PB)                             # App B's key can never sign as App C
        self.assertEqual((r["status"], w.posts, r["pin"]), ("FAIL", [], None))

    def test_unexpected_write_response_stops_the_sequence_and_is_never_retried(self):
        for kw, sent in (({"tree_sha": "1" * 40}, ["tree"]), ({"commit_sha": "2" * 40}, ["tree", "commit"])):
            w = World(**kw)
            r = w.run()
            self.assertEqual((r["status"], r["writes_sent"], r["pin"]), ("FAIL", sent, None), kw)
            self.assertEqual(len(w.posts), len(sent))
            self.assertIn("DO_NOT_RETRY", r["outcome"])
            self.assertNotIn("refs", [s for _, s, _ in w.posts])

    def test_http_and_network_errors_are_unknown_outcomes_with_no_retry_and_no_leak(self):
        for step, kind in (("trees", 500), ("trees", 422), ("commits", "network"), ("commits", 422), ("refs", 422), ("refs", "network"), ("refs", 403)):
            w = World(fail={step: kind})
            r = w.run()
            self.assertEqual(r["status"], "FAIL", (step, kind))
            self.assertIsNone(r["pin"])
            self.assertEqual([s for _, s, _ in w.posts].count(step), 1)       # exactly one attempt
            self.assertIn("DO_NOT_RETRY", r["outcome"])
            self.assertNotIn("SECRETVALUE", json.dumps(r))

    def test_existing_ref_at_write_time_is_refused_by_create_only_semantics(self):
        w = World()
        w.refs.add(REF)
        r = w.run()
        self.assertEqual((r["status"], r["writes_sent"]), ("FAIL", ["tree", "commit", "ref"]))
        self.assertEqual([m for m, *_ in w.posts], ["POST"] * 3)

    def test_readback_mismatches_never_yield_a_pin(self):
        good = {"sha": genesis.EXPECTED_COMMIT}
        for rb in ({"head": "9" * 40}, {"commit": {"parents": [{"sha": "1" * 40}]}}, {"commit": {"tree": {"sha": "3" * 40}}},
                   {"commit": {"message": "other"}}, {"commit": {"author": {"name": "x", "email": "y", "date": "z"}}},
                   {"commit": {"sha": "4" * 40}}):
            r = World(readback=rb).run()
            self.assertEqual((r["status"], r["pin"]), ("FAIL", None), rb)
            self.assertTrue(r["code"].startswith("READBACK_"), rb)


class TreeRejected(unittest.TestCase):
    def test_http_422_on_the_tree_post_stops_everything_with_no_further_call(self):
        # the live finding: GitHub returned 422 to the tree POST. Mocks cannot prove the new body is accepted; they prove the stop.
        w = World(fail={"trees": 422})
        r = w.run()
        self.assertEqual((r["status"], r["code"], r["writes_sent"], r["pin"]), ("FAIL", "WRITE_TREE_HTTP_422", ["tree"], None))
        self.assertEqual([s for _, s, _ in w.posts], ["trees"])
        self.assertEqual(w.signing.calls[-1][0], "POST")            # only the token mint happened before it
        self.assertIn("DO_NOT_RETRY", r["outcome"])

    def test_readback_requires_exactly_the_marker_tree(self):
        marker = {"path": "GENESIS", "mode": "100644", "type": "blob", "sha": genesis.BLOB_SHA}
        for tree in ({"sha": genesis.TREE_SHA, "truncated": False, "tree": []},
                     {"sha": genesis.TREE_SHA, "truncated": False, "tree": [marker, dict(marker, path="extra")]},
                     {"sha": genesis.TREE_SHA, "truncated": False, "tree": [dict(marker, sha="1" * 40)]},
                     {"sha": genesis.TREE_SHA, "truncated": False, "tree": [dict(marker, mode="100755")]},
                     {"sha": genesis.TREE_SHA, "truncated": True, "tree": [marker]},
                     {"sha": genesis.TREE_SHA, "truncated": False, "tree": [marker, None]},       # extra non-dict entry
                     {"sha": genesis.TREE_SHA, "truncated": False, "tree": [None]},
                     {"sha": genesis.TREE_SHA, "truncated": False, "tree": [marker, marker]},
                     {"sha": genesis.TREE_SHA, "tree": [marker]},                                  # truncated omitted
                     {"sha": genesis.TREE_SHA, "truncated": 0, "tree": [marker]},                  # falsy but not exactly False
                     {"sha": genesis.TREE_SHA, "truncated": None, "tree": [marker]},
                     {"sha": genesis.TREE_SHA, "truncated": "false", "tree": [marker]},
                     {"sha": "9" * 40, "truncated": False, "tree": [marker]}, {"sha": genesis.TREE_SHA, "tree": "x"}):
            r = World(readback={"tree": tree}).run()
            self.assertEqual((r["status"], r["code"], r["pin"]), ("FAIL", "READBACK_TREE_MISMATCH", None), tree)


class WriteTransportScope(unittest.TestCase):
    def test_only_the_three_exact_posts_can_ever_be_sent(self):
        sent = []
        t = genesis.GenesisTransport(lambda req, timeout: sent.append(req) or Resp(201, {}))
        cm = genesis.AUTHOR
        good = {"message": genesis.MESSAGE, "tree": genesis.TREE_SHA, "parents": [], "author": cm, "committer": cm}
        for method, path, body in (
                ("POST", f"{GIT}/refs", {"ref": "refs/heads/main", "sha": genesis.EXPECTED_COMMIT}),
                ("POST", f"{GIT}/refs", {"ref": REF, "sha": "1" * 40}), ("POST", f"{GIT}/refs", {"ref": REF + "x", "sha": genesis.EXPECTED_COMMIT}),
                ("POST", f"{GIT}/refs", {"ref": REF, "sha": genesis.EXPECTED_COMMIT, "force": True}),
                ("PATCH", f"{GIT}/refs/heads/acc-state", {"sha": genesis.EXPECTED_COMMIT, "force": True}),
                ("DELETE", f"{GIT}/refs/heads/acc-state", None), ("PUT", f"{GIT}/refs", {"ref": REF}),
                ("GET", f"{GIT}/refs", None), ("POST", f"{GIT}/blobs", {"content": "x"}),
                ("POST", f"{GIT}/trees", {"tree": [dict(genesis.MARKER_ENTRY, path="a")]}),
                ("POST", f"{GIT}/trees", {"tree": []}), ("POST", f"{GIT}/trees", {"tree": [genesis.MARKER_ENTRY], "base_tree": "1" * 40}),
                ("POST", f"{GIT}/trees", {"tree": [dict(genesis.MARKER_ENTRY, content="x")]}),
                ("POST", f"{GIT}/trees", {"tree": [dict(genesis.MARKER_ENTRY, mode="100755")]}),
                ("POST", f"{GIT}/trees", {"tree": [genesis.MARKER_ENTRY, genesis.MARKER_ENTRY]}),
                ("POST", f"{GIT}/trees", {"tree": [dict(genesis.MARKER_ENTRY, path=".github/workflows/x.yml")]}),
                ("POST", f"{GIT}/commits", dict(good, parents=["1" * 40])), ("POST", f"{GIT}/commits", dict(good, tree="1" * 40)),
                ("POST", f"{GIT}/commits", dict(good, message="x")), ("POST", f"{GIT}/commits", dict(good, signature="x")),
                ("POST", f"/repos/caseystubbs/other/git/refs", {"ref": REF, "sha": genesis.EXPECTED_COMMIT}),
                ("POST", f"{GIT}/refs\n", {"ref": REF, "sha": genesis.EXPECTED_COMMIT}),
                ("POST", f"/repos/{R}/issues/6/comments", {"body": "x"}), ("POST", f"/repos/{R}/check-runs", {"name": "acc/gate"}),
                ("POST", f"/repos/{R}/merges", {"base": "main"}), ("POST", f"{GIT}/refs", None), ("POST", f"{GIT}/refs", [])):
            with self.assertRaises(ts.st.sjwt.SigningError) as cm_:
                t.request(method, path, "tok", body)
            self.assertEqual(cm_.exception.code, "REQUEST_NOT_ALLOWED", (method, path, body))
        self.assertEqual(sent, [])
        t.request("POST", f"{GIT}/refs", "tok", {"ref": REF, "sha": genesis.EXPECTED_COMMIT})
        t.request("POST", f"{GIT}/trees", "tok", {"tree": [genesis.MARKER_ENTRY]})
        t.request("POST", f"{GIT}/commits", "tok", good)
        self.assertEqual([r.get_method() for r in sent], ["POST"] * 3)

    def test_default_signing_transport_unchanged(self):
        t = ts.st.BoundedTransport(lambda *a, **k: self.fail("must not be sent"))
        with self.assertRaises(ts.st.sjwt.SigningError):
            t.request("POST", f"{GIT}/refs", "tok", {"ref": REF, "sha": genesis.EXPECTED_COMMIT})


class Invocation(unittest.TestCase):
    def call(self, argv, env, **kw):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = genesis_cli.main(argv, env, **kw)
        return rc, out.getvalue()

    def test_refusals(self):
        ok = ["x", genesis_cli.CONFIRM, genesis.EXPECTED_COMMIT, str(EID)]
        env = {"ACC_APP_C_PRIVATE_KEY": ts.PC.decode(), "ACC_READONLY_TOKEN": "t"}
        for argv, e, code in ((ok[:1], env, "USAGE"), (ok[:3], env, "USAGE"), (["x", "--go"] + ok[2:], env, "USAGE"),
                              (ok[:2] + ["short", str(EID)], env, "USAGE"), (ok[:3] + ["12x"], env, "USAGE"),
                              (ok[:3] + ["-1"], env, "USAGE"), (ok, {"ACC_READONLY_TOKEN": "t"}, "MISSING_CREDENTIAL"),
                              (ok, {"ACC_APP_C_PRIVATE_KEY": ts.PC.decode()}, "MISSING_CREDENTIAL"),
                              (ok, dict(env, ACC_APP_B_PRIVATE_KEY=ts.PB.decode()), "OTHER_ROLE_KEY_PRESENT")):
            rc, out = self.call(argv, e)
            self.assertEqual((rc, json.loads(out)), (2, {"error": code, "live_enabled": False}))
            self.assertNotIn("PRIVATE", out)

    def test_with_the_verified_genesis_pinned_the_invocation_refuses_and_writes_nothing(self):
        w = World()
        env = {"ACC_APP_C_PRIVATE_KEY": ts.PC.decode(), "ACC_READONLY_TOKEN": "t"}
        rc, out = self.call(["x", genesis_cli.CONFIRM, genesis.EXPECTED_COMMIT, str(EID)], env, signing_transport=w.signing,
                            write_transport=w.write, read_transport=_Reader(w.gh), clock=lambda: ts.NOW)
        d = json.loads(out)
        self.assertEqual((rc, d["status"], d["code"], d["live_enabled"]), (1, "FAIL", "ALREADY_PINNED", False))
        self.assertEqual((w.posts, w.signing.calls, d["writes_sent"]), ([], [], []))
        for secret in ("PRIVATE", ts.PC.decode()[40:80], "ghs_FAKE"):
            self.assertNotIn(secret, out)

    def test_default_start_is_unchanged_and_never_reaches_genesis(self):
        self.assertEqual(entry.refusal("witness", {"ACC_READONLY_TOKEN": "t", "ACC_APP_C_PRIVATE_KEY": "x"}), "SIGNING_MATERIAL_PRESENT")
        for role in ("approval-gate", "witness"):
            cfgtext = (ROOT / f"deploy/railway.{role}.json").read_text()
            self.assertNotIn("genesis", cfgtext)
            self.assertEqual(json.loads(cfgtext)["deploy"]["startCommand"], f"python -B -m deploy.entry {role}")
        self.assertNotIn("genesis", (ROOT / "Dockerfile").read_text())
        self.assertNotIn("genesis", (ROOT / "deploy/entry.py").read_text())

    def test_source_has_only_post_create_semantics(self):
        text = (ROOT / "deploy/genesis.py").read_text()
        for lit in ('"PATCH"', '"DELETE"', '"PUT"', '"GET"', "force"):
            self.assertNotIn(lit, text, lit)
        self.assertEqual(text.count('"POST"'), 2)   # one allow rule, one call site


class _Reader:
    """Adapts the route fake to the GitHubRead shape used by genesis_cli (it wraps a transport)."""
    def __init__(self, gh):
        self.gh = gh

    def get(self, path, accept="application/vnd.github+json"):
        d = self.gh.json(path)
        return (404, b"") if d is None else (200, json.dumps(d).encode())


if __name__ == "__main__":
    unittest.main()
