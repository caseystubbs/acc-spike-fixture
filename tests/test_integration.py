"""Read-only integration: receipt reader, shadow adapter, preflight, live disabled. Fake GET-only data, no network."""
import ast
import hashlib
import json
import os
import shutil
import tempfile
import unittest
import urllib.error
from pathlib import Path

from gate import verifier as gv
from integration import cli, config, http, live, preflight, receipt, shadow
from tests.test_gate_verifier import BASE, HEAD, OTHER, SPIKE_DIFF
from witness import protocol as wp

ROOT = Path(__file__).resolve().parent.parent
R = config.REPO
ISSUE = f"/repos/{R}/issues/6/comments?per_page=100&page=1"
CONNECTOR = {"id": config.CONNECTOR_APP_ID, "slug": config.CONNECTOR_APP_SLUG}
WORKER = {"id": config.WORKER_APP_ID, "slug": "claude"}


def receipt_body(pr=12, **over):
    d = {"pr": pr, "base_sha": BASE, "head_sha": HEAD, "diff_sha256": hashlib.sha256(SPIKE_DIFF).hexdigest(),
         "cls": "RETIRE_SPIKE", "files": [[config.SPIKE_WORKFLOW, "removed"]]}
    d.update(over)
    return "RECEIPT-V1 " + json.dumps(d)


def comment(cid=1, body=None, app=CONNECTOR, user="caseystubbs", edited=False):
    return {"id": cid, "body": body if body is not None else receipt_body(), "user": {"login": user},
            "performed_via_github_app": app, "created_at": "2026-12-19T10:00:00Z",
            "updated_at": "2026-12-19T10:05:00Z" if edited else "2026-12-19T10:00:00Z"}


class FakeGH:
    def __init__(self, routes=None, raws=None):
        self.routes, self.raws, self.calls = routes or {}, raws or {}, []

    def json(self, path):
        self.calls.append(path)
        return self.routes.get(path)

    def raw(self, path, accept):
        self.calls.append(path)
        return self.raws.get((path, accept))


def pr_routes(comments, head=HEAD, main=BASE, diff=SPIKE_DIFF):
    pr = {"number": 12, "state": "open", "draft": False, "merged": False, "title": "t", "body": "approve",
          "base": {"ref": "main", "sha": BASE}, "head": {"sha": head, "repo": {"full_name": R}}}
    return FakeGH({ISSUE: comments, f"/repos/{R}/pulls/12": pr, f"/repos/{R}/git/ref/heads/main": {"object": {"sha": main}},
                   f"/repos/{R}/pulls/12/files?per_page=100&page=1": [
                       {"filename": config.SPIKE_WORKFLOW, "status": "removed", "patch": "x"}]},
                  {(f"/repos/{R}/pulls/12", "application/vnd.github.diff"): diff})


class Receipts(unittest.TestCase):
    def read(self, *cs):
        return receipt.read_receipts(list(cs))

    def test_accepts_only_unedited_connector_owner_exact_line(self):
        rc, ids, rep = self.read(comment(7))
        self.assertEqual(ids, {12: 7})
        self.assertFalse(rc.by_pr[(R, 12)]["synthetic"])

    def test_rejections(self):
        cases = {"worker": comment(app=WORKER), "no_app": comment(app=None), "other_app": comment(app={"id": 5, "slug": "x"}),
                 "right_id_wrong_slug": comment(app={"id": config.CONNECTOR_APP_ID, "slug": "evil"}),
                 "not_owner": comment(user="someone"), "edited": comment(edited=True),
                 "bad_json": comment(body="RECEIPT-V1 {nope"), "extra_key": comment(body=receipt_body(extra=1)),
                 "bool_pr": comment(body=receipt_body(pr=True)), "bad_class": comment(body=receipt_body(cls="CANDIDATE")),
                 "bad_sha": comment(body=receipt_body(head_sha="zz"))}
        for name, c in cases.items():
            with self.subTest(name):
                rc, ids, rep = self.read(c)
                self.assertEqual(ids, {})
                self.assertEqual(rc.by_pr, {})

    def test_chatter_and_multi_line_bodies_are_not_receipts(self):
        for body in ("looks good", receipt_body() + "\nextra line", "approved: " + receipt_body()):
            rc, ids, rep = self.read(comment(body=body))
            self.assertEqual(ids, {})

    def test_two_receipts_for_one_pr_are_ambiguous_and_unused(self):
        rc, ids, rep = self.read(comment(1), comment(2, body=receipt_body(head_sha=OTHER)))
        self.assertEqual((ids, rc.by_pr), ({}, {}))
        self.assertTrue(any("AMBIGUOUS" in str(r) for r in rep))

    def test_not_a_list_or_junk(self):
        for junk in (None, {}, "x", [None, 3]):
            rc, ids, rep = receipt.read_receipts(junk)
            self.assertEqual(ids, {})

    def test_synthetic_path_still_refuses_attested_and_vice_versa(self):
        row = {"synthetic": False, "repo": R, "pr": 12, "cls": "RETIRE_SPIKE", "base_sha": BASE, "head_sha": HEAD,
               "diff_sha256": "a" * 64, "files": []}
        row["id"] = gv.receipt_id(row)
        with self.assertRaises(gv.Deny):
            gv.TrustedReceipts.from_json(json.dumps([row]))
        row2 = dict(row, synthetic=True)
        row2["id"] = gv.receipt_id(row2)
        with self.assertRaises(gv.Deny):
            gv.TrustedReceipts.from_attested(json.dumps([row2]))


class Shadow(unittest.TestCase):
    def test_exact_attested_receipt_gives_an_offline_decision_only(self):
        gh = pr_routes([comment(7)])
        r = shadow.shadow_decide(gh, 12)
        self.assertEqual((r.decision.allowed, r.decision.code), (True, "OFFLINE_RECEIPT_MATCH"))
        self.assertEqual(r.receipt_comment_id, 7)
        self.assertIs(r.posted, False)
        self.assertFalse(r.decision.posts_check or r.decision.revocable_by_shutdown or r.decision.enforces_expiry)
        self.assertTrue(all(p.startswith("/repos/") for p in gh.calls))

    def test_worker_or_edited_or_missing_receipt_denies(self):
        for cs in ([comment(app=WORKER)], [comment(edited=True)], [], [comment(user="x")]):
            r = shadow.shadow_decide(pr_routes(cs), 12)
            self.assertEqual((r.decision.allowed, r.decision.code), (False, "NO_TRUSTED_RECEIPT"))

    def test_changed_head_main_or_diff_denies(self):
        for kw, code in (({"head": OTHER}, "RECEIPT_REFS_MISMATCH"), ({"main": OTHER}, "BASE_NOT_CURRENT"),
                         ({"diff": SPIKE_DIFF + b" "}, "DIFF_MALFORMED")):
            r = shadow.shadow_decide(pr_routes([comment()], **kw), 12)
            self.assertEqual((r.decision.allowed, r.decision.code), (False, code), kw)

    def test_unreadable_receipt_source_or_pr_text_instructions(self):
        gh = pr_routes([comment()])
        gh.routes[ISSUE] = None
        self.assertEqual(shadow.shadow_decide(gh, 12).decision.code, "RECEIPT_SOURCE_UNREADABLE")
        r = shadow.shadow_decide(pr_routes([]), 12)  # PR body says "approve"; still denied
        self.assertFalse(r.decision.allowed)

    def test_no_write_surface(self):
        for cls in (shadow.GateTransport,):
            names = {n.lower() for n in dir(cls) if not n.startswith("_")}
            self.assertFalse({n for n in names if any(w in n for w in ("post", "put", "patch", "create", "merge", "delete",
                                                                       "publish", "write", "update"))}, cls)


class Transport(unittest.TestCase):
    class Resp:
        def __init__(self, status=200, body=b"{}"):
            self.status, self._b = status, body

        def read(self, n=-1):
            return self._b

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def test_get_only_host_pinned_token_not_leaked(self):
        seen = []

        def opener(req, timeout):
            seen.append(req)
            return self.Resp()
        t = http.HttpGetTransport("SECRETTOKEN", opener)
        t.get(f"/repos/{R}/pulls/1")
        t.get("/installation/repositories")
        self.assertTrue(all(r.get_method() == "GET" and r.data is None and r.full_url.startswith("https://api.github.com/")
                            for r in seen))
        self.assertNotIn("SECRETTOKEN", repr(t))

    def test_disallowed_paths_never_leave_the_process(self):
        calls = []
        t = http.HttpGetTransport("x", lambda *a, **k: calls.append(a))
        for bad in ("/repos/other/repo/pulls/1", "/user", "https://evil.example/x", "/repos/" + R + "/../../x?a b",
                    f"/repos/{R}/pulls/1#frag", "", None, "/app/installations/abc", f"//{R}"):
            with self.assertRaises(http.TransportError):
                t.get(bad)
        self.assertEqual(calls, [])

    def test_404_is_normal_and_errors_do_not_leak(self):
        def op404(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)

        def op500(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 500, "boom SECRETTOKEN", {}, None)
        self.assertEqual(http.HttpGetTransport("SECRETTOKEN", op404).get(f"/repos/{R}/x"), (404, b""))
        with self.assertRaises(http.TransportError) as cm:
            http.HttpGetTransport("SECRETTOKEN", op500).get(f"/repos/{R}/x")
        self.assertNotIn("SECRETTOKEN", str(cm.exception))
        with self.assertRaises(http.TransportError):
            http.HttpGetTransport("")


def inst(app_id=11, perms=None, sel="selected"):
    return {"app_id": app_id, "permissions": perms or dict(config.APP_B_PERMISSIONS), "repository_selection": sel,
            "suspended_at": None}


def repos(*names):
    return {"repositories": [{"full_name": n} for n in (names or (R,))]}


def ruleset(rules, include, bypass=(), enforcement="active", target="branch"):
    return {"target": target, "enforcement": enforcement, "conditions": {"ref_name": {"include": include, "exclude": []}},
            "rules": [{"type": t} for t in rules], "bypass_actors": list(bypass)}


FULL = config.Config(app_b_id=11, app_b_installation_id=1, app_c_id=22, app_c_installation_id=2, app_c_login="c[bot]",
                     witness_branch="acc-witness-state", witness_sole_writer_ruleset_id=100, witness_no_bypass_ruleset_id=101,
                     gate_commit_sha="a" * 40, railway_workspace_id="w", railway_deployment_id="d")


def good_gh(retired=False):
    ref = "refs/heads/acc-witness-state"
    main = {"target": "branch", "enforcement": "active", "bypass_actors": [],
            "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "pull_request"},
                      {"type": "required_status_checks", "parameters": {
                          "required_status_checks": [{"context": "acc/gate", "integration_id": 6290994}],
                          "strict_required_status_checks_policy": False}}]}
    routes = {f"/repos/{R}/rulesets/{config.PROTECTED_MAIN_RULESET_ID}": main,
              f"/repos/{R}/rulesets/100": ruleset(["creation", "update"], [ref], [
                  {"actor_id": 22, "actor_type": "Integration", "bypass_mode": "always"}]),
              f"/repos/{R}/rulesets/101": ruleset(["deletion", "non_fast_forward"], [ref]),
              f"/repos/{R}/branches/acc-witness-state": {"name": "acc-witness-state"},
              f"/repos/{R}/commits?sha=acc-witness-state&per_page=100": [
                  {"sha": "b" * 40, "committer": {"login": "c[bot]"}, "parents": [{}]},
                  {"sha": "a" * 40, "committer": {"login": "c[bot]"}, "parents": []}],
              f"/repos/{R}/issues/6/comments?per_page=100&page=1": [comment()]}
    if not retired:
        routes[f"/repos/{R}/contents/{config.SPIKE_WORKFLOW}?ref=main"] = {"name": "spike.yml"}
    return FakeGH(routes)


B_OK = (inst(11), repos())
C_OK = (inst(22, dict(config.APP_C_PERMISSIONS)), repos())


class Preflight(unittest.TestCase):
    def status(self, rep):
        return {c["name"]: c["status"] for c in rep["checks"]}

    def test_default_config_fails_closed_everywhere(self):
        rep = preflight.run(good_gh(), config.DEFAULT)
        s = self.status(rep)
        self.assertEqual(s["config"], "UNSET")
        self.assertEqual((s["installation_b_approval"], s["installation_c_witness"], s["witness_rulesets"],
                          s["witness_branch"]), ("UNSET",) * 4)
        self.assertFalse(rep["shadow_ready"])
        self.assertFalse(rep["live_enabled"])

    def test_nothing_supplied_for_installations_is_unset_not_ok(self):
        rep = preflight.run(good_gh(), FULL)
        self.assertEqual(self.status(rep)["installation_b_approval"], "UNSET")
        self.assertFalse(rep["shadow_ready"])

    def test_fully_verified_data_is_shadow_ready_but_live_stays_disabled(self):
        rep = preflight.run(good_gh(), FULL, B_OK, C_OK)
        s = self.status(rep)
        self.assertTrue(rep["shadow_ready"], s)
        self.assertEqual(s["old_workflow_retired"], "PENDING")
        self.assertFalse(rep["live_enabled"])
        self.assertTrue(any(b.startswith("current_authorization_unenforced") for b in rep["blockers"]))

    def test_installation_scope_violations(self):
        for label, bad in (("perm_extra", (inst(11, dict(config.APP_B_PERMISSIONS, contents="write")), repos())),
                           ("perm_missing", (inst(11, {"checks": "write"}), repos())),
                           ("all_repos", (inst(11, sel="all"), repos())),
                           ("two_repos", (inst(11), repos(R, "caseystubbs/other"))),
                           ("other_repo", (inst(11), repos("caseystubbs/other"))),
                           ("wrong_app", (inst(99), repos())),
                           ("suspended", (dict(inst(11), suspended_at="x"), repos()))):
            with self.subTest(label):
                self.assertEqual(self.status(preflight.run(good_gh(), FULL, bad, C_OK))["installation_b_approval"], "FAIL")
        c_bad = (inst(22, dict(config.APP_C_PERMISSIONS, checks="write")), repos())
        self.assertEqual(self.status(preflight.run(good_gh(), FULL, B_OK, c_bad))["installation_c_witness"], "FAIL")

    def test_witness_ruleset_violations(self):
        def with_change(path_key, mutate):
            gh = good_gh()
            k = f"/repos/{R}/rulesets/{path_key}"
            gh.routes[k] = mutate(dict(gh.routes[k]))
            return self.status(preflight.run(gh, FULL, B_OK, C_OK))["witness_rulesets"]
        self.assertEqual(with_change(100, lambda r: dict(r, bypass_actors=[])), "FAIL")
        self.assertEqual(with_change(100, lambda r: dict(r, bypass_actors=r["bypass_actors"] + [
            {"actor_id": 1, "actor_type": "RepositoryRole", "bypass_mode": "always"}])), "FAIL")
        self.assertEqual(with_change(100, lambda r: dict(r, bypass_actors=[
            {"actor_id": 23, "actor_type": "Integration", "bypass_mode": "always"}])), "FAIL")
        self.assertEqual(with_change(101, lambda r: dict(r, bypass_actors=[{"actor_id": 22, "actor_type": "Integration",
                                                                           "bypass_mode": "always"}])), "FAIL")
        self.assertEqual(with_change(101, lambda r: dict(r, enforcement="evaluate")), "FAIL")
        self.assertEqual(with_change(101, lambda r: dict(r, rules=[{"type": "deletion"}])), "FAIL")
        self.assertEqual(with_change(100, lambda r: dict(r, rules=[{"type": "update"}])), "FAIL")
        self.assertEqual(with_change(100, lambda r: dict(r, conditions={"ref_name": {"include": ["~DEFAULT_BRANCH"],
                                                                                      "exclude": []}})), "FAIL")
        self.assertEqual(with_change(100, lambda r: dict(r, conditions={"ref_name": {"include": ["refs/heads/*"],
                                                                                      "exclude": []}})), "FAIL")
        self.assertEqual(with_change(100, lambda r: dict(r, target="tag")), "FAIL")

    def test_witness_branch_cannot_be_main_and_history_must_be_the_writer_only(self):
        self.assertEqual(self.status(preflight.run(good_gh(), config.Config(**{**FULL.__dict__, "witness_branch": "main"}),
                                                   B_OK, C_OK))["witness_rulesets"], "FAIL")
        gh = good_gh()
        gh.routes[f"/repos/{R}/commits?sha=acc-witness-state&per_page=100"].append(
            {"sha": "e" * 40, "committer": {"login": "caseystubbs"}, "parents": []})
        self.assertEqual(self.status(preflight.run(gh, FULL, B_OK, C_OK))["witness_branch"], "FAIL")
        gh = good_gh()
        del gh.routes[f"/repos/{R}/branches/acc-witness-state"]
        self.assertEqual(self.status(preflight.run(gh, FULL, B_OK, C_OK))["witness_branch"], "FAIL")

    def test_old_main_rule_drift_is_a_failure(self):
        gh = good_gh()
        k = f"/repos/{R}/rulesets/{config.PROTECTED_MAIN_RULESET_ID}"
        gh.routes[k] = dict(gh.routes[k], bypass_actors=[{"actor_id": 1}])
        self.assertEqual(self.status(preflight.run(gh, FULL, B_OK, C_OK))["main_ruleset_unchanged"], "FAIL")
        gh = good_gh()
        gh.routes[k] = dict(gh.routes[k], enforcement="disabled")
        self.assertEqual(self.status(preflight.run(gh, FULL, B_OK, C_OK))["main_ruleset_unchanged"], "FAIL")

    def test_receipt_source_unreadable_fails(self):
        gh = good_gh()
        gh.routes[f"/repos/{R}/issues/6/comments?per_page=100&page=1"] = None
        self.assertEqual(self.status(preflight.run(gh, FULL, B_OK, C_OK))["receipt_source"], "FAIL")


class Acceptance(unittest.TestCase):
    """Operational acceptance: current authorization, lease and halt, old workflow retirement, live disabled."""

    def test_old_workflow_retirement_is_tracked_and_never_enables_live(self):
        before = preflight.run(good_gh(retired=False), FULL, B_OK, C_OK)
        after = preflight.run(good_gh(retired=True), FULL, B_OK, C_OK)
        st = lambda r: {c["name"]: c["status"] for c in r["checks"]}["old_workflow_retired"]
        self.assertEqual((st(before), st(after)), ("PENDING", "OK"))
        self.assertTrue(before["shadow_ready"] and after["shadow_ready"])
        self.assertFalse(before["live_enabled"] or after["live_enabled"])

    def test_current_authorization_is_never_claimed(self):
        s = shadow.shadow_decide(pr_routes([comment()]), 12)
        self.assertTrue(s.decision.allowed)  # an offline match...
        self.assertFalse(s.decision.revocable_by_shutdown or s.decision.enforces_expiry or s.decision.posts_check)
        self.assertEqual(live.authorize_live(s), {"allowed": False, "live_enabled": False, "code": "LIVE_DISABLED"})
        self.assertFalse(live.LIVE_ENABLED)
        self.assertTrue(any("current_authorization_unenforced" in b for b in live.live_status()["blockers"]))

    def test_halt_and_stale_lease_refuse_effects_and_live_status_is_unchanged(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        led, wit = os.path.join(d, "l.db"), os.path.join(d, "w.log")
        c = wp.Coordinator(led, wp.LocalWitness(wit), wp.Limits(500, 1000))
        self.addCleanup(c.close)
        c.start()
        t = c.begin("reservation", "j", "r", 10)
        other = wp.Coordinator(led, wp.LocalWitness(wit), wp.Limits(500, 1000))  # a restarted process fences the old lease
        self.addCleanup(other.close)
        self.assertTrue(other.start())
        ran = []
        with self.assertRaises(wp.Halted):
            c.execute(t, lambda: ran.append(1))
        self.assertEqual(ran, [])
        self.assertFalse(live.live_status()["live_enabled"])

    def test_main_ruleset_is_pinned_to_what_was_read_back(self):
        self.assertEqual(config.MAIN_RULESET_PINNED["required_checks"], [["acc/gate", 6290994]])
        self.assertEqual(config.PROTECTED_MAIN_RULESET_ID, 29944219)

    def test_cli_fails_closed_without_token_or_config(self):
        self.assertEqual(cli.main(["cli", "x.json"], {}), 2)
        self.assertEqual(cli.main(["cli", "/nonexistent.json"], {"ACC_READONLY_TOKEN": "t"}), 2)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "c.json")
        with open(p, "w") as f:
            f.write('{"unknown_key": 1}')
        self.assertEqual(cli.main(["cli", p], {"ACC_READONLY_TOKEN": "t"}), 2)
        with self.assertRaises(ValueError):
            config.Config.from_json("[]")


class Static(unittest.TestCase):
    def test_integration_has_no_write_method_subprocess_or_extra_environment_reads(self):
        for path in sorted((ROOT / "integration").glob("*.py")):
            text = path.read_text()
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    names = {(node.module or "").split(".")[0]}
                else:
                    names = set()
                self.assertFalse(names & {"subprocess", "socket", "requests", "anthropic", "openai", "ctypes", "pickle"}, path.name)
                if "urllib" in names:
                    self.assertEqual(path.name, "http.py")
                if isinstance(node, ast.Attribute) and node.attr in ("environ", "getenv"):
                    self.assertEqual(path.name, "cli.py")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"eval", "exec", "compile", "__import__"})
            for word in ('"POST"', '"PUT"', '"PATCH"', '"DELETE"', "'POST'", "'PUT'", "'PATCH'", "'DELETE'"):
                self.assertNotIn(word, text, path.name)
        self.assertEqual(len([1 for n in ast.walk(ast.parse((ROOT / "integration/http.py").read_text()))
                              if isinstance(n, ast.keyword) and n.arg == "method"]), 1)

    def test_no_credential_shaped_text(self):
        pat = "(" + "|".join(["gh" + "p_", "github" + "_pat_", "s" + "k-[A-Za-z0-9]{10}", "BEGIN [A-Z ]*PRIV" + "ATE KEY"]) + ")"
        for path in (ROOT / "integration").glob("*.py"):
            self.assertNotRegex(path.read_text(), pat)


if __name__ == "__main__":
    unittest.main()
