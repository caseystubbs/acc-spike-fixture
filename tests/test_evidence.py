"""P2C: authenticated read-source evidence, exact binding, freshness, mock never trusted, recovery never granted. Offline: the
transport is the real HttpGetTransport class with an injected opener (a test double), so nothing touches the network."""
import ast
import dataclasses
import hashlib
import json
import unittest
import urllib.error
from pathlib import Path

from integration import authority, config, evidence, http, live
from tests.test_gate_verifier import BASE, HEAD, OTHER, SPIKE_DIFF
from tests.test_integration import CONNECTOR, WORKER, comment, receipt_body

R = config.REPO
ART = hashlib.sha256(SPIKE_DIFF).hexdigest()
CFG = config.Config(app_b_id=6290994, app_b_installation_id=777)
T0 = authority._epoch("2026-12-19T10:00:00Z")
NOW = T0 + 60
INST = {"id": 777, "app_id": 6290994, "permissions": config.APP_B_PERMISSIONS, "repository_selection": "selected", "suspended_at": None}
AUTH = 'AUTH-V1 {"job": "job-1", "head_sha": "%s", "expires_at": %d}' % (HEAD, T0 + 600)
PR = {"number": 12, "state": "open", "draft": False, "merged": False, "title": "t", "body": "approve",
      "base": {"ref": "main", "sha": BASE}, "head": {"sha": HEAD, "repo": {"full_name": R}}}
EXPECT = {"repo": R, "app_id": 6290994, "installation_id": 777, "pr": 12, "base_sha": BASE, "head_sha": HEAD, "artifact_sha256": ART,
          "job": "job-1", "check_run_id": 4242, "receipt_comment_id": 1}


def run(**over):
    return {"id": 4242, "name": "acc/gate", "head_sha": HEAD, "status": "completed", "conclusion": "success",
            "app": {"id": 6290994}, **over}


class Source:
    """Routes GET paths to JSON; records every request's method and path. Used as the injected opener (never the network)."""

    def __init__(self, over=None):
        self.calls = []
        self.routes = {
            "/app/installations/777": INST,
            "/installation/repositories": {"repositories": [{"full_name": R}]},
            f"/repos/{R}/commits/{HEAD}": {"sha": HEAD},
            f"/repos/{R}/issues/6/comments?per_page=100&page=1": [comment(1), comment(2, AUTH)],
            f"/repos/{R}/commits/{HEAD}/check-runs?per_page=100": {"total_count": 1, "check_runs": [run()]},
            f"/repos/{R}/pulls/12": PR,
            f"/repos/{R}/git/ref/heads/main": {"object": {"sha": BASE}},
            f"/repos/{R}/pulls/12/files?per_page=100&page=1": [{"filename": config.SPIKE_WORKFLOW, "status": "removed", "patch": "x"}],
            (f"/repos/{R}/pulls/12", "application/vnd.github.diff"): SPIKE_DIFF,
        }
        self.routes.update(over or {})

    def __call__(self, req, timeout):
        path = req.full_url[len(http.HOST):]
        self.calls.append((req.get_method(), path))
        accept = req.get_header("Accept")
        body = self.routes.get((path, accept)) if (path, accept) in self.routes else self.routes.get(path)
        if isinstance(body, Exception):
            raise body
        if body is None:
            raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)

        class Resp:
            status = 200

            def __enter__(s):
                return s

            def __exit__(s, *a):
                return False

            def read(s, n):
                return body if isinstance(body, bytes) else json.dumps(body).encode()
        return Resp()

    def readers(self):
        return http.GitHubRead(http.HttpGetTransport("a", self)), http.GitHubRead(http.HttpGetTransport("b", self))


def collect(src=None, cfg=CFG, **kw):
    src = src or Source()
    a, i = src.readers()
    args = dict(job="job-1", pr=12, head_sha=HEAD, artifact_sha256=ART, now=NOW)
    args.update(kw)
    return evidence.collect(a, i, cfg, **args)


def denied(**kw):
    try:
        collect(**kw)
    except evidence.EvidenceDenied as d:
        return d.code
    raise AssertionError("collected")


class Collect(unittest.TestCase):
    def test_one_exact_subject_is_collected_with_get_only_allowlisted_reads(self):
        src = Source()
        ev = collect(src)
        self.assertEqual((ev.repo, ev.app_id, ev.installation_id, ev.base_sha, ev.head_sha, ev.artifact_sha256, ev.check_run_id, ev.pr,
                          ev.job, ev.receipt_comment_id, ev.authority_expires_at), (R, 6290994, 777, BASE, HEAD, ART, 4242, 12, "job-1", 1,
                                                                                     T0 + 600))
        self.assertRegex(ev.receipt_id, r"^[0-9a-f]{64}$")
        self.assertEqual({m for m, _ in src.calls}, {"GET"})
        self.assertTrue(all(http.ALLOWED.fullmatch(p) for _, p in src.calls))
        self.assertIsNone(evidence.check(ev, dict(EXPECT, receipt_id=ev.receipt_id), NOW))

    def test_every_unreadable_or_mismatched_source_fails_closed(self):
        c = f"/repos/{R}/issues/6/comments?per_page=100&page=1"
        k = f"/repos/{R}/commits/{HEAD}/check-runs?per_page=100"
        bad = {
            "INSTALLATION_MISMATCH": [{"/app/installations/777": dict(INST, app_id=1)}, {"/app/installations/777": dict(INST, id=778)},
                                      {"/app/installations/777": dict(INST, permissions={"checks": "write"})},
                                      {"/installation/repositories": {"repositories": [{"full_name": R}, {"full_name": "x/y"}]}}],
            "HEAD_MISMATCH": [{f"/repos/{R}/commits/{HEAD}": {"sha": OTHER}}, {f"/repos/{R}/commits/{HEAD}": None}],
            "COMMENTS_UNREADABLE": [{c: None}],
            "RECEIPT_MISMATCH": [{c: [comment(2, AUTH)]}, {c: [comment(1, receipt_body(head_sha=OTHER)), comment(2, AUTH)]},
                                 {c: [comment(1, receipt_body(diff_sha256="0" * 64)), comment(2, AUTH)]},
                                 {c: [comment(1, app=WORKER), comment(2, AUTH)]}, {c: [comment(1, user="mallory"), comment(2, AUTH)]},
                                 {c: [comment(1, edited=True), comment(2, AUTH)]}],
            "AUTHORITY_DENIED": [{c: [comment(1)]}, {c: [comment(1), comment(2, AUTH), comment(3, 'REVOKE-V1 {"job": "job-1"}')]},
                                 {c: [comment(1), comment(2, AUTH.replace(str(T0 + 600), str(T0 + 30)))]},
                                 {c: [comment(1), comment(2, 'HALT-V1 {}')]}, {c: [comment(1), comment(2, AUTH, app=WORKER)]}],
            "CHECK_UNREADABLE": [{k: None}, {k: {"total_count": 2, "check_runs": [run()]}}],
            "CHECK_MISMATCH": [{k: {"total_count": 1, "check_runs": [run(app={"id": 1})]}},
                               {k: {"total_count": 1, "check_runs": [run(conclusion="failure")]}},
                               {k: {"total_count": 1, "check_runs": [run(status="in_progress")]}},
                               {k: {"total_count": 1, "check_runs": [run(head_sha=OTHER)]}},
                               {k: {"total_count": 1, "check_runs": [run(name="other")]}},
                               {k: {"total_count": 2, "check_runs": [run(), run(id=9)]}}],
            "PR_OR_DIFF_MISMATCH": [{f"/repos/{R}/pulls/12": dict(PR, head={"sha": OTHER, "repo": {"full_name": R}})},
                                    {f"/repos/{R}/pulls/12": dict(PR, base={"ref": "main", "sha": OTHER})},
                                    {f"/repos/{R}/pulls/12": dict(PR, state="closed")}, {f"/repos/{R}/pulls/12": dict(PR, merged=True)},
                                    {f"/repos/{R}/pulls/12": None}, {f"/repos/{R}/git/ref/heads/main": {"object": {"sha": OTHER}}},
                                    {(f"/repos/{R}/pulls/12", "application/vnd.github.diff"): SPIKE_DIFF + b" "},
                                    {(f"/repos/{R}/pulls/12", "application/vnd.github.diff"): b"not a diff"}],
            "SOURCE_UNAVAILABLE": [{f"/repos/{R}/commits/{HEAD}": OSError("x")}],
        }
        for code, cases in bad.items():
            for over in cases:
                self.assertEqual(denied(src=Source(over)), code, (code, list(over)))

    def test_unset_configuration_and_bad_subjects_are_denied(self):
        self.assertEqual(denied(cfg=config.Config()), "CONFIG_UNSET")
        for kw in ({"job": ""}, {"pr": 0}, {"head_sha": "abc"}, {"artifact_sha256": "x"}, {"now": True}, {"now": -1}):
            self.assertEqual(denied(**kw), "BAD_SUBJECT", kw)


class Rereads(unittest.TestCase):
    def test_a_pr_that_changes_on_the_final_read_cannot_seal_a_base_the_receipt_does_not_name(self):
        for later in (dict(PR, base={"ref": "main", "sha": OTHER}, state="closed"), dict(PR, base={"ref": "main", "sha": OTHER}),
                      dict(PR, state="closed"), dict(PR, draft=True), dict(PR, merged=True),
                      dict(PR, head={"sha": HEAD, "repo": {"full_name": "x/y"}})):
            seen = []

            class Flip(Source):
                def __call__(s, req, timeout):
                    if req.full_url.endswith(f"/pulls/12") and req.get_header("Accept") == "application/vnd.github+json":
                        seen.append(1)
                        s.routes[f"/repos/{R}/pulls/12"] = PR if len(seen) <= 2 else later    # reads 1 and 2 are the gate's; 3 is mine
                    return super().__call__(req, timeout)
            self.assertEqual(denied(src=Flip()), "PR_OR_DIFF_MISMATCH", later)
            self.assertEqual(len(seen), 3)
        ev = collect()
        self.assertEqual(ev.base_sha, BASE)
        self.assertEqual(evidence.check(ev, dict(EXPECT, receipt_id=ev.receipt_id, base_sha=OTHER), NOW), "BINDING_MISMATCH:base_sha")


class Bound(unittest.TestCase):
    def test_each_binding_is_exact_and_every_binding_must_be_named(self):
        ev = collect()
        full = dict(EXPECT, receipt_id=ev.receipt_id)
        self.assertIsNone(evidence.check(ev, full, NOW))
        for k, v in (("app_id", 1), ("installation_id", 778), ("base_sha", OTHER), ("head_sha", OTHER), ("artifact_sha256", "1" * 64),
                     ("pr", 13), ("job", "job-2"), ("check_run_id", 1), ("receipt_comment_id", 9), ("receipt_id", "2" * 64)):
            self.assertEqual(evidence.check(ev, dict(full, **{k: v}), NOW), f"BINDING_MISMATCH:{k}")
            self.assertEqual(evidence.check(ev, {x: y for x, y in full.items() if x != k}, NOW), "BAD_EXPECTATION")
        self.assertEqual(evidence.check(ev, dict(full, repo="x/y"), NOW), "BAD_EXPECTATION")
        self.assertEqual(evidence.check(ev, dict(full, unknown=1), NOW), "BAD_EXPECTATION")

    def test_freshness_is_capped_and_a_caller_can_only_tighten_it(self):
        ev = collect()
        full = dict(EXPECT, receipt_id=ev.receipt_id)
        self.assertIsNone(evidence.check(ev, full, NOW + evidence.MAX_AGE))
        self.assertEqual(evidence.check(ev, full, NOW + evidence.MAX_AGE + 1), "STALE_OR_FUTURE")
        self.assertEqual(evidence.check(ev, full, NOW + evidence.MAX_AGE + 1, max_age=10_000), "STALE_OR_FUTURE")   # cannot loosen
        self.assertEqual(evidence.check(ev, full, NOW + 11, max_age=10), "STALE_OR_FUTURE")                        # can tighten
        self.assertEqual(evidence.check(ev, full, NOW - 1), "STALE_OR_FUTURE")
        self.assertEqual(evidence.check(ev, full, True), "STALE_OR_FUTURE")
        self.assertEqual(evidence.check(ev, full, NOW, max_age=-1), "STALE_OR_FUTURE")

    def test_the_authoritys_own_expiry_is_sealed_and_enforced_even_when_the_observation_is_fresh(self):
        ev = collect(now=T0 + 599)                                                        # one second before the authorization expires
        full = dict(EXPECT, receipt_id=ev.receipt_id)
        self.assertEqual(authority.evaluate(self.comments(), "job-1", HEAD, T0 + 600), "EXPIRED")
        self.assertIsNone(evidence.check(ev, full, T0 + 599))
        self.assertEqual(evidence.check(ev, full, T0 + 600), "AUTHORITY_EXPIRED")
        self.assertEqual(evidence.check(ev, full, T0 + 601, max_age=10_000), "AUTHORITY_EXPIRED")
        self.assertEqual(evidence.recovery_decision(ev, full, T0 + 601), "AUTHORITY_EXPIRED")
        self.assertEqual(evidence.verify(ev, full, T0 + 601), "AUTHORITY_EXPIRED")
        with self.assertRaises(evidence.EvidenceDenied):
            collect(now=T0 + 600)

    @staticmethod
    def comments():
        return [comment(1), comment(2, AUTH)]


class Untrusted(unittest.TestCase):
    def test_a_boolean_a_dict_or_a_forged_object_is_never_evidence(self):
        ev = collect()
        full = dict(EXPECT, receipt_id=ev.receipt_id)
        forged = [True, 1, "yes", {}, dict(dataclasses.asdict(ev)), dataclasses.replace(ev, head_sha=OTHER),
                  dataclasses.replace(ev, authority_expires_at=ev.authority_expires_at + 5000), object.__new__(evidence.Evidence),
                  evidence.Evidence(**{**dataclasses.asdict(ev), "check_run_id": 1})]
        for n, f in enumerate(forged):
            self.assertEqual(evidence.check(f, full, NOW), "NOT_EVIDENCE", n)
            self.assertEqual(evidence.recovery_decision(f, full, NOW), "NOT_EVIDENCE")
            self.assertEqual(evidence.verify(f, full, NOW), "NOT_EVIDENCE")

    def test_real_verification_is_explicitly_denied_whatever_the_readers_claim(self):
        src = Source()
        a, i = src.readers()
        for r in (a, i, a.t, i.t):
            for attr in ("real", "REAL", "authentic"):
                try:
                    setattr(r, attr, True)                                                 # any marker a caller can set means nothing
                except AttributeError:
                    pass
        ev = evidence.collect(a, i, CFG, job="job-1", pr=12, head_sha=HEAD, artifact_sha256=ART, now=NOW)
        full = dict(EXPECT, receipt_id=ev.receipt_id)
        self.assertEqual(evidence.verify(ev, full, NOW), "REAL_VERIFICATION_UNAVAILABLE")
        self.assertFalse(hasattr(ev, "source"))
        self.assertFalse(hasattr(http.HttpGetTransport("t"), "real"))

    def test_fresh_bound_evidence_never_grants_recovery(self):
        ev = collect()
        full = dict(EXPECT, receipt_id=ev.receipt_id)
        self.assertEqual(evidence.recovery_decision(ev, full, NOW), "RECOVERY_AUTHORITY_UNAVAILABLE")
        self.assertEqual(evidence.recovery_decision(ev, full, NOW + 10_000), "STALE_OR_FUTURE")

    def test_the_live_path_stays_disabled_and_names_the_missing_authority(self):
        st = live.live_status()
        self.assertFalse(st["live_enabled"])
        self.assertTrue(any(b.startswith("recovery_authority_unavailable") for b in st["blockers"]))
        self.assertTrue(any(b.startswith("real_evidence_unexercised") for b in st["blockers"]))
        tree = ast.parse(Path(evidence.__file__).read_text())
        mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {a.name for n in ast.walk(tree)
                                                                                       if isinstance(n, ast.Import) for a in n.names}
        self.assertFalse(mods & {"acc.pgwitness", "acc.pgstore", "integration.activation"}, mods)
        self.assertFalse([n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr in ("post", "put", "patch", "delete")])
