"""P2C: authenticated read-source evidence, exact binding, freshness, mock never trusted, recovery never granted. Offline: the
transport is the real HttpGetTransport class with an injected opener (a test double), so nothing touches the network."""
import ast
import dataclasses
import hashlib
import json
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from integration import authority, config, evidence, http, live
from tests.test_gate_verifier import HEAD, OTHER, SPIKE_DIFF
from tests.test_integration import CONNECTOR, WORKER, comment, receipt_body

R = config.REPO
ART = hashlib.sha256(SPIKE_DIFF).hexdigest()
CFG = config.Config(app_b_id=6290994, app_b_installation_id=777)
T0 = authority._epoch("2026-12-19T10:00:00Z")
NOW = T0 + 60
INST = {"id": 777, "app_id": 6290994, "permissions": config.APP_B_PERMISSIONS, "repository_selection": "selected", "suspended_at": None}
AUTH = 'AUTH-V1 {"job": "job-1", "head_sha": "%s", "expires_at": %d}' % (HEAD, T0 + 600)
EXPECT = {"repo": R, "app_id": 6290994, "installation_id": 777, "head_sha": HEAD, "artifact_sha256": ART, "pr": 12, "job": "job-1"}


def run(**over):
    return {"id": 4242, "name": "acc/gate", "head_sha": HEAD, "status": "completed", "conclusion": "success",
            "app": {"id": 6290994}, **over}


class Source:
    """Routes GET paths to JSON; records every request's method and path. Used as the injected opener (never the network)."""

    def __init__(self, **over):
        self.calls = []
        self.routes = {
            "/app/installations/777": INST,
            "/installation/repositories": {"repositories": [{"full_name": R}]},
            f"/repos/{R}/commits/{HEAD}": {"sha": HEAD},
            f"/repos/{R}/issues/6/comments?per_page=100&page=1": [comment(1), comment(2, AUTH)],
            f"/repos/{R}/commits/{HEAD}/check-runs?per_page=100": {"total_count": 1, "check_runs": [run()]},
        }
        self.routes.update(over)

    def __call__(self, req, timeout):
        path = req.full_url[len(http.HOST):]
        self.calls.append((req.get_method(), path))
        body = self.routes.get(path)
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
                return json.dumps(body).encode()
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
    def test_one_exact_subject_is_collected_with_get_only_allowlisted_reads_and_is_mock_because_the_opener_is_injected(self):
        src = Source()
        ev = collect(src)
        self.assertEqual((ev.repo, ev.app_id, ev.installation_id, ev.head_sha, ev.artifact_sha256, ev.check_run_id, ev.pr, ev.job,
                          ev.receipt_comment_id, ev.source), (R, 6290994, 777, HEAD, ART, 4242, 12, "job-1", 1, "MOCK"))
        self.assertEqual({m for m, _ in src.calls}, {"GET"})
        self.assertTrue(all(http.ALLOWED.fullmatch(p) for _, p in src.calls))
        self.assertIsNone(evidence.check(ev, EXPECT, NOW))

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
            "SOURCE_UNAVAILABLE": [{f"/repos/{R}/commits/{HEAD}": OSError("x")}],
        }
        for code, cases in bad.items():
            for over in cases:
                self.assertEqual(denied(src=Source(**over)), code, (code, list(over)))

    def test_unset_configuration_and_bad_subjects_are_denied(self):
        self.assertEqual(denied(cfg=config.Config()), "CONFIG_UNSET")
        for kw in ({"job": ""}, {"pr": 0}, {"head_sha": "abc"}, {"artifact_sha256": "x"}, {"now": True}, {"now": -1}):
            self.assertEqual(denied(**kw), "BAD_SUBJECT", kw)


class Bound(unittest.TestCase):
    def test_each_binding_is_exact_and_every_binding_must_be_named(self):
        ev = collect()
        for k, v in (("app_id", 1), ("installation_id", 778), ("head_sha", OTHER), ("artifact_sha256", "1" * 64), ("pr", 13),
                     ("job", "job-2")):
            self.assertEqual(evidence.check(ev, dict(EXPECT, **{k: v}), NOW), f"BINDING_MISMATCH:{k}")
            self.assertEqual(evidence.check(ev, {x: y for x, y in EXPECT.items() if x != k}, NOW), "BAD_EXPECTATION")
        self.assertEqual(evidence.check(ev, dict(EXPECT, repo="x/y"), NOW), "BAD_EXPECTATION")
        self.assertEqual(evidence.check(ev, dict(EXPECT, check_run_id=1), NOW), "BINDING_MISMATCH:check_run_id")
        self.assertEqual(evidence.check(ev, dict(EXPECT, receipt_comment_id=9), NOW), "BINDING_MISMATCH:receipt_comment_id")

    def test_freshness_is_enforced_both_ways(self):
        ev = collect()
        self.assertIsNone(evidence.check(ev, EXPECT, NOW + evidence.MAX_AGE))
        self.assertEqual(evidence.check(ev, EXPECT, NOW + evidence.MAX_AGE + 1), "STALE_OR_FUTURE")
        self.assertEqual(evidence.check(ev, EXPECT, NOW - 1), "STALE_OR_FUTURE")
        self.assertEqual(evidence.check(ev, EXPECT, True), "STALE_OR_FUTURE")


class Untrusted(unittest.TestCase):
    def test_a_boolean_a_dict_or_a_forged_object_is_never_evidence(self):
        ev = collect()
        forged = [True, 1, "yes", {}, dict(dataclasses.asdict(ev)), dataclasses.replace(ev, source="REAL"),
                  dataclasses.replace(ev, head_sha=OTHER), object.__new__(evidence.Evidence),
                  evidence.Evidence(**{**dataclasses.asdict(ev), "source": "REAL"})]
        for n, f in enumerate(forged):
            self.assertEqual(evidence.check(f, EXPECT, NOW), "NOT_EVIDENCE", n)
            self.assertEqual(evidence.recovery_decision(f, EXPECT, NOW), "NOT_EVIDENCE")

    def test_mock_evidence_is_never_trusted_and_only_the_built_in_transport_is_real(self):
        ev = collect()
        self.assertEqual(evidence.verify(ev, EXPECT, NOW), "MOCK_EVIDENCE")
        self.assertEqual(evidence.recovery_decision(ev, EXPECT, NOW), "MOCK_EVIDENCE")
        self.assertTrue(http.HttpGetTransport("t").real)
        self.assertFalse(http.HttpGetTransport("t", lambda *a: None).real)
        real = http.GitHubRead(http.HttpGetTransport("t"))
        self.assertTrue(evidence._authentic(real, real))
        self.assertFalse(evidence._authentic(real, Source().readers()[0]))
        self.assertFalse(evidence._authentic(real, object()))

    def test_even_authentic_evidence_never_grants_recovery(self):
        with mock.patch.object(evidence, "_authentic", lambda *r: True):                  # stands in for a real read, which cannot run here
            ev = collect()
        self.assertEqual(ev.source, "REAL")
        self.assertIsNone(evidence.verify(ev, EXPECT, NOW))
        self.assertEqual(evidence.recovery_decision(ev, EXPECT, NOW), "RECOVERY_AUTHORITY_UNAVAILABLE")
        self.assertEqual(evidence.recovery_decision(ev, EXPECT, NOW + 10_000), "STALE_OR_FUTURE")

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
