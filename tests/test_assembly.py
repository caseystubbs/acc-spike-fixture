"""P3B offline acceptance: real provider adapters + trusted source snapshot, driven through the real serialized Runner.
A fake provider server answers every request; nothing touches a network. Production gates are checked to deny."""
import base64
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
import urllib.error
from pathlib import Path

from acc import agent, assembly, runner, store
from integration import config, providers as P, snapshot as S
from integration.providers import ProviderError
from tests import effect_harness as eh
from tests.helpers import POL
from tests.test_agent_adapter import JC, SID, artifacts, patch_text
from tests.test_providers import KEY, Opener, Resp, code
from tests.test_runner import APP, JOB, LIMITS, Clock, Poster, Rig, TreeSandbox
from tests.test_broker import FakeChecks, FakeRemote

OAI = "o" * 10 + "OPENAIVALUE" + "7" * 12


def gitsha(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


class FakeGit:
    """Answers the three read-only git endpoints for one commit."""

    def __init__(self, files, base=JC.base_sha, **bad):
        self.files, self.base, self.bad, self.calls = files, base, bad, []
        self.tree = hashlib.sha1(json.dumps(sorted(files)).encode()).hexdigest()
        self.blobs = {gitsha(d): d for d in files.values()}

    def __call__(self, path):
        self.calls.append(path)
        j = lambda o: (200, json.dumps(o).encode())
        if path == f"/repos/{config.REPO}/git/commits/{self.base}":
            return j({"sha": self.bad.get("commit_sha", self.base), "tree": {"sha": self.tree}})
        if path == f"/repos/{config.REPO}/git/trees/{self.tree}?recursive=1":
            ents = [{"path": p, "mode": self.bad.get("mode", "100644"), "type": "blob", "sha": gitsha(d), "size": len(d)}
                    for p, d in sorted(self.files.items())] + [{"path": "fixture", "mode": "040000", "type": "tree", "sha": "0" * 40}]
            return j({"sha": self.tree, "truncated": self.bad.get("truncated", False), "tree": ents})
        if path.startswith(f"/repos/{config.REPO}/git/blobs/"):
            data = self.blobs[path.rsplit("/", 1)[1]]
            if self.bad.get("tamper"):
                data = data + b"x"
            return j({"encoding": "base64", "content": base64.b64encode(data).decode()})
        return 404, b""


FILES = {"fixture/helper.py": b"def f(x):\n    return x\n", "README.md": b"hello\n"}


class Snapshot(unittest.TestCase):
    def test_tree_is_the_base_commits_bytes_and_the_archive_is_deterministic(self):
        got = S.read_tree(FakeGit(FILES), config.REPO, JC.base_sha)
        self.assertEqual(got, FILES)
        a, da = S.build_archive(got, agent.contains_secret)
        b, db = S.build_archive(dict(reversed(list(got.items()))), agent.contains_secret)
        self.assertEqual((a, da), (b, db))
        with tarfile.open(fileobj=io.BytesIO(a)) as t:
            self.assertEqual(sorted(t.getnames()), sorted(FILES))
            self.assertTrue(all(m.mtime == 0 and m.uid == 0 and m.mode == 0o644 for m in t.getmembers()))

    def test_anything_untrusted_in_the_tree_fails_closed(self):
        for bad, want in (({"tamper": 1}, "BLOB_MISMATCH"), ({"truncated": True}, "TREE_TRUNCATED"),
                          ({"mode": "120000"}, "UNSUPPORTED_ENTRY"), ({"mode": "160000"}, "UNSUPPORTED_ENTRY"),
                          ({"commit_sha": "f" * 40}, "BAD_RESPONSE")):
            with self.assertRaises(S.SnapshotError) as cm:
                S.read_tree(FakeGit(FILES, **bad), config.REPO, JC.base_sha)
            self.assertEqual(cm.exception.code, want, bad)
        for repo, sha in (("evil/other", JC.base_sha), (config.REPO, "main"), (config.REPO, "A" * 40)):
            with self.assertRaises(S.SnapshotError) as cm:
                S.read_tree(FakeGit(FILES), repo, sha)
            self.assertEqual(cm.exception.code, "BAD_BASE")
        for path in ("../x", "a//b", "/abs", "a b", ".."):
            with self.assertRaises(S.SnapshotError):
                S.read_tree(FakeGit({path: b"x"}), config.REPO, JC.base_sha)
        with self.assertRaises(S.SnapshotError) as cm:
            S.read_tree(FakeGit({f"f{i}": b"x" for i in range(S.MAX_FILES + 1)}), config.REPO, JC.base_sha)
        self.assertEqual(cm.exception.code, "TOO_MANY_FILES")
        with self.assertRaises(S.SnapshotError) as cm:
            S.read_tree(FakeGit({"big": b"x" * (S.MAX_FILE_BYTES + 1)}), config.REPO, JC.base_sha)
        self.assertEqual(cm.exception.code, "BAD_ENTRY")

    def test_secret_or_binary_source_is_refused_not_dropped(self):
        for data, want in ((("key = " + "sk-an" + "t-" + "a" * 20).encode(), "SECRET_IN_SOURCE"), (b"\0\1", "BINARY_FILE"),
                           (b"\xff\xfe", "BINARY_FILE")):
            with self.assertRaises(S.SnapshotError) as cm:
                S.build_archive({"a.py": data}, agent.contains_secret)
            self.assertEqual(cm.exception.code, want)

    def test_uploader_records_the_digest_and_uploads_once_bounded(self):
        op = Opener(Resp({"id": "file_src1"}))
        with eh.permitting():
            http = P.ManagedAgentsHttp(KEY, opener=op)
            up = S.SourceUploader(http, FakeGit(FILES), agent.contains_secret)
            fid = up("job-7", JC)
        self.assertEqual(fid, "file_src1")
        r = op.reqs[0]
        self.assertEqual((r.get_method(), r.full_url), ("POST", "https://api.anthropic.com/v1/files"))
        self.assertTrue(r.get_header("Content-type").startswith("multipart/form-data; boundary="))
        self.assertIsNone(r.get_header("Anthropic-beta"))
        raw, digest = S.build_archive(FILES, agent.contains_secret)
        self.assertIn(raw, r.data)
        self.assertEqual(up.digests["job-7"]["archive_sha256"], digest)
        self.assertNotIn(KEY.encode(), r.data)
        with eh.permitting():
            h = P.ManagedAgentsHttp(KEY, opener=Opener())
            self.assertEqual(code(h.upload, "a/b", b"x"), "BAD_FILENAME")
            self.assertEqual(code(h.upload, "a.tar", b""), "BAD_UPLOAD")
            self.assertEqual(code(h.upload, "a.tar", b"x" * (P.MAX_UPLOAD_BYTES + 1)), "BAD_UPLOAD")


class Usage(unittest.TestCase):
    def test_actual_cost_is_read_from_the_provider_and_malformed_is_an_error(self):
        sess = lambda lc: Resp({"status": "idle", "usage": {"list_cost": lc}})
        with eh.permitting():
            h = P.ManagedAgentsHttp(KEY, opener=Opener(sess({"amount": "137", "currency": "USD"})))
            self.assertEqual(h.usage_cents("sesn_1"), 137)
            for bad in ({"amount": 137, "currency": "USD"}, {"amount": "1.37", "currency": "USD"},
                        {"amount": "007", "currency": "USD"}, {"amount": "5", "currency": "EUR"}, {"amount": "-1", "currency": "USD"},
                        {"amount": "9" * 10, "currency": "USD"}, None):
                h = P.ManagedAgentsHttp(KEY, opener=Opener(sess(bad)))
                self.assertEqual(code(h.usage_cents, "sesn_1"), "NO_USAGE", bad)
            h = P.ManagedAgentsHttp(KEY, opener=Opener(Resp({"status": "idle"})))
            self.assertEqual(code(h.usage_cents, "sesn_1"), "NO_USAGE")

    def test_revise_fails_before_sending_if_usage_cannot_be_read(self):
        with eh.permitting():
            op = Opener(Resp({"status": "idle"}))
            dev = P.ManagedAgentsDeveloper(P.ManagedAgentsHttp(KEY, opener=op), None, agent.build_specs, agent.check_outbound)
            with self.assertRaises(ProviderError):
                dev.revise("sesn_1", [{"issue": "bug"}])
            self.assertEqual(len(op.reqs), 1)          # only the read; no budget change, nothing sent


class Credentials(unittest.TestCase):
    def test_only_the_two_provider_names_and_nothing_from_another_role(self):
        self.assertEqual(assembly.keys_from({"ANTHROPIC_API_KEY": KEY, "OPENAI_API_KEY": OAI}), (KEY, OAI))
        for env, want in (({"ANTHROPIC_API_KEY": KEY}, "MISSING_PROVIDER_KEY"), ({"OPENAI_API_KEY": OAI}, "MISSING_PROVIDER_KEY"),
                          ({}, "MISSING_PROVIDER_KEY"), ({"ANTHROPIC_API_KEY": KEY, "OPENAI_API_KEY": KEY}, "KEYS_NOT_DISTINCT")):
            with self.assertRaises(assembly.AssemblyRefused) as cm:
                assembly.keys_from(env)
            self.assertEqual(cm.exception.code, want)
        for n in assembly.FORBIDDEN_NAMES:
            with self.assertRaises(assembly.AssemblyRefused) as cm:
                assembly.keys_from({"ANTHROPIC_API_KEY": KEY, "OPENAI_API_KEY": OAI, n: "x"})
            self.assertEqual(cm.exception.code, "OTHER_ROLE_CREDENTIAL_PRESENT")
            self.assertNotIn("x", str(cm.exception).replace("OTHER_ROLE_CREDENTIAL_PRESENT", ""))


class Server:
    """One fake provider server behind two openers (Anthropic and OpenAI). Records every request."""

    def __init__(self, fail_usage=False):
        self.reqs, self.files, self.fail_usage, self.cost = [], artifacts(patch_text()), fail_usage, 21

    def anthropic(self, req, timeout=None):
        self.reqs.append((req.get_method(), req.full_url.replace("https://api.anthropic.com", "")))
        m, path = self.reqs[-1]
        ok = lambda o: Resp(o)
        if m == "POST":
            return ok({"id": "file_src1" if path == "/v1/files" else {"/v1/environments": "env_1", "/v1/agents": "agent_1",
                                                                      "/v1/sessions": SID}.get(path, "x1"), "version": 1})
        if path == f"/v1/sessions/{SID}":
            return ok({"status": "idle", "usage": {"list_cost": {"amount": str(self.cost), "currency": "USD"}}})
        if path == f"/v1/sessions/{SID}/events":
            return ok({"data": [{"id": "idle0", "type": "session.status_idle", "stop_reason": {"type": "end_turn"},
                                 "processed_at": "2026-12-19T01:00:00Z"}]})
        if path.startswith("/v1/files?scope_id="):
            return ok({"data": [{"id": f"file_{n.split('.')[0].replace('-', '')}", "filename": n, "size_bytes": len(b)}
                                for n, b in self.files.items()]})
        if path.endswith("/content"):
            fid = path.split("/")[3]
            for n, b in self.files.items():
                if fid == f"file_{n.split('.')[0].replace('-', '')}":
                    return Resp(b)
        raise AssertionError("unexpected " + path)

    def openai(self, req, timeout=None):
        self.reqs.append((req.get_method(), req.full_url))
        body = json.loads(req.data)
        material = json.loads(body["input"][0]["content"])
        review = {"decision": "APPROVE", "candidate_sha256": material["candidate_sha256"], "base_sha": material["base_sha"],
                  "evidence_sha256": material["evidence_sha256"], "blocking_findings": [], "non_blocking_findings": [],
                  "rationale": "meets the criteria"}
        return Resp({"status": "completed", "output": [{"type": "message", "content": [{"type": "output_text",
                                                                                        "text": json.dumps(review)}]}],
                     "usage": {"input_tokens": 1000, "output_tokens": 200, "input_tokens_details": {"cached_tokens": 0}}})


class RealRig(Rig):
    def __init__(self, tmp, server, **kw):
        self.server = server
        super().__init__(tmp, **kw)

    def boot(self, owner):
        self.store = store.Store(self.path, self.limits)
        self.ledger = store.DurableLedger(self.store)
        gate = self.kw.get("gate")
        with eh.permitting(gate):
            self.runner, self.dev, self.uploader = assembly.build_runner(
                self.store, self.ledger, self.clock, POL, owner=owner, anthropic_key=KEY, openai_key=OAI,
                github_get=FakeGit(FILES), sandbox=self.sandbox, remote=self.remote, checks=self.checks, gate_app=APP,
                poster=self.poster, anthropic_opener=self.server.anthropic, openai_opener=self.server.openai)


def realrig(test, **kw):
    d = tempfile.TemporaryDirectory()
    test.addCleanup(d.cleanup)
    r = RealRig(d.name, Server(**kw))
    test.addCleanup(lambda: r.store.close())
    return r


class ThroughTheRunner(unittest.TestCase):
    def test_a_job_runs_end_to_end_through_the_real_adapters(self):
        r = realrig(self)
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("DONE", None), out)
        seq = [x for x in r.server.reqs if x[0] == "POST"]
        self.assertEqual([p for _, p in seq], ["/v1/files", "/v1/environments", "/v1/agents", "/v1/sessions",
                                               f"/v1/sessions/{SID}/events", "https://api.openai.com/v1/responses"])
        # exactly one paid start, one review; spend booked from the cap (20 reserved start cap) and the computed review cost
        rep = out["report"]
        self.assertEqual(rep["openai_cents"], 1)
        self.assertEqual(rep["anthropic_cents"], 60)         # the provider-enforced cap, an upper bound
        self.assertEqual(r.remote.count("open_pr"), 1)
        self.assertEqual(r.checks.publishes, 1)
        self.assertEqual(r.uploader.digests[JOB]["base_sha"], JC.base_sha)
        self.assertEqual(r.dev.reconcile(SID), 21)                # the actual provider figure, readable and bounded

    def test_resume_after_a_crash_does_not_pay_or_upload_twice(self):
        r = realrig(self)
        r.start()
        before = list(r.server.reqs)
        r.restart()
        self.assertEqual([x for x in r.server.reqs[len(before):] if x[0] == "POST"], [])

    def test_a_secret_in_the_provider_artifacts_stops_the_job(self):
        r = realrig(self)
        r.server.files = artifacts(patch_text(extra="+k = '" + "sk-an" + "t-" + "a" * 20 + "'"))
        out = r.start()
        self.assertNotEqual(out["outcome"], "DONE")
        self.assertEqual(r.remote.count("open_pr"), 0)

    def test_production_gates_deny_every_provider_request(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        server = Server()
        st = store.Store(Path(d.name) / "acc.db", LIMITS)
        self.addCleanup(st.close)
        led = store.DurableLedger(st)
        run, _, _ = assembly.build_runner(st, led, Clock(), POL, owner="p", anthropic_key=KEY, openai_key=OAI,
                                          github_get=FakeGit(FILES), sandbox=TreeSandbox(), remote=FakeRemote(),
                                          checks=FakeChecks(APP), gate_app=APP, poster=Poster(),
                                          anthropic_opener=server.anthropic, openai_opener=server.openai)
        out = run.start(JC, JOB, "issue-6-brief-1")
        self.assertNotEqual(out["outcome"], "DONE")
        self.assertEqual(server.reqs, [])


if __name__ == "__main__":
    unittest.main()
