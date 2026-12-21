"""P3B offline acceptance: real provider adapters + trusted source snapshot, driven through the real serialized Runner.
A fake provider server answers every request; nothing touches a network. Production gates are checked to deny."""
import base64
import hashlib
import io
import json
import subprocess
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
            rec = up("job-7", JC)
        self.assertEqual(rec["file_id"], "file_src1")
        self.assertEqual((rec["files"], rec["probe_path"], rec["base_sha"]), (2, "README.md", JC.base_sha))
        self.assertEqual(rec["probe_sha256"], hashlib.sha256(FILES["README.md"]).hexdigest())
        r = op.reqs[0]
        self.assertEqual((r.get_method(), r.full_url), ("POST", "https://api.anthropic.com/v1/files"))
        self.assertTrue(r.get_header("Content-type").startswith("multipart/form-data; boundary="))
        self.assertIsNone(r.get_header("Anthropic-beta"))
        raw, digest = S.build_archive(FILES, agent.contains_secret)
        self.assertIn(raw, r.data)
        self.assertEqual(rec["archive_sha256"], digest)
        self.assertNotIn(KEY.encode(), r.data)
        with eh.permitting():
            h = P.ManagedAgentsHttp(KEY, opener=Opener())
            self.assertEqual(code(h.upload, "a/b", b"x"), "BAD_FILENAME")
            self.assertEqual(code(h.upload, "a.tar", b""), "BAD_UPLOAD")
            self.assertEqual(code(h.upload, "a.tar", b"x" * (P.MAX_UPLOAD_BYTES + 1)), "BAD_UPLOAD")


IDLE_END = {"id": "i0", "type": "session.status_idle", "stop_reason": {"type": "end_turn"}, "processed_at": "2026-12-19T01:00:00Z"}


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
            op = Opener(Resp({"status": "idle"}), Resp({"data": [IDLE_END]}))
            dev = P.ManagedAgentsDeveloper(P.ManagedAgentsHttp(KEY, opener=op), None, agent.build_specs, agent.check_outbound)
            with self.assertRaises(ProviderError):
                dev.revise("sesn_1", [{"issue": "bug"}])
            self.assertEqual([r.get_method() for r in op.reqs], ["GET", "GET"])   # only reads; no budget change, nothing sent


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
        self.bodies, self.running, self.no_usage, self.hook = [], False, False, None
        self.stop, self.mounts, self.interrupts, self.stuck = "end_turn", [], 0, False

    def anthropic(self, req, timeout=None):
        self.reqs.append((req.get_method(), req.full_url.replace("https://api.anthropic.com", "")))
        m, path = self.reqs[-1]
        self.bodies.append((m, path, req.data))
        if self.hook:
            self.hook(m, path)
        ok = lambda o: Resp(o)
        if m == "POST" and path == "/v1/sessions":
            for res in json.loads(req.data).get("resources", []):
                mp = res.get("mount_path", "")
                if not mp.startswith("/") or mp.startswith("/mnt/"):    # provider semantics: mount_path is relative to uploads
                    raise urllib.error.HTTPError(req.full_url, 400, "bad mount", {}, None)
                self.mounts.append(("/mnt/session/uploads" + mp, res["file_id"]))
        if m == "POST" and path.endswith("/events") and req.data and b"user.interrupt" in req.data:
            self.interrupts += 1
            self.running = self.running and self.stuck                      # an interrupt stops the session unless it is stuck
        if m == "POST":
            return ok({"id": "file_src1" if path == "/v1/files" else {"/v1/environments": "env_1", "/v1/agents": "agent_1",
                                                                      "/v1/sessions": SID}.get(path, "x1"), "version": 1})
        if path == f"/v1/sessions/{SID}":
            r = {"status": "running" if self.running else "idle"}
            if not self.no_usage:
                r["usage"] = {"list_cost": {"amount": str(self.cost), "currency": "USD"}}
            return ok(r)
        if path == f"/v1/sessions/{SID}/events":
            ask = [] if self.stop != "requires_action" else [{
                "id": "toolu_q1", "type": "agent.custom_tool_use", "name": agent.TOOL_NAME, "evaluated_permission": "allow",
                "processed_at": "2026-12-19T00:59:00Z", "input": {
                    "question": "Reject or zero on empty input?", "recommendation": "reject", "consequences": "Public behaviour.",
                    "options": [{"id": "zero", "text": "zero"}, {"id": "reject", "text": "reject"}], "context_refs": []}}]
            return ok({"data": ask + [{"id": "idle0", "type": "session.status_idle", "stop_reason": {"type": self.stop, **({"event_ids": ["toolu_q1"]} if self.stop == "requires_action" else {})},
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
        self.bodies.append((req.get_method(), req.full_url, req.data))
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
        self.assertEqual(rep["anthropic_cents"], 60)         # the reserved cap; actual (21) was below it, nothing more booked
        self.assertEqual(r.remote.count("open_pr"), 1)
        self.assertEqual(r.checks.publishes, 1)
        self.assertEqual(r.uploader.records[JOB]["base_sha"], JC.base_sha)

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


def body(server, method, path):
    return [b for m, p, b in server.bodies if (m, p) == (method, path)]


class PathAndMount(unittest.TestCase):
    def test_the_archive_in_the_actual_resource_payload_is_readable_at_the_instructed_path(self):
        r = realrig(self)
        r.start()
        srv = r.server
        sess = json.loads(body(srv, "POST", "/v1/sessions")[0])
        res = sess["resources"]
        self.assertEqual(len(res), 1)
        self.assertEqual((res[0]["type"], res[0]["mount_path"]), ("file", agent.SOURCE_MOUNT))
        self.assertEqual(srv.mounts, [(agent.SOURCE_ARCHIVE, "file_src1")])      # what the provider resolves it to
        self.assertEqual(agent.SOURCE_ARCHIVE, "/mnt/session/uploads/source.tar")
        task = json.loads(body(srv, "POST", f"/v1/sessions/{SID}/events")[0])["events"][0]["content"][0]["text"]
        self.assertIn(agent.EXTRACT_COMMAND, task)
        self.assertEqual(task.count("/mnt/session/uploads"), 2)       # the extract command names the real path, once
        self.assertNotIn("/source ", task.replace(agent.SOURCE_TREE, "").replace("source.tar", ""))
        # the bytes the provider would mount are the uploaded file for the file id the session names
        up = body(srv, "POST", "/v1/files")[0]
        self.assertEqual(res[0]["file_id"], "file_src1")
        start = up.index(b"\r\n\r\n") + 4
        archive = up[start:up.rindex(b"\r\n--")]
        with tempfile.TemporaryDirectory() as d:
            mount, tree = Path(d) / "source.tar", Path(d) / "tree"
            mount.write_bytes(archive)
            cmd = agent.EXTRACT_COMMAND.replace(agent.SOURCE_ARCHIVE, str(mount)).replace(agent.SOURCE_TREE, str(tree))
            subprocess.run(["sh", "-c", cmd], check=True)
            for path, data in FILES.items():
                self.assertEqual((tree / path).read_bytes(), data)
            probe = r.store.job(JOB)["data"]["source"]
            self.assertEqual(hashlib.sha256((tree / probe["probe_path"]).read_bytes()).hexdigest(), probe["probe_sha256"])
            self.assertIn(f"{agent.SOURCE_TREE}/{probe['probe_path']} must print {probe['probe_sha256']}", task)

    def test_the_old_full_path_mount_is_refused_by_the_provider_model(self):
        r = realrig(self)
        real = agent.build_specs
        bad = lambda job, jid, fid, probe=None: {**real(job, jid, fid, probe), "session": {
            **real(job, jid, fid, probe)["session"], "resources": [{"type": "file", "file_id": fid, "mount_path": agent.SOURCE_ARCHIVE}]}}
        with eh.permitting():
            dev = P.ManagedAgentsDeveloper(P.ManagedAgentsHttp(KEY, opener=r.server.anthropic), r.uploader, bad, agent.check_outbound)
            with self.assertRaises(ProviderError):
                dev.start(JOB, JC)
        self.assertEqual(r.server.mounts, [])

    def test_a_bad_probe_or_no_probe_is_refused_or_omitted(self):
        self.assertNotIn("sha256sum", agent.build_specs(JC, "job-7", "file_1")["session"]["initial_events"][0]["content"][0]["text"])
        for bad in ({"path": "../x", "sha256": "a" * 64}, {"path": "a", "sha256": "z"}, {"path": "a"}, "x"):
            with self.assertRaises(agent.AdapterDenied):
                agent.build_specs(JC, "job-7", "file_1", bad)


class CumulativeCost(unittest.TestCase):
    def spent(self, r):
        return r.store.spend(JOB)["by_provider"].get("anthropic", 0)

    def test_usage_below_the_cap_books_nothing_more_and_is_not_double_counted(self):
        r = realrig(self)
        r.server.cost = 21
        self.assertEqual(r.start()["outcome"], "DONE")
        self.assertEqual(self.spent(r), 60)
        st = r.store.get_attempt(JOB, "settle", "0")
        self.assertEqual(st["result"], {"cumulative_cents": 21, "counted_before": 60, "excess_cents": 0})

    def test_an_overshoot_within_headroom_is_booked_as_the_delta_once(self):
        r = realrig(self)
        r.server.cost = 75                                          # the in-flight request crossed the 60 cap by 15
        out = r.start()
        self.assertEqual(out["outcome"], "DONE", out)
        self.assertEqual(self.spent(r), 75)                         # cap 60 + excess 15 = exactly the provider's figure
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["result"]["excess_cents"], 15)

    def test_an_overshoot_beyond_headroom_stops_before_any_further_work(self):
        r = realrig(self)
        r.server.cost = 95                                          # excess 35 > the 20 headroom
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("PAUSED", "COST_OVER_RESERVE"))
        self.assertEqual(self.spent(r), 95)
        self.assertEqual((r.remote.count("open_pr"), r.checks.publishes), (0, 0))
        self.assertFalse([x for x in r.server.reqs if "responses" in x[1]])      # no review was bought
        self.assertEqual(r.restart(wait=store.LEASE_SECONDS + 1)["code"], "JOB_FINISHED")

    def test_a_session_still_running_or_an_unreadable_figure_stops_without_collecting(self):
        for attr, want in (("running", ("PAUSED", "SESSION_NOT_SETTLED")), ("no_usage", ("NEEDS_HUMAN", "SPEND_UNRESOLVED"))):
            r = realrig(self)
            setattr(r.server, attr, True)
            out = r.start()
            self.assertEqual((out["outcome"], out["code"]), want, attr)
            self.assertFalse([x for x in r.server.reqs if "/files?scope_id" in x[1] or "responses" in x[1]])
            self.assertIsNotNone(r.store.get_attempt(JOB, "settle", "0"))     # the spend is reserved, never lost

    def test_a_revision_turn_is_settled_against_everything_already_counted(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        with eh.permitting():
            st = store.Store(Path(d.name) / "a.db", LIMITS)
            self.addCleanup(st.close)
            led = store.DurableLedger(st)
            srv = Server()
            run, dev, _ = assembly.build_runner(st, led, Clock(), POL, owner="p", anthropic_key=KEY, openai_key=OAI,
                                                github_get=FakeGit(FILES), sandbox=TreeSandbox(), remote=FakeRemote(),
                                                checks=FakeChecks(APP), gate_app=APP, poster=Poster(),
                                                anthropic_opener=srv.anthropic, openai_opener=srv.openai)
            lease = st.claim(JOB, "k1", "p", 10_000, contract_sha256=JC.sha256(), timeout_seconds=3600, budget_cents=150)
            led.bind(lease, Clock())
            st.checkpoint(lease, 10_000, {"step": "COLLECT", "session_id": SID, "revisions": 1})
            st.attempt(lease, 10_000, "develop", "1", provider="anthropic", cents=60)
            st.finish_attempt(lease, 10_000, "develop", "1", result={}, actual_cents=60)
            st.attempt(lease, 10_000, "revise", "1", provider="anthropic", cents=40)
            st.finish_attempt(lease, 10_000, "revise", "1", result={}, actual_cents=40)
            srv.cost = 112                                          # counted 100; provider says 112
            self.assertIsNone(run._settle(lease, JOB, st.job(JOB)["data"]))
            self.assertEqual(st.get_attempt(JOB, "settle", "1")["result"],
                             {"cumulative_cents": 112, "counted_before": 100, "excess_cents": 12})
            self.assertEqual(st.spend(JOB)["by_provider"]["anthropic"], 112)
            self.assertIsNone(run._settle(lease, JOB, st.job(JOB)["data"]))      # a repeat reads and books nothing
            self.assertEqual(st.spend(JOB)["by_provider"]["anthropic"], 112)


class BudgetResume(unittest.TestCase):
    def blocker(self, stop):
        ev = {**IDLE_END, "stop_reason": {"type": stop}}
        op = Opener(Resp({"status": "idle", "usage": {"list_cost": {"amount": "5", "currency": "USD"}}}), Resp({"data": [ev]}))
        with eh.permitting():
            dev = P.ManagedAgentsDeveloper(P.ManagedAgentsHttp(KEY, opener=op), None, agent.build_specs, agent.check_outbound)
            return dev.revision_blocker("sesn_1"), op

    def test_only_a_cleanly_finished_turn_may_be_revised(self):
        self.assertEqual(self.blocker("end_turn")[0], None)
        for stop, want in (("budget_reached", "BUDGET_PAUSED"), ("requires_action", "GUIDANCE_PENDING"), ("weird", "NOT_FINISHED")):
            why, op = self.blocker(stop)
            self.assertEqual(why, want)
            self.assertTrue(all(r.get_method() == "GET" for r in op.reqs))      # never a budget change or a send

    def test_the_runner_stops_before_reserving_or_sending_when_the_turn_is_budget_paused(self):
        r = realrig(self)
        r.server.stop = "budget_reached"
        out = r.start()
        self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "BUDGET_PAUSED"))
        self.assertFalse([b for b in r.server.bodies if b[0] == "POST" and b[1] == f"/v1/sessions/{SID}"])   # no budget raise
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["state"], "DONE")      # closed against the real cost, never left open
        self.assertFalse([x for x in r.server.reqs if "responses" in x[1]])

    def test_a_revision_on_a_budget_paused_session_reserves_nothing_and_raises_no_budget(self):
        r = realrig(self)
        with eh.permitting():
            r.store.claim(JOB, "kk", "p", 10_000, contract_sha256=JC.sha256(), timeout_seconds=3600, budget_cents=150)
        lease = store.Lease(JOB, "p", 1)
        r.ledger.bind(lease, r.clock)
        r.server.stop = "budget_reached"
        before = len(r.server.bodies)
        res = r.runner._step_revise(lease, JC, JOB, {"session_id": SID, "revisions": 0, "findings": [{"issue": "x"}]})
        self.assertEqual(res, ("NEEDS_HUMAN", "BUDGET_PAUSED"))
        self.assertIsNone(r.store.get_attempt(JOB, "revise", "1"))
        self.assertTrue(all(m == "GET" for m, _, _ in r.server.bodies[before:]))


class Crash(BaseException):
    pass


class Provenance(unittest.TestCase):
    def test_the_source_record_is_durable_in_checkpoint_attempt_and_evidence(self):
        r = realrig(self)
        out = r.start()
        self.assertEqual(out["outcome"], "DONE")
        src = r.store.job(JOB)["data"]["source"]
        self.assertEqual((src["base_sha"], src["files"], src["file_id"]), (JC.base_sha, 2, "file_src1"))
        self.assertRegex(src["archive_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(r.store.get_attempt(JOB, "develop", "1")["result"]["source"], src)
        review_in = json.loads(json.loads(body(r.server, "POST", "https://api.openai.com/v1/responses")[0])["input"][0]["content"])
        self.assertEqual(review_in["source"], src)

    def test_the_source_changes_the_evidence_and_authorization_hashes(self):
        from acc import review
        ev = lambda s: review.gather_evidence(TreeSandbox(), JC, POL, candidate_for(), "0" * 16, s)
        src = {"base_sha": JC.base_sha, "archive_sha256": "a" * 64, "files": 2, "file_id": "file_1", "probe_path": "README.md",
               "probe_sha256": "b" * 64}
        e0, e1, e2 = ev(None), ev(src), ev(dict(src, archive_sha256="c" * 64))
        self.assertEqual(len({e0["evidence_sha256"], e1["evidence_sha256"], e2["evidence_sha256"]}), 3)
        self.assertEqual(review.verify_evidence(e1), e1)
        self.assertNotIn("source_sha256", e0)
        with self.assertRaises(agent.AdapterDenied):
            ev(dict(src, base_sha="f" * 40))
        with self.assertRaises(agent.AdapterDenied):
            review.verify_evidence({**e1, "source_sha256": "d" * 64})

    def test_a_crash_after_the_upload_loses_nothing_and_never_uploads_or_pays_twice(self):
        r = realrig(self)

        def boom(m, path):
            if (m, path) == ("POST", "/v1/environments"):
                raise Crash()
        r.server.hook = boom
        with self.assertRaises(Crash):
            r.start()
        src = r.store.job(JOB)["data"]["source"]                    # durable before any paid effect
        self.assertEqual(src["file_id"], "file_src1")
        r.server.hook = None
        out = r.restart()
        self.assertEqual((out["outcome"], out["code"]), ("NEEDS_HUMAN", "AMBIGUOUS_ATTEMPT"))
        self.assertEqual(len(body(r.server, "POST", "/v1/files")), 1)
        self.assertEqual(body(r.server, "POST", "/v1/sessions"), [])

    def test_a_crash_after_the_paid_turn_resumes_with_the_same_source_and_no_second_spend(self):
        r = realrig(self)
        seen = []

        def boom(m, path):
            if path.startswith("/v1/files?scope_id=") and not seen:
                seen.append(1)
                raise Crash()
        r.server.hook = boom
        with self.assertRaises(Crash):
            r.start()
        before = r.store.job(JOB)["data"]["source"]
        out = r.restart()
        self.assertEqual((out["outcome"], out["code"]), ("DONE", None), out)
        self.assertEqual(r.store.job(JOB)["data"]["source"], before)
        self.assertEqual(len(body(r.server, "POST", "/v1/files")), 1)
        self.assertEqual(len(body(r.server, "POST", "/v1/sessions")), 1)
        self.assertEqual(r.store.spend(JOB)["by_provider"]["anthropic"], 60)
        self.assertEqual(r.store.get_attempt(JOB, "settle", "0")["state"], "DONE")


def candidate_for():
    return agent.collect_artifacts(_FA(), JC, POL, SID)


def _FA():
    from tests.test_agent_adapter import FakeAgents
    f = FakeAgents()
    f.files = artifacts(patch_text())
    return f


if __name__ == "__main__":
    unittest.main()
