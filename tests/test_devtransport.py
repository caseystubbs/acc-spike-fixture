"""The developer connection against a fake provider: a real HTTP server on loopback and a fake GitHub with real git hashes.
No provider, GitHub or credential is touched; the gate is opened only through the test harness."""
import ast
import base64
import contextlib
import io
import json
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.parse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from acc import agent, devtransport as dt, runner, store
from acc.agent import AdapterDenied
from tests import effect_harness as eh
from tests.helpers import POL
from tests.test_agent_adapter import JC, artifacts, patch_text
from tests.test_broker import FakeChecks, FakeRemote
from tests.test_runner import APP, JOB, LIMITS, Clock, Poster, SeqReviewer, TreeSandbox

ROOT = Path(__file__).resolve().parent.parent
KEY = "K" * 40
WS = "wrkspc_" + "A" * 20
NOW = 10_000
SID, FID = "sesn_1", "file_src"
REPO = JC.repository.lower()
SOURCE = {"README.md": ("100644", b"hello\n"), "fixture/a.py": ("100644", b"A = 1\n"), "run.sh": ("100755", b"#!/bin/sh\n")}


class FakeGitHub:
    """The reader port of integration.http over an in-memory commit whose tree and blob ids are computed like git's."""

    def __init__(self, files=None, head=None):
        self.files = dict(files or SOURCE)
        self.head, self.truncated, self.blobs, self.paths = head or JC.base_sha, False, {}, []
        self.entries = {p: (m, dt._git_id(b"blob", d)) for p, (m, d) in self.files.items()}
        self.tree = [{"path": p, "mode": m, "type": "blob", "sha": s, "size": len(self.files[p][1])}
                     for p, (m, s) in self.entries.items()]
        self.tree_sha = dt._tree_id(self.entries)

    def json(self, path):
        self.paths.append(path)
        tail = path.split(f"/repos/{REPO}/", 1)[1]
        if tail == "git/ref/heads/main":
            return {"object": {"sha": self.head}}
        if tail.startswith("git/commits/"):
            return {"sha": tail.rsplit("/", 1)[1], "tree": {"sha": self.tree_sha}}
        if tail.startswith("git/trees/"):
            return {"truncated": self.truncated, "tree": self.tree + [{"path": "fixture", "type": "tree", "mode": "040000",
                                                                      "sha": "0" * 40}]}
        sha = tail.rsplit("/", 1)[1]
        data = self.blobs.get(sha) or next(d for p, (m, d) in self.files.items() if self.entries[p][1] == sha)
        return {"encoding": "base64", "content": base64.encodebytes(data).decode()}


class Provider(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.log, self.override, self.workspace, self.status, self.cost = [], {}, WS, "idle", "20"
        self.stop_reason, self.session, self.outputs, self.lag, self.upload = "end_turn", None, artifacts(), 0, b""

    def posts(self, path=None):
        return [p for m, p, _, _ in self.log if m == "POST" and (path is None or p == path)]

    def reply(self, method, path, query, body):
        if method == "POST" and path == "/v1/files":
            self.upload = body.split(b"application/x-tar\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]
            return {"id": FID, "size_bytes": len(self.upload), "filename": "source.tar"}
        if method == "POST" and path == "/v1/environments":
            c = json.loads(body)["config"]
            c["networking"]["allow_mcp_servers"] = False
            return {"id": "env_1", "config": c}
        if method == "POST" and path == "/v1/agents":
            a = json.loads(body)
            return {**a, "id": "agent_1", "version": 1, "model": {"id": a["model"]}, "mcp_servers": [], "skills": [],
                    "multiagent": None}
        if method == "POST" and path == "/v1/sessions":
            s = json.loads(body)
            self.session = {"id": SID, "environment_id": s["environment_id"], "agent": s["agent"], "budget": s["budget"],
                            "metadata": s["metadata"],
                            "resources": [{"type": "file", "file_id": r["file_id"]} for r in s["resources"]]}
            return self.current()
        if path == f"/v1/sessions/{SID}":
            return self.current()
        if path == f"/v1/sessions/{SID}/events":
            if method == "POST":
                return {"data": []}
            why = {"type": self.stop_reason} if self.stop_reason else None
            return {"data": [{"type": "session.status_idle", "processed_at": "2026-12-26T00:00:00Z", "stop_reason": why}],
                    "next_page": None}
        if path == "/v1/files":
            mounted = {"id": FID, "filename": "source.tar", "size_bytes": 1, "downloadable": False,
                       "scope": {"type": "session", "id": SID}}
            made = [{"id": f"file_{i}", "filename": n, "size_bytes": len(d), "downloadable": True,
                     "scope": {"type": "session", "id": SID}} for i, (n, d) in enumerate(sorted(self.outputs.items()))]
            if self.lag:
                self.lag, made = self.lag - 1, []
            return {"data": [mounted] + made, "next_page": None}
        if path.startswith("/v1/files/") and path.endswith("/content"):
            return sorted(self.outputs.items())[int(path.split("_")[1].split("/")[0])][1]
        raise KeyError(path)

    def current(self):
        usage = {} if self.cost is None else {"list_cost": {"amount": self.cost, "currency": "USD"}}
        return {**(self.session or {"id": SID, "metadata": {}}), "status": self.status, "usage": usage}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.serve("GET")

    def do_POST(self):
        self.serve("POST")

    def serve(self, method):
        s = self.server
        url = urllib.parse.urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        s.log.append((method, url.path, dict(self.headers), body))
        raw = s.override.get((method, url.path))
        if raw is not None:
            return raw(self)
        out = s.reply(method, url.path, url.query, body)
        data = out if type(out) is bytes else json.dumps(out).encode()
        self.send(200, data)

    def send(self, status, data, headers=(), length=True):
        self.send_response(status)
        for k, v in (("anthropic-workspace-id", self.server.workspace), *headers):
            self.send_header(k, v)
        if length:
            self.send_header("Content-Length", str(len(data) if length is True else length))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)


class World(unittest.TestCase):
    def setUp(self):
        self.server = Provider()
        self.addCleanup(self.server.server_close)
        t = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)
        t.start()
        self.addCleanup(self.server.shutdown)
        self.now, self.waits, self.github = NOW, [], FakeGitHub()

    def connect(self):
        return http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)

    def cred(self, **kw):
        args = {"expires_at": NOW + 86_400, "cap_cents": 100, "workspace_id": WS, **kw}
        return dt.Credential(KEY, **args)

    def adapter(self, job=JC, cred=None, cap=60, deadline=5):
        h = dt.Http(cred or self.cred(), self.connect, lambda: self.now, deadline_seconds=deadline)
        return dt.DeveloperAdapter(h, self.github, job, JOB, lambda: self.now, session_cap_cents=cap,
                                   waiter=self.waits.append)

    def started(self, **kw):
        a = self.adapter(**kw)
        a.start(JOB, JC, source=a.prepare_source(JOB, JC))
        return a

    def denied(self, code, fn, *args, **kw):
        with self.assertRaises(AdapterDenied) as c:
            fn(*args, **kw)
        self.assertEqual(c.exception.code, code)
        e = c.exception                                                  # a fixed code, with no chained text to leak
        self.assertTrue(e.__suppress_context__ or e.__context__ is None)
        self.assertNotIn(KEY, repr(e))


class Success(World):
    def test_start_collect_and_exact_requests(self):
        a = self.adapter()
        src = a.prepare_source(JOB, JC)
        got = a.start(JOB, JC, source=src)
        self.assertEqual(got, {"session_id": SID, "cost_cents": 60})
        self.assertEqual(self.server.posts(), ["/v1/files", "/v1/environments", "/v1/agents", "/v1/sessions"])
        for method, path, headers, _ in self.server.log:
            self.assertEqual((headers["Authorization"], headers["anthropic-version"]), ("Bearer " + KEY, dt.VERSION))
            self.assertEqual(headers.get("anthropic-beta"), None if path.startswith("/v1/files") else dt.AGENTS_BETA)
        sent = json.loads(self.server.log[-1][3])
        self.assertEqual(sent["budget"]["max_list_cost"], {"amount": "60", "currency": "USD"})
        self.assertEqual(sent["metadata"], {"acc_job": JOB, "acc_repo": REPO, "acc_base": JC.base_sha,
                                            "acc_contract": JC.sha256()})
        self.assertNotIn(KEY.encode(), b"".join(b for *_, b in self.server.log))
        with tarfile.open(fileobj=io.BytesIO(self.server.upload)) as tar:
            self.assertEqual({m.name: (m.mode, tar.extractfile(m).read()) for m in tar},
                             {p: (int(m[-3:], 8), d) for p, (m, d) in SOURCE.items()})
        self.assertEqual(a.cumulative_cents(SID), 21)                   # rounded figure plus one
        cand = agent.collect_artifacts(a, JC, POL, SID)
        self.assertEqual(cand["patch"], artifacts()["candidate.patch"])

    def test_archive_and_tree_ids_match_git(self):
        self.assertEqual(dt.archive(SOURCE), dt.archive(dict(reversed(list(SOURCE.items())))))
        with tempfile.TemporaryDirectory() as d:
            files = {**SOURCE, "a/b/c.txt": ("100644", b"c"), "a-b": ("100644", b"x"), "a0": ("100644", b"y")}
            for p, (mode, data) in files.items():
                f = Path(d, p)
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(data)
                f.chmod(0o755 if mode == "100755" else 0o644)

            def git(*args):
                return subprocess.run(["git", "-C", d, "-c", "core.fileMode=true", *args], check=True,
                                      capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            git("add", "-A")
            self.assertEqual(git("write-tree"), FakeGitHub(files).tree_sha)

    def test_late_output_listing_is_read_again_a_bounded_number_of_times(self):
        a = self.started()
        self.server.lag = 2
        self.assertEqual(len(a.list_files(SID)), 3)
        self.assertEqual(self.waits, [2, 2])
        self.server.lag = 9
        self.assertEqual(a.list_files(SID), [])
        self.denied("MISSING_ARTIFACT", agent.collect_artifacts, a, JC, POL, SID)


class Source(World):
    def test_anything_that_is_not_the_exact_tree_of_main_is_refused_before_upload(self):
        def moved(g):
            g.head = "f" * 40

        def truncated(g):
            g.truncated = True

        def missing(g):
            g.tree = g.tree[1:]

        def link(g):
            g.tree[0] = {**g.tree[0], "mode": "120000"}

        def submodule(g):
            g.tree[0] = {**g.tree[0], "type": "commit", "mode": "160000"}

        def blob(g):
            g.blobs[g.tree[0]["sha"]] = b"other"

        def path(p):
            def change(g):
                g.tree[0] = {**g.tree[0], "path": p}
            return change

        def huge(g):
            g.tree[0] = {**g.tree[0], "size": dt.MAX_SOURCE_BYTES + 1}

        def field(g):
            del g.tree[0]["sha"]
        cases = [(moved, "SOURCE_BASE_MISMATCH"), (truncated, "SOURCE_TOO_LARGE"), (missing, "SOURCE_TREE_MISMATCH"),
                 (link, "SOURCE_SPECIAL_FILE"), (submodule, "SOURCE_SPECIAL_FILE"), (blob, "SOURCE_BLOB_MISMATCH"),
                 (huge, "SOURCE_TOO_LARGE"), (field, "SOURCE_READ_FAILED")]
        cases += [(path(p), "SOURCE_BAD_PATH") for p in ("../x", "/etc/passwd", "a/../b", ".git/config", "a//b", "a b", "a\\b")]
        for change, code in cases:
            self.github = FakeGitHub()
            change(self.github)
            self.denied(code, self.adapter().prepare_source, JOB, JC)
        self.assertEqual(self.server.log, [])


class Bounds(World):
    def raw(self, fn, path=f"/v1/sessions/{SID}", method="GET"):
        self.server.override[(method, path)] = fn

    def get(self, **kw):
        return self.adapter(**kw).get_session(SID)

    def test_redirects_are_never_followed(self):
        for status in (301, 302, 303, 307, 308):
            self.server.log.clear()
            self.raw(lambda h, s=status: h.send(s, b"", [("Location", "http://169.254.169.254/latest")]))
            self.denied("REDIRECT_REFUSED", self.get)
            self.assertEqual(len(self.server.log), 1)

    def test_errors_are_fixed_codes_and_sent_once(self):
        for status in (201, 400, 401, 409, 429, 500, 529):
            self.server.log.clear()
            self.raw(lambda h, s=status: h.send(s, b'{"error": {"message": "secret text"}}'))
            self.denied(f"HTTP_{status}", self.get)
            self.assertEqual(len(self.server.log), 1)

    def test_workspace_encoding_framing_size_and_json(self):
        big = b" " * (dt.MAX_JSON + 1)
        cases = [
            (lambda h: h.send(200, b"{}", [("Content-Encoding", "gzip")]), "ENCODING_REFUSED"),
            (lambda h: h.send(200, b"{}", length=False), "UNFRAMED_BODY"),
            (lambda h: h.send(200, b"", length=dt.MAX_JSON + 1), "BODY_TOO_LARGE"),
            (lambda h: h.send(200, b'{"a": 1', length=50), "TRUNCATED_BODY"),
            (lambda h: (h.send(200, b"zz\r\n", [("Transfer-Encoding", "chunked")], length=False)), "NETWORK"),
            (lambda h: h.send(200, b"%x\r\n" % len(big) + big + b"\r\n0\r\n\r\n", [("Transfer-Encoding", "chunked")],
                              length=False), "BODY_TOO_LARGE")]
        cases += [(lambda h, d=d: h.send(200, d), "BAD_RESPONSE")
                  for d in (b"[]", b"nope", b'{"status": "idle", "status": "idle"}', b'{"a": NaN}', b"\xff", b"[" * 100_000)]
        for fn, code in cases:
            self.raw(fn)
            self.denied(code, self.get)
        self.server.override.clear()
        self.server.workspace = "wrkspc_" + "B" * 20
        self.denied("WRONG_WORKSPACE", self.get)

    def test_a_slow_drip_is_cut_by_the_overall_deadline(self):
        def drip(h):
            h.send(200, b"", length=1000)
            try:
                for _ in range(100):
                    h.wfile.write(b" ")
                    h.wfile.flush()
                    time.sleep(0.05)
            except OSError:
                pass
        self.raw(drip)
        began = time.monotonic()
        self.denied("TIMEOUT", self.get, deadline=0.4)
        self.assertLess(time.monotonic() - began, 3)

        def headers(h):                                               # the drip can be in the headers too
            try:
                for byte in b"HTTP/1.1 200 OK\r\n" + b"x-a: 1\r\n" * 50:
                    h.wfile.write(bytes([byte]))
                    h.wfile.flush()
                    time.sleep(0.02)
            except OSError:
                pass
        self.raw(headers)
        began = time.monotonic()
        self.denied("TIMEOUT", self.get, deadline=0.4)
        self.assertLess(time.monotonic() - began, 3)

    def test_unreachable_and_oversized_requests(self):
        refused = dt.Http(self.cred(), lambda: http.client.HTTPConnection("127.0.0.1", 1, timeout=2), lambda: NOW)
        self.denied("NETWORK", refused.request, "GET", "/v1/files")
        self.denied("REQUEST_TOO_LARGE", self.adapter().http.request, "POST", "/v1/files",
                    body=b"x" * (dt.MAX_REQUEST + 1), content_type="text/plain")
        self.assertEqual(self.server.log, [])

    def test_production_connection_is_one_verified_https_host(self):
        c = dt.https_connection()
        self.assertIsInstance(c, http.client.HTTPSConnection)
        self.assertEqual((c.host, c.port, c.timeout, c._context.check_hostname), (dt.HOST, 443, dt.TIMEOUT_SECONDS, True))

    def test_hostile_ids_never_become_a_request(self):
        a = self.adapter()
        for bad in ("../x", "a/b", "a?b=1", "x\r\ny", "", "a" * 81, None, "https://evil"):
            for fn in (a.get_session, a.list_events, a.list_files, a.cumulative_cents):
                self.denied("BAD_SESSION_ID", fn, bad)
            self.assertIsNone(a.settled_cents(bad))
            self.denied("UNLISTED_FILE", a.download_file, bad, 10)
        self.assertEqual(self.server.log, [])


class Strictness(World):
    def test_credential_needs_shape_expiry_limit_and_workspace(self):
        good = {"expires_at": NOW + 10, "cap_cents": 1, "workspace_id": WS}
        for key in ("", "short", "k" * 40 + "\n", "k " * 20, None):
            self.denied("BAD_CREDENTIAL", dt.Credential, key, **good)
        for change in ({"expires_at": None}, {"expires_at": "never"}, {"cap_cents": None}, {"cap_cents": 0},
                       {"workspace_id": None}, {"workspace_id": "default"}):
            self.denied("UNVERIFIED_CREDENTIAL", dt.Credential, KEY, **{**good, **change})
        self.assertNotIn(KEY, repr(self.cred()))

    def test_expiry_and_cap_are_checked_before_anything_leaves(self):
        self.denied("CREDENTIAL_EXPIRES_TOO_SOON",
                    self.adapter(cred=self.cred(expires_at=NOW + JC.timeout_minutes * 60)).prepare_source, JOB, JC)
        self.denied("OVER_CREDENTIAL_CAP", self.adapter(cred=self.cred(cap_cents=59)).prepare_source, JOB, JC)
        self.denied("WRONG_JOB", self.adapter().prepare_source, "job-8", JC)
        a = self.adapter()
        self.now = NOW + 86_400
        self.denied("CREDENTIAL_EXPIRED", a.get_session, SID)
        self.assertEqual((self.server.log, self.github.paths), ([], []))

    def test_an_unknown_start_outcome_is_never_repeated(self):
        for path in ("/v1/environments", "/v1/agents", "/v1/sessions"):
            self.server.override = {("POST", path): lambda h: h.send(500, b"{}")}
            self.server.log.clear()
            a = self.adapter()
            src = a.prepare_source(JOB, JC)
            self.denied("HTTP_500", a.start, JOB, JC, source=src)
            self.denied("ALREADY_STARTED", a.start, JOB, JC, source=src)
            self.assertEqual(self.server.posts(path), [path])

    def test_open_network_or_extra_tools_stop_before_the_paid_call(self):
        def reply(method, path, key, value):
            def fn(h):
                out = h.server.reply(method, path, "", h.server.log[-1][3])
                if key in ("networking",):
                    out["config"]["networking"].update(value)
                else:
                    out[key] = value
                h.send(200, json.dumps(out).encode())
            self.server.override = {(method, path): fn}
        cases = [("/v1/environments", "networking", v, "ENVIRONMENT_MISMATCH") for v in
                 ({"type": "unrestricted"}, {"allowed_hosts": ["example.com"]}, {"allow_package_managers": True},
                  {"allow_mcp_servers": True})]
        cases += [("/v1/agents", k, v, "AGENT_MISMATCH") for k, v in
                  (("model", {"id": "other"}), ("tools", []), ("mcp_servers", [{"name": "x"}]), ("skills", [{}]),
                   ("multiagent", {"type": "x"}), ("version", "1"))]
        for path, key, value, code in cases:
            reply("POST", path, key, value)
            a = self.adapter()
            src = a.prepare_source(JOB, JC)
            self.denied(code, a.start, JOB, JC, source=src)
        self.assertEqual(self.server.posts("/v1/sessions"), [])

    def test_a_session_that_does_not_match_is_interrupted_once(self):
        for key, value in (("metadata", {}), ("budget", {"max_list_cost": {"amount": "999", "currency": "USD"}}),
                           ("environment_id", "env_2"), ("resources", []), ("agent", {"id": "agent_2"})):
            def fn(h, key=key, value=value):
                out = h.server.reply("POST", "/v1/sessions", "", h.server.log[-1][3])
                h.send(200, json.dumps({**out, key: value}).encode())
            self.server.override = {("POST", "/v1/sessions"): fn}
            self.server.log.clear()
            a = self.adapter()
            self.denied("SESSION_MISMATCH", a.start, JOB, JC, source=a.prepare_source(JOB, JC))
            events = [json.loads(b) for m, p, _, b in self.server.log if p.endswith("/events")]
            self.assertEqual(events, [{"events": [{"type": "user.interrupt"}]}])

    def test_another_jobs_session_is_refused(self):
        a = self.started()
        self.server.session["metadata"] = {**self.server.session["metadata"], "acc_job": "job-8"}
        for fn in (a.get_session, a.list_files, a.cumulative_cents):
            self.denied("WRONG_SESSION", fn, SID)
        self.assertIsNone(a.settled_cents(SID))

    def test_usage_that_is_not_exactly_known_is_not_zero(self):
        a = self.started()
        for bad in (None, "", "-1", "1.5", "007", 20, "1e3"):
            self.server.cost = bad
            self.denied("USAGE_UNREADABLE", a.cumulative_cents, SID)
            self.assertIsNone(a.settled_cents(SID))

    def test_unfinished_turns(self):
        a = self.started()
        for status, why, code in (("running", "end_turn", "NOT_IDLE"), ("rescheduling", "end_turn", "NOT_IDLE"),
                                  ("idle", "budget_reached", "BUDGET_PAUSED"), ("idle", "requires_action", "GUIDANCE_PENDING"),
                                  ("idle", "retries_exhausted", "NOT_IDLE"), ("idle", None, "NOT_IDLE"),
                                  ("odd", "end_turn", "BAD_RESPONSE")):
            self.server.status, self.server.stop_reason = status, why
            self.denied(code, a.cumulative_cents, SID)
        self.server.status = "running"
        self.assertIsNone(a.settled_cents(SID))
        self.server.status = "terminated"
        self.assertEqual((a.cumulative_cents(SID), a.settled_cents(SID)), (21, 21))
        self.denied("REVISE_NOT_SUPPORTED", a.revise, SID, [])
        self.assertEqual(a.revision_blocker(SID), "REVISE_NOT_SUPPORTED")

    def test_artifact_provenance(self):
        a = self.started()
        self.denied("UNLISTED_FILE", a.download_file, "file_0", 100)
        listed = a.list_files(SID)
        self.denied("UNLISTED_FILE", a.download_file, FID, 100)          # the mounted input is not an output
        self.denied("BODY_TOO_LARGE", a.download_file, listed[0]["id"], 3)

        def other(h):
            f = {"id": "file_0", "filename": "candidate.patch", "size_bytes": 1, "downloadable": True,
                 "scope": {"type": "session", "id": "sesn_2"}}
            h.send(200, json.dumps({"data": [f] * 3, "next_page": None}).encode())
        self.server.override = {("GET", "/v1/files"): other}
        self.denied("WRONG_FILE_SCOPE", a.list_files, SID)
        self.server.override = {("GET", "/v1/files"): lambda h: h.send(200, b'{"data": [], "next_page": "page_2"}')}
        self.denied("BAD_RESPONSE", a.list_files, SID)

    def test_hostile_artifacts_are_refused(self):
        bad = patch_text("../../etc/passwd")
        for outputs, code in ((artifacts(bad), "PATH_NOT_ALLOWED"), (artifacts("not a patch\n"), "MALFORMED_PATCH"),
                              ({**artifacts(), "evil.sh": b"x"}, "UNEXPECTED_ARTIFACT"),
                              ({**artifacts(), "candidate.patch": b"x" * 100_001}, "ARTIFACT_TOO_LARGE"),
                              ({**artifacts(), "candidate.patch": b"\x00"}, "BINARY_ARTIFACT")):
            a = self.started()
            self.server.outputs = outputs
            self.denied(code, agent.collect_artifacts, a, JC, POL, SID)

    def test_events_are_paged_and_bounded(self):
        a = self.started()

        def endless(h):
            h.send(200, b'{"data": [{}], "next_page": "page_x"}')
        self.server.override = {("GET", f"/v1/sessions/{SID}/events"): endless}
        self.server.log.clear()
        self.denied("TOO_MANY_EVENTS", a.list_events, SID)
        self.assertEqual(len(self.server.log), dt.MAX_EVENT_PAGES)


class WithRunner(World):
    """The adapter under the unchanged runner and store."""

    def run_job(self, gate_for_test=eh.permitting):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        s = store.Store(Path(d.name) / "acc.db", LIMITS)
        self.addCleanup(s.close)
        a = self.adapter()
        clock = Clock()
        remote, checks = FakeRemote(), FakeChecks(APP)
        with gate_for_test():
            r = runner.Runner(s, store.DurableLedger(s), clock, POL, owner="p", dev=a, api=a, sandbox=TreeSandbox(),
                              reviewer=SeqReviewer("APPROVE"), remote=remote, checks=checks, gate_app=APP, poster=Poster())
        return r.start(JC, JOB, "k-1"), s, remote

    def test_through_an_open_test_gate_the_whole_job_completes(self):
        got, s, remote = self.run_job()
        self.assertEqual(got["outcome"], "DONE", got)
        self.assertEqual(remote.count("open_pr"), 1)
        self.assertEqual(self.server.posts("/v1/sessions"), ["/v1/sessions"])
        self.assertEqual(s.spend(JOB)["by_provider"]["anthropic"], 60)    # the whole cap stays counted, not the 21 reported

    def test_a_failed_create_stays_counted_and_halts(self):
        self.server.override = {("POST", "/v1/sessions"): lambda h: h.send(500, b"{}")}
        got, s, _ = self.run_job()
        self.assertEqual((got["outcome"], got["code"]), ("NEEDS_HUMAN", "DEVELOP_AMBIGUOUS"), got)
        self.assertEqual(s.spend(JOB)["by_provider"]["anthropic"], 80)
        self.assertEqual(len(self.server.posts("/v1/sessions")), 1)

    def test_the_production_gate_denies_the_paid_start_but_not_the_source_upload(self):
        """Characterises the runner: `prepare_source` is not behind its effect gate. Must be closed before any wiring."""
        got, s, remote = self.run_job(contextlib.nullcontext)
        self.assertEqual((got["outcome"], got["code"]), ("PAUSED", "LIVE_DISABLED"), got)
        self.assertEqual(self.server.posts(), ["/v1/files"])
        self.assertEqual((s.spend(JOB)["by_provider"].get("anthropic", 0), remote.count("open_pr")), (0, 0))


class Static(unittest.TestCase):
    def test_nothing_imports_it_and_it_reads_no_secret_source(self):
        for p in ROOT.rglob("*.py"):
            if p.name not in ("devtransport.py", "test_devtransport.py"):
                self.assertNotIn("devtransport", p.read_text(encoding="utf-8"), p)
        tree = ast.parse((ROOT / "acc" / "devtransport.py").read_text(encoding="utf-8"))
        names = {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        self.assertFalse(names & {"os", "subprocess", "logging", "pathlib", "anthropic"})
        calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        self.assertFalse(calls & {"open", "print", "eval", "exec"})


if __name__ == "__main__":
    unittest.main()
