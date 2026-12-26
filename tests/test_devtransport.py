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
from integration import config, http as http_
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


PARENT, HEAD = "c" * 40, "d" * 40
MANIFEST_PATH = f"acc/manifests/{JOB}.json"


class FakeGitHub:
    """The reader port of integration.http over an in-memory history whose tree and blob ids are computed like git's: the
    base is a merge of HEAD into PARENT, HEAD added only the job's manifest, and the gate app's check on HEAD passed.
    `approve` writes the manifest; tests then change `tree`, `blobs`, `checks` or `commits` to make something disagree."""

    def __init__(self, files=None, head=None):
        self.files = dict(files or SOURCE)
        self.head, self.truncated, self.blobs, self.paths = head or JC.base_sha, False, {}, []
        self.entries = {p: (m, dt._git_id(b"blob", d)) for p, (m, d) in self.files.items()}
        self.tree = [{"path": p, "mode": m, "type": "blob", "sha": s, "size": len(self.files[p][1])}
                     for p, (m, s) in self.entries.items()]
        self.parent_tree = list(self.tree)
        self.parents, self.head_tree, self.manifest_bytes = [PARENT, HEAD], None, None
        self.checks = [{"id": 5, "name": "acc/gate", "app": {"id": dt.GATE_APP_ID}, "status": "completed",
                        "conclusion": "success", "head_sha": HEAD}]
        self.check_total, self.manifests = None, set()

    def approve(self, doc):
        data = doc if type(doc) is bytes else json.dumps(doc, sort_keys=True).encode()
        self.tree = [r for r in self.tree if r["path"] != MANIFEST_PATH]
        self.manifest_bytes, sha = data, dt._git_id(b"blob", data)
        self.manifests.add(sha)
        self.tree = self.tree + [{"path": MANIFEST_PATH, "mode": "100644", "type": "blob", "sha": sha, "size": len(data)}]
        self.tree_sha = dt._tree_id({**self.entries, MANIFEST_PATH: ("100644", sha)})
        self.parent_sha = dt._tree_id(self.entries)

    def json(self, path):
        self.paths.append(path)
        tail = path.split(f"/repos/{REPO}/", 1)[1]
        if tail == "git/ref/heads/main":
            return {"object": {"sha": self.head}}
        if tail.startswith("git/commits/"):
            sha = tail.rsplit("/", 1)[1]
            tree = {PARENT: self.parent_sha, HEAD: self.head_tree or self.tree_sha}.get(sha, self.tree_sha)
            return {"sha": sha, "tree": {"sha": tree}, "parents": [{"sha": p} for p in self.parents]}
        if tail.startswith("commits/"):
            return {"total_count": len(self.checks) if self.check_total is None else self.check_total,
                    "check_runs": self.checks}
        if tail.startswith("git/trees/"):
            rows = self.parent_tree if self.parent_sha in tail else self.tree
            return {"truncated": self.truncated, "tree": rows + [{"path": "fixture", "type": "tree", "mode": "040000",
                                                                 "sha": "0" * 40}]}
        sha = tail.rsplit("/", 1)[1]
        data = self.blobs.get(sha)
        if data is None and sha == dt._git_id(b"blob", self.manifest_bytes):
            data = self.manifest_bytes
        if data is None:
            data = next(d for p, (m, d) in self.files.items() if self.entries[p][1] == sha)
        return {"encoding": "base64", "content": base64.encodebytes(data).decode()}

    def source_reads(self):
        """Blobs fetched other than the manifest itself."""
        return [p for p in self.paths if "/git/blobs/" in p and p.rsplit("/", 1)[1] not in self.manifests]


class Provider(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.log, self.override, self.workspace, self.status, self.cost = [], {}, WS, "idle", "20"
        self.stop_reason, self.session, self.outputs, self.lag, self.upload = "end_turn", None, artifacts(), 0, b""
        self.environment, self.agent, self.ran = None, None, False

    def posts(self, path=None):
        return [p for m, p, _, _ in self.log if m == "POST" and (path is None or p == path)]

    def reply(self, method, path, query, body):
        if method == "POST" and path == "/v1/files":
            self.upload = body.split(b"application/x-tar\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]
            return {"id": FID, "size_bytes": len(self.upload), "filename": "source.tar"}
        if path == f"/v1/files/{FID}":
            return {"id": FID, "size_bytes": len(self.upload), "filename": "source.tar"}
        if method == "POST" and path == "/v1/environments":
            self.environment = {"id": "env_1", "config": json.loads(body)["config"]}
            return self.environment
        if path == "/v1/environments/env_1":
            return self.environment
        if method == "POST" and path == "/v1/agents":
            a = json.loads(body)
            self.agent = {**a, "id": "agent_1", "version": 1, "model": {"id": a["model"]}, "mcp_servers": [], "skills": [],
                          "multiagent": None}
            return self.agent
        if path == "/v1/agents/agent_1":
            return self.agent
        if method == "POST" and path == "/v1/sessions":
            s = json.loads(body)
            self.session = {"id": SID, "environment_id": s["environment_id"], "agent": self.agent, "budget": s["budget"],
                            "metadata": s["metadata"], "vault_ids": [],
                            "resources": [{"type": "file", "file_id": r["file_id"], "mount_path": r["mount_path"]}
                                          for r in s["resources"]]}
            return self.current()
        if path == f"/v1/sessions/{SID}":
            return self.current()
        if path == f"/v1/sessions/{SID}/events":
            if method == "POST":
                self.ran = self.ran or b"user.message" in body
                return {"data": []}
            why = {"type": self.stop_reason} if self.stop_reason else None
            return {"data": [{"type": "session.status_idle", "processed_at": "2026-12-26T00:00:00Z", "stop_reason": why}],
                    "next_page": None}
        if path == "/v1/files" and "scope_id" not in query:
            return {"data": [], "next_page": None}
        if path.startswith("/v1/files/file_") and not path.endswith("/content"):
            name, data = sorted(self.outputs.items())[int(path.rsplit("_", 1)[1])]
            return {"id": path.rsplit("/", 1)[1], "filename": name, "size_bytes": len(data),
                    "scope": {"type": "session", "id": SID}}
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
        cost = self.cost if self.ran else "0"
        usage = {} if cost is None else {"list_cost": {"amount": cost, "currency": "USD"}}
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
        if self.headers.get("anthropic-workspace-id") != s.workspace:     # as documented: a wrong workspace does nothing
            return self.send(400, b"{}")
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


def manifest(github, job=JC, paths=None, **over):
    """The approval file: one job, contract, workspace and lease epoch, exact blobs and listed sizes."""
    rows = {r["path"]: r for r in github.tree if "sha" in r}
    return {"schema": dt.MANIFEST_SCHEMA, "job": JOB, "repository": REPO, "workspace": WS, "epoch": 1,
            "contract": dt.contract_digest(job),
            "files": {p: {"blob": github.entries[p][1], "size": rows.get(p, {}).get("size", 1)}
                      for p in (paths or github.files)}, **over}


def store_journal(s, clock, holder):
    """The journal a runner's admission can check: the runner's own store."""
    return dt.StoreJournal(s, clock, lambda: holder[0]._lease if holder else None)


class World(unittest.TestCase):
    def setUp(self):
        self.server = Provider()
        self.addCleanup(self.server.server_close)
        t = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)
        t.start()
        self.addCleanup(self.server.shutdown)
        self.now, self.waits, self.github = NOW, [], FakeGitHub()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir, self.journals = Path(d.name), 0

    def connect(self):
        """Each connection is numbered; `wrote[n]` is the request written on it, and `while_connecting` = (n, hook) runs the
        hook after connection n is up and before anything is written on it."""
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        up, send = conn.connect, conn.request
        self.connections = number = getattr(self, "connections", 0) + 1

        def connect():
            up()
            n, hook = getattr(self, "while_connecting", (0, None))
            if n == number:
                hook()

        def request(method, path, **kw):
            self.__dict__.setdefault("wrote", {})[number] = (method, path.partition("?")[0])
            return send(method, path, **kw)
        conn.connect, conn.request = connect, request
        return conn

    def cred(self, **kw):
        args = {"expires_at": NOW + 86_400, "cap_cents": 100, "workspace_id": WS, **kw}
        return dt.Credential(KEY, **args)

    def journal(self):
        self.journals += 1
        self.path = self.dir / f"j{self.journals}.db"
        return dt.Journal.initialise(self.path)

    def admit(self, job=JC, approved=None, workspace=WS):
        if approved is not None or self.github.manifest_bytes is None:
            self.github.approve(approved if approved is not None else manifest(self.github, job))
        return dt.authenticate(self.github, job, JOB, workspace)

    def adapter(self, job=JC, cred=None, cap=60, deadline=5, journal=None, approved=None, may_send=lambda send=None: None,
                admitted=None):
        h = dt.Http(cred or self.cred(), self.connect, lambda: self.now, deadline_seconds=deadline)
        return dt.DeveloperAdapter(h, self.github, job, JOB, lambda: self.now, journal=journal or self.journal(),
                                   admitted=admitted or self.admit(job, approved, (cred or self.cred()).workspace_id),
                                   session_cap_cents=cap,
                                   waiter=self.waits.append, may_send=may_send)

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
        calls = [(m, p) for m, p, _, _ in self.server.log]
        self.assertEqual(calls, [
            ("GET", "/v1/files"), ("POST", "/v1/files"),                                     # preflight, upload
            ("GET", "/v1/files"), ("GET", f"/v1/files/{FID}"),
            ("POST", "/v1/environments"), ("GET", "/v1/environments/env_1"),
            ("POST", "/v1/agents"), ("GET", "/v1/agents/agent_1"),
            ("POST", "/v1/sessions"), ("GET", f"/v1/sessions/{SID}"),
            ("POST", f"/v1/sessions/{SID}/events")])                                         # the only paid step, last
        for method, path, headers, _ in self.server.log:
            self.assertEqual((headers["Authorization"], headers["anthropic-version"], headers["anthropic-workspace-id"]),
                             ("Bearer " + KEY, dt.VERSION, WS))
            self.assertEqual(headers.get("anthropic-beta"), None if path.startswith("/v1/files") else dt.AGENTS_BETA)
        env, sent, message = (json.loads(self.server.log[i][3]) for i in (4, 8, 10))
        self.assertEqual(env["config"]["networking"], {"type": "limited", "allowed_hosts": [],
                                                       "allow_package_managers": False, "allow_mcp_servers": False})
        self.assertNotIn("initial_events", sent)
        self.assertEqual([e["type"] for e in message["events"]], ["user.message"])
        self.assertEqual(sent["budget"]["max_list_cost"], {"amount": "60", "currency": "USD"})
        self.assertEqual(sent["metadata"], {"acc_job": JOB, "acc_repo": REPO, "acc_base": JC.base_sha,
                                            "acc_contract": JC.sha256()})
        self.assertNotIn(KEY.encode(), b"".join(b for *_, b in self.server.log) + self.path.read_bytes())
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
            self.assertEqual(git("write-tree"), dt._tree_id(FakeGitHub(files).entries))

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

        def lied(g):
            g.tree[0] = {**g.tree[0], "size": 1}

        def field(g):
            del g.tree[0]["sha"]
        cases = [(moved, "SOURCE_BASE_MISMATCH"), (truncated, "SOURCE_TOO_LARGE"), (missing, "SOURCE_TREE_MISMATCH"),
                 (link, "SOURCE_SPECIAL_FILE"), (submodule, "SOURCE_SPECIAL_FILE"), (blob, "SOURCE_BLOB_MISMATCH"),
                 (lied, "SOURCE_SIZE_MISMATCH"), (field, "SOURCE_READ_FAILED")]
        cases += [(path(p), "SOURCE_BAD_PATH") for p in ("../x", "/etc/passwd", "a/../b", ".git/config", "a//b", "a b", "a\\b")]
        for change, code in cases:
            self.github = FakeGitHub()
            self.github.approve(manifest(self.github))
            change(self.github)

            def go():
                self.adapter().prepare_source(JOB, JC)
            self.denied(code, go)
        self.assertEqual(self.server.log, [])


class Disclosure(World):
    def refused(self, code, files, approved=None):
        self.github = FakeGitHub(files)
        with self.assertRaises(AdapterDenied) as c:
            self.adapter(approved=approved and approved(self.github)).prepare_source(JOB, JC)
        self.assertEqual(c.exception.args, (code,))                          # a code only: no path, no content
        self.assertEqual(self.server.log, [])                                # nothing left this process

    def test_understated_sizes_cannot_pass_the_byte_limits(self):
        big = {f"{n}.txt": ("100644", (b"x" * 99 + b"\n") * 16_000) for n in "ab"}             # 1.6 MB each
        self.github = FakeGitHub(big)
        for row in self.github.tree:
            row["size"] = 1
        self.denied("SOURCE_TOO_LARGE", self.adapter().prepare_source, JOB, JC)
        over = {"a.txt": ("100644", (b"x" * 99 + b"\n") * 2_001)}                              # just over per file
        self.refused("SOURCE_TOO_LARGE", over)
        many = {f"f{i}.txt": ("100644", (b"%d\n" % i) + (b"x" * 99 + b"\n") * 1_900) for i in range(6)}
        self.refused("SOURCE_TOO_LARGE", many)                                                  # together over 1 MB
        self.assertEqual(self.server.log, [])

    def test_secret_shaped_and_opaque_content_is_refused(self):
        shaped = [b"sk-an" + b"t-" + b"a" * 30, b"gh" + b"p_" + b"a" * 36, b"-----BEGIN RSA PRIVATE" + b" KEY-----",
                  b"password" + b" = hunter2hunter2"]
        for i, value in enumerate(shaped):
            self.refused("SECRET_IN_SOURCE", {"a.py": ("100644", b"x = 1\n" + value + b"\n")})
        for data in (b"\x00\x01", b"\xff\xfe", b"y" * (dt.MAX_LINE + 1)):
            self.refused("OPAQUE_SOURCE", {"a.py": ("100644", data)})

    def test_sensitive_and_opaque_paths_are_refused_even_when_approved(self):
        for path in (".env", "a/.npmrc", ".github/workflows/x.yml", "conf/secrets.json", "key.pem", "id_rsa",
                     "api_token.txt", "dist/app.zip", "data.sqlite", "x/credentials"):
            self.refused("SENSITIVE_PATH", {path: ("100644", b"a\n"), "ok.py": ("100644", b"a\n")})

    def test_only_the_approved_files_leave(self):
        files = {**SOURCE, "other/notes.txt": ("100644", b"not for the agent\n"), ".env": ("100644", b"A=1\n")}
        self.github = FakeGitHub(files)
        a = self.adapter(approved=manifest(self.github, paths=["fixture/a.py"]))
        self.assertEqual(a.prepare_source(JOB, JC)["files"], 1)
        with tarfile.open(fileobj=io.BytesIO(self.server.upload)) as tar:
            self.assertEqual(tar.getnames(), ["fixture/a.py"])
        self.assertNotIn(self.github.entries[".env"][1], "".join(self.github.paths))             # never even fetched

    def test_the_manifest_must_fit_this_job_and_tree(self):
        good = manifest(self.github)
        one = good["files"]["README.md"]
        cases = [({"contract": "0" * 64}, "BAD_MANIFEST_BINDING"), ({"job": "job-8"}, "BAD_MANIFEST_BINDING"),
                 ({"repository": "other/repo"}, "BAD_MANIFEST_BINDING"), ({"epoch": 0}, "BAD_MANIFEST_BINDING"),
                 ({"epoch": True}, "BAD_MANIFEST_BINDING"), ({"workspace": "wrkspc_" + "B" * 20}, "BAD_MANIFEST_BINDING"),
                 ({"extra": 1}, "BAD_MANIFEST_BINDING"), ({"schema": "acc.source.v2"}, "BAD_MANIFEST_BINDING"),
                 ({"files": {}}, "BAD_SOURCE_MANIFEST"), ({"files": None}, "BAD_SOURCE_MANIFEST"),
                 ({"files": {"README.md": one["blob"]}}, "BAD_SOURCE_MANIFEST"),
                 ({"files": {"README.md": {**one, "more": 1}}}, "BAD_SOURCE_MANIFEST"),
                 ({"files": {"a b": one}}, "BAD_SOURCE_MANIFEST"), ({"files": {"../x": one}}, "SENSITIVE_PATH"), ({"files": {MANIFEST_PATH: one}}, "BAD_SOURCE_MANIFEST"),
                 ({"files": {"README.md": {**one, "blob": "0" * 40}}}, "MANIFEST_MISMATCH"),
                 ({"files": {"absent.py": one}}, "MANIFEST_MISMATCH"),
                 ({"files": {"README.md": {**one, "size": one["size"] + 1}}}, "SOURCE_SIZE_MISMATCH")]
        for change, code in cases:
            self.denied(code, self.admit, approved={**good, **change})
        raw = json.dumps(good).encode()
        for data in (raw.replace(b'"epoch": 1', b'"epoch": 2, "epoch": 1'), b"[]", b"not json", raw + b" " * 20_000):
            with self.assertRaises(AdapterDenied):
                self.admit(approved=data)
        self.assertEqual((self.server.log, self.github.source_reads()), ([], []))

    def test_only_the_gate_approved_commit_of_exactly_that_file_is_an_approval(self):
        def check(**over):
            return lambda g: g.checks.__setitem__(0, {**g.checks[0], **over})

        def also(**over):
            return lambda g: g.checks.append({**g.checks[0], "id": 6, **over})

        def extra_file(g):
            g.parent_tree = g.parent_tree[1:]
            g.parent_sha = dt._tree_id({p: v for p, v in g.entries.items() if p != g.tree[0]["path"]})

        def already_there(g):
            g.parent_tree, g.parent_sha = g.tree, g.tree_sha

        def forged(g):
            g.manifest_bytes, kept = g.manifest_bytes.replace(b'"epoch": 1', b'"epoch": 2'), g.manifest_bytes
            g.blobs[dt._git_id(b"blob", kept)] = g.manifest_bytes
            g.manifest_bytes = kept

        def no_manifest(g):
            g.tree = [r for r in g.tree if r["path"] != MANIFEST_PATH]
            g.tree_sha = dt._tree_id(g.entries)
        cases = [(lambda g: setattr(g, "head", "f" * 40), "SOURCE_BASE_MISMATCH"),
                 (lambda g: setattr(g, "parents", [PARENT]), "UNAPPROVED_BASE"),
                 (lambda g: setattr(g, "parents", [PARENT, HEAD, HEAD]), "UNAPPROVED_BASE"),
                 (lambda g: setattr(g, "head_tree", "e" * 40), "UNAPPROVED_BASE"),
                 (lambda g: g.checks.clear(), "GATE_NOT_PASSED"), (check(app={"id": 1144995}), "GATE_NOT_PASSED"),
                 (check(app={"id": 1236702}), "GATE_NOT_PASSED"), (check(name="acc/other"), "GATE_NOT_PASSED"),
                 (check(conclusion="failure"), "GATE_NOT_PASSED"), (check(conclusion="neutral"), "GATE_NOT_PASSED"),
                 (check(status="in_progress", conclusion=None), "GATE_NOT_PASSED"),
                 (check(head_sha=PARENT), "GATE_NOT_PASSED"), (also(conclusion="failure"), "GATE_NOT_PASSED"),
                 (lambda g: setattr(g, "check_total", 2), "GATE_UNKNOWN"),
                 (lambda g: g.checks.__setitem__(0, {"name": "acc/gate"}), "SOURCE_READ_FAILED"),
                 (extra_file, "APPROVAL_NOT_SPECIFIC"), (already_there, "APPROVAL_NOT_SPECIFIC"),
                 (forged, "SOURCE_BLOB_MISMATCH"), (no_manifest, "NO_MANIFEST")]
        for change, code in cases:
            self.github = FakeGitHub()
            self.github.approve(manifest(self.github))
            change(self.github)
            self.denied(code, self.admit)
            self.assertEqual(self.github.source_reads(), [], code)
        self.assertEqual(self.server.log, [])

    def test_every_check_run_is_asked_for_not_only_the_latest(self):
        self.admit()
        self.assertEqual([p for p in self.github.paths if "/check-runs" in p],
                         [f"/repos/{REPO}/commits/{HEAD}/check-runs?filter=all&per_page=100"])
        self.assertTrue(http_.ALLOWED.fullmatch(f"/repos/{config.REPO}/commits/{HEAD}/check-runs?filter=all&per_page=100"))

    def test_the_adapter_takes_only_an_admission_for_this_job_and_workspace(self):
        good = self.admit()
        for bad in (manifest(self.github), good.manifest(JC), None, dt.replace(good, job_id="job-8"),
                    dt.replace(good, contract="0" * 64), dt.replace(good, workspace="wrkspc_" + "B" * 20)):
            with self.assertRaises(AdapterDenied):
                dt.DeveloperAdapter(dt.Http(self.cred(), self.connect, lambda: NOW), self.github, JC, JOB, lambda: NOW,
                                    journal=self.journal(), admitted=bad, session_cap_cents=60, waiter=self.waits.append,
                                    may_send=lambda send=None: None)

    def test_an_approval_that_no_longer_holds_sends_nothing_and_reads_no_source(self):
        def moved(g):
            g.head = "f" * 40

        def another_check(g):
            g.checks.append({**g.checks[0], "id": 9})

        def withdrawn(g):
            g.checks[0] = {**g.checks[0], "conclusion": "failure"}
        for change, code in ((moved, "SOURCE_BASE_MISMATCH"), (another_check, "STALE_MANIFEST"),
                             (withdrawn, "GATE_NOT_PASSED")):
            self.github = FakeGitHub()
            a = self.adapter()
            change(self.github)
            self.denied(code, a.prepare_source, JOB, JC)
            self.assertEqual((self.server.log, self.github.source_reads()), ([], []), code)
            self.github = FakeGitHub()                                  # and between the upload and the start
            a = self.adapter()
            src = a.prepare_source(JOB, JC)
            self.server.log.clear()
            change(self.github)
            self.denied(code, a.start, JOB, JC, source=src)
            self.assertEqual(self.server.log, [], code)


class Receipts(World):
    def test_start_takes_only_the_recorded_upload(self):
        a = self.adapter()
        src = a.prepare_source(JOB, JC)
        self.server.log.clear()
        bad = [None, {}, {**src, "file_id": "foreign_file"}, {**src, "archive_sha256": "0" * 64},
               {**src, "probe_sha256": "0" * 64}, {**src, "base_sha": "0" * 40}, {**src, "files": True}, {**src, "x": 1}]
        for source in bad:
            self.denied("SOURCE_RECEIPT_MISMATCH", a.start, JOB, JC, source=source)
        self.denied("SOURCE_RECEIPT_MISMATCH", self.adapter().start, JOB, JC, source=src)     # never uploaded here
        self.assertEqual(self.server.log, [])

    def test_a_restart_reuses_receipts_and_repeats_nothing(self):
        j = self.journal()
        src = self.adapter(journal=j).prepare_source(JOB, JC)
        path = self.path
        b = self.adapter(journal=dt.Journal(path))
        self.server.log.clear()
        self.assertEqual(b.prepare_source(JOB, JC), src)
        self.assertEqual(self.server.log, [])
        b.start(JOB, JC, source=src)
        c = self.adapter(journal=dt.Journal(path))
        self.server.log.clear()
        self.denied("ALREADY_STARTED", c.start, JOB, JC, source=src)
        self.assertEqual(self.server.log, [])
        self.assertEqual(c.cumulative_cents(SID), 21)                  # the recorded session is still this job's

    def test_receipts_do_not_carry_over_to_another_workspace_or_manifest(self):
        j = self.journal()
        src = self.adapter(journal=j).prepare_source(JOB, JC)
        self.server.log.clear()
        b = "wrkspc_" + "B" * 20
        other = self.adapter(journal=j, cred=self.cred(workspace_id=b), approved=manifest(self.github, workspace=b))
        self.denied("RECEIPT_MISMATCH", other.start, JOB, JC, source=src)
        fewer = self.adapter(journal=j, approved=manifest(self.github, paths=["README.md"]))
        self.denied("RECEIPT_MISMATCH", fewer.start, JOB, JC, source=src)
        self.assertEqual(self.server.log, [])

    def test_an_unknown_upload_or_create_is_never_sent_again(self):
        for path in ("/v1/files", "/v1/environments", "/v1/agents", "/v1/sessions", f"/v1/sessions/{SID}/events"):
            j = self.journal()
            where, self.server.override = self.path, {("POST", path): lambda h: h.send(500, b"{}")}
            self.server.ran, self.server.log[:] = False, []
            a = self.adapter(journal=j)
            if path == "/v1/files":
                self.denied("HTTP_500", a.prepare_source, JOB, JC)
                self.server.override = {}
                self.denied("UNRESOLVED_SOURCE", self.adapter(journal=dt.Journal(where)).prepare_source, JOB, JC)
            else:
                src = a.prepare_source(JOB, JC)
                self.denied("HTTP_500", a.start, JOB, JC, source=src)
                self.server.override = {}
                self.denied("ALREADY_STARTED", self.adapter(journal=dt.Journal(where)).start, JOB, JC, source=src)
            self.assertEqual(self.server.posts(path), [path])

    def test_a_missing_or_damaged_journal_stops_everything(self):
        self.denied("JOURNAL_UNAVAILABLE", dt.Journal, self.dir / "absent.db")
        self.assertFalse((self.dir / "absent.db").exists())
        (self.dir / "bad.db").write_bytes(b"not a database" * 100)
        self.denied("JOURNAL_UNAVAILABLE", dt.Journal, self.dir / "bad.db")
        j = self.journal()
        self.denied("JOURNAL_UNAVAILABLE", dt.Journal.initialise, self.path)     # never replaces one
        j.put(JOB, "x", {})
        self.denied("ALREADY_RECORDED", j.put, JOB, "x", {})


class Confinement(World):
    def test_an_unrecorded_session_is_never_named_in_any_request(self):
        a = self.started()
        fresh = self.adapter()                                                   # no receipt for any session
        for who, sid, stop in ((a, "sesn_other", "FOREIGN_SESSION"), (fresh, SID, "SESSION_UNKNOWN")):
            self.server.log.clear()
            for fn in (who.get_session, who.list_events, who.list_files, who.cumulative_cents):
                self.denied("FOREIGN_SESSION", fn, sid)
            self.denied(stop, who.interrupt, sid)                 # not even a description of it is asked for
            self.denied(stop, who.send_events, sid, [{"type": "user.interrupt"}])
            self.assertIsNone(who.settled_cents(sid))
            self.assertEqual(self.server.log, [])

    def test_a_recorded_session_now_described_as_another_jobs_gets_no_events_read_or_sent(self):
        a = self.started()
        a.list_files(SID)
        self.server.session["metadata"] = {**self.server.session["metadata"], "acc_job": "job-8"}
        self.server.log.clear()
        for fn in (a.get_session, a.list_events, a.list_files, a.cumulative_cents, a.interrupt):
            self.denied("WRONG_SESSION", fn, SID)
        self.denied("WRONG_SESSION", a.download_file, "file_0", 100)
        self.assertIsNone(a.settled_cents(SID))
        self.assertEqual({(m, p) for m, p, _, _ in self.server.log}, {("GET", f"/v1/sessions/{SID}")})

    def test_only_one_interrupt_can_be_sent(self):
        a = self.started()
        self.server.log.clear()
        message = {"type": "user.message", "content": [{"type": "text", "text": "more"}]}
        stop = {"type": "user.interrupt"}
        for events in ([message], [stop, message], [message, stop], [stop, stop], [], [{**stop, "x": 1}],
                       [{"type": "user.custom_tool_result", "custom_tool_use_id": "t", "content": message["content"]}],
                       [{"type": "user.tool_confirmation", "tool_use_id": "t", "result": "deny"}]):
            self.denied("SEND_NOT_SUPPORTED", a.send_events, SID, events)
        self.assertEqual(self.server.log, [])
        a.interrupt(SID)
        self.assertEqual([json.loads(b) for m, _, _, b in self.server.log if m == "POST"], [{"events": [stop]}])


class SendChecks(World):
    """`may_send` is asked immediately before every change at the provider."""

    def test_a_refusal_at_any_step_sends_that_step_and_nothing_after_it(self):
        steps = ["/v1/files", "/v1/environments", "/v1/agents", "/v1/sessions", f"/v1/sessions/{SID}/events"]
        for n, stopped in enumerate(steps):
            def check(send, n=n, asked=[0]):
                asked[0] += 1
                return "JOB_CANCELLED" if asked[0] > n else None
            check.__defaults__ = (n, [0])
            self.server.log.clear()
            self.server.ran = False
            j = self.journal()
            a, path = self.adapter(journal=j, may_send=check), self.path

            def drive(a):
                a.start(JOB, JC, source=a.prepare_source(JOB, JC))
            self.denied("SEND_DENIED", drive, a)
            self.assertEqual(self.server.posts(), steps[:n], stopped)
            self.server.log.clear()                                         # and it is not tried again, even when allowed
            again = self.adapter(journal=dt.Journal(path))
            self.denied("UNRESOLVED_SOURCE" if n == 0 else "ALREADY_STARTED", drive, again)
            self.assertEqual(self.server.posts(), [])

    def test_a_check_that_fails_refuses_and_an_interrupt_does_not_ask(self):
        def broken():
            raise OSError("store gone")
        for check in (broken, lambda: False, lambda: "X"):
            self.denied("SEND_DENIED", self.adapter(may_send=check).prepare_source, JOB, JC)
        self.assertEqual(self.server.posts(), [])
        j = self.journal()
        a = self.adapter(journal=j)
        a.start(JOB, JC, source=a.prepare_source(JOB, JC))
        a.may_send = broken
        a.interrupt(SID)                                                    # a stop action is never blocked by a stop
        self.assertEqual(json.loads(self.server.log[-1][3]), {"events": [{"type": "user.interrupt"}]})
        self.denied("NO_SEND_CHECK", self.adapter, may_send=None)

    def under_runner(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        s = store.Store(Path(d.name) / "acc.db", LIMITS)
        self.addCleanup(s.close)
        holder, clock = [], Clock()
        a = self.adapter(may_send=lambda send=None: holder[0].may_send(send), journal=store_journal(s, clock, holder))
        with eh.permitting():
            holder.append(runner.Runner(s, store.DurableLedger(s), clock, POL, owner="p", dev=a, api=a, sandbox=TreeSandbox(),
                                        reviewer=SeqReviewer("APPROVE"), remote=FakeRemote(), checks=FakeChecks(APP),
                                        gate_app=APP, poster=Poster()))
        return holder[0], s, clock

    def reset(self):
        self.server.log.clear()
        self.server.ran, self.connections, self.wrote, self.while_connecting = False, 0, {}, (0, None)

    def test_a_cancel_or_expiry_while_connecting_writes_no_request(self):
        self.reset()
        self.assertEqual(self.under_runner()[0].start(JC, JOB, "k-1")["outcome"], "DONE")
        writes = {path: n for n, (method, path) in self.wrote.items() if method == "POST"}
        self.assertEqual(len(writes), 5)                                  # upload, environment, agent, session, message
        for path, number in sorted(writes.items(), key=lambda w: w[1]):
            for name in ("cancel", "expiry"):
                self.reset()
                r, s, clock = self.under_runner()

                def later(name=name, s=s, clock=clock):
                    if name == "cancel":
                        s.cancel(JOB)
                    else:
                        clock.t += store.LEASE_SECONDS + 1
                self.while_connecting = (number, later)
                got = r.start(JC, JOB, "k-1")
                self.assertNotEqual(got["outcome"], "DONE", (path, name))
                self.assertGreaterEqual(self.connections, number)
                self.assertEqual([p for p in self.server.posts()], [p for p, n in sorted(writes.items(), key=lambda w: w[1])
                                                                    if n < number], (path, name, got))
                # a refused free upload frees the unsent paid turn; anything later, or an expired lease, stays counted
                freed = path == "/v1/files" and name == "cancel"
                self.assertEqual(s.spend(JOB)["by_provider"].get("anthropic", 0), 0 if freed else 80, (path, name))

    def test_every_write_needs_a_last_check(self):
        h = dt.Http(self.cred(), self.connect, lambda: self.now, 5)
        self.denied("NO_SEND_CHECK", h.request, "POST", "/v1/agents", body=b"{}", content_type="application/json")
        self.assertEqual((self.server.log, getattr(self, "connections", 0)), ([], 0))

    def test_a_cancel_in_the_middle_of_a_start_reaches_the_runner_as_unresolved(self):
        holder, clock = [], Clock()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        s = store.Store(Path(d.name) / "acc.db", LIMITS)
        self.addCleanup(s.close)
        a = self.adapter(may_send=lambda send=None: holder[0].may_send(send), journal=store_journal(s, clock, holder))
        with eh.permitting():
            holder.append(runner.Runner(s, store.DurableLedger(s), clock, POL, owner="p", dev=a, api=a, sandbox=TreeSandbox(),
                                        reviewer=SeqReviewer("APPROVE"), remote=FakeRemote(), checks=FakeChecks(APP),
                                        gate_app=APP, poster=Poster()))

        def cancel_then_answer(h):
            out = h.server.reply("POST", "/v1/environments", "", h.server.log[-1][3])
            other = store.Store(Path(d.name) / "acc.db", LIMITS)         # this is the server's thread
            other.cancel(JOB)
            other.close()
            h.send(200, json.dumps(out).encode())
        self.server.override = {("POST", "/v1/environments"): cancel_then_answer}
        got = holder[0].start(JC, JOB, "k-1")
        self.assertEqual((got["outcome"], got["code"]), ("NEEDS_HUMAN", "DEVELOP_AMBIGUOUS"), got)
        self.assertEqual(self.server.posts(), ["/v1/files", "/v1/environments"])


class Bounds(World):
    def raw(self, fn, path=f"/v1/sessions/{SID}", method="GET"):
        self.server.override[(method, path)] = fn

    def get(self, deadline=5):
        return dt.Http(self.cred(), self.connect, lambda: self.now, deadline).json("GET", f"/v1/sessions/{SID}")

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
        for echo in ([("anthropic-workspace-id", "wrkspc_" + "B" * 20)], []):     # wrong echo, then none
            def reply(h, echo=echo):
                h.send_response(200)
                for k, v in echo + [("Content-Length", "2"), ("Connection", "close")]:
                    h.send_header(k, v)
                h.end_headers()
                h.wfile.write(b"{}")
            self.raw(reply)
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
                    body=b"x" * (dt.MAX_REQUEST + 1), content_type="text/plain", admit=lambda: None)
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
        self.assertEqual((self.server.log, self.github.source_reads()), ([], []))
        self.now = NOW + 86_400
        self.denied("CREDENTIAL_EXPIRES_TOO_SOON", a.prepare_source, JOB, JC)
        self.denied("CREDENTIAL_EXPIRED", a.http.request, "GET", "/v1/files")
        self.assertEqual(self.server.log, [])

    def test_a_wrong_workspace_is_found_before_anything_is_written(self):
        self.server.workspace = "wrkspc_" + "B" * 20
        a = self.adapter()
        self.denied("HTTP_400", a.prepare_source, JOB, JC)
        self.assertEqual([(m, p) for m, p, _, _ in self.server.log], [("GET", "/v1/files")])
        self.server.workspace = WS                                    # nothing was recorded, so it may be done once
        a.prepare_source(JOB, JC)

    def test_anything_not_exactly_as_asked_stops_before_the_paid_message(self):
        def change(path, edit):
            def fn(h):
                out = json.loads(json.dumps(h.server.reply("GET", path, "", b"")))
                edit(out)
                h.send(200, json.dumps(out).encode())
            return {("GET", path): fn}

        def put(*keys_value):
            *keys, value = keys_value

            def edit(out):
                for k in keys[:-1]:
                    out = out[k]
                out[keys[-1]] = value
            return edit
        env, ag, ses = "/v1/environments/env_1", "/v1/agents/agent_1", f"/v1/sessions/{SID}"
        net = ("config", "networking")
        tool = {"type": "custom", "name": agent.TOOL_NAME, "description": "other", "input_schema": {}}
        cases = [(env, put(*net, k, v), "ENVIRONMENT_MISMATCH") for k, v in
                 (("type", "unrestricted"), ("allowed_hosts", ["example.com"]), ("allow_package_managers", True),
                  ("allow_mcp_servers", True), ("extra", True))]
        cases += [(env, put("config", "packages", {"pip": ["x"]}), "ENVIRONMENT_MISMATCH"),
                  (env, put("id", "env_2"), "ENVIRONMENT_MISMATCH")]
        cases += [(ag, put(k, v), "AGENT_MISMATCH") for k, v in
                  (("model", {"id": "other"}), ("model", {"id": JC.developer_model, "speed": "fast"}), ("system", "x"),
                   ("tools", []), ("mcp_servers", [{}]), ("skills", [{}]), ("multiagent", {"type": "x"}), ("id", "agent_2"),
                   ("version", "1"))]
        cases += [(ag, lambda o: o["tools"].__setitem__(1, tool), "AGENT_MISMATCH")]
        cases += [(ses, put(*k), code) for k, code in (
            (("metadata", {}), "WRONG_SESSION"), (("environment_id", "env_2"), "SESSION_MISMATCH"),
            (("agent", "version", 2), "AGENT_MISMATCH"), (("agent", "system", "x"), "AGENT_MISMATCH"),
            (("status", "running"), "SESSION_MISMATCH"), (("vault_ids", ["v"]), "SESSION_MISMATCH"),
            (("budget", None), "SESSION_MISMATCH"), (("resources", []), "SESSION_MISMATCH"),
            (("resources", 0, "file_id", "file_x"), "SESSION_MISMATCH"),
            (("resources", 0, "mount_path", "/etc/x"), "SESSION_MISMATCH"),
            (("usage", {"list_cost": {"amount": "3", "currency": "USD"}}), "SESSION_NOT_INERT"),
            (("usage", {}), "USAGE_UNREADABLE"))]
        for path, edit, code in cases:
            self.server.override, self.server.log[:], self.server.ran = {}, [], False
            a = self.adapter()
            src = a.prepare_source(JOB, JC)
            self.server.environment = self.server.agent = self.server.session = None

            def lazy(h, path=path, edit=edit):
                change(path, edit)[("GET", path)](h)
            self.server.override = {("GET", path): lazy}
            self.denied(code, a.start, JOB, JC, source=src)
            self.assertEqual([p for p in self.server.posts() if p.endswith("/events")], [], (path, code))
            if path == ses and code == "WRONG_SESSION":
                self.denied("WRONG_SESSION", a.interrupt, SID)        # not this job's: never
            elif "/v1/sessions" in self.server.posts():
                self.server.log.clear()
                a.interrupt(SID)                                      # created by this process: exactly ours to stop
                self.assertEqual(self.server.posts(), [f"/v1/sessions/{SID}/events"], (path, code))
            else:
                self.denied("SESSION_UNKNOWN", a.interrupt, SID)      # none was created

    def test_the_stored_upload_must_have_the_exact_size_sent(self):
        for size in (1, None, True, "10240", 10_241):
            a = self.adapter()
            src = a.prepare_source(JOB, JC)
            self.server.log.clear()
            self.server.override = {("GET", f"/v1/files/{FID}"):
                                    lambda h, size=size: h.send(200, json.dumps({"id": FID, "size_bytes": size}).encode())}
            self.denied("SOURCE_RECEIPT_MISMATCH", a.start, JOB, JC, source=src)
            self.assertEqual(self.server.posts(), [])                     # nothing created, no message

    def test_contradictory_or_unclear_tool_settings_send_no_message(self):
        def edits(tools):
            box = tools[0]
            on = [{"name": n, "enabled": True} for n in ("web_fetch", "web_search")]
            return [("both", lambda: box["configs"].extend(on)),
                    ("on first", lambda: box["configs"].__setitem__(slice(0, 0), on[:1])),
                    ("twice off", lambda: box["configs"].append({"name": "web_fetch", "enabled": False})),
                    ("unknown tool", lambda: box["configs"].append({"name": "browse", "enabled": True})),
                    ("type differs", lambda: box["configs"][0].__setitem__("type", "bash")),
                    ("not a bool", lambda: box["configs"][0].__setitem__("enabled", 0)),
                    ("extra field", lambda: box["configs"][0].__setitem__("override", True)),
                    ("toolset field", lambda: box.__setitem__("extra_configs", on)),
                    ("custom field", lambda: tools[1].__setitem__("configs", on)),
                    ("web on", lambda: box["configs"][0].__setitem__("enabled", True)),
                    ("web unstated", lambda: box["configs"].pop()),
                    ("other not a bool", lambda: box["configs"].append({"name": "bash", "enabled": "no"}))]
        count = len(edits([{"configs": [{}]}, {}]))                 # the edits run only when called
        for path, pick in (("/v1/agents/agent_1", lambda o: o["tools"]), (f"/v1/sessions/{SID}", lambda o: o["agent"]["tools"])):
            for i in range(count):
                self.server.override, self.server.ran = {}, False
                a = self.adapter()
                src = a.prepare_source(JOB, JC)

                def reply(h, path=path, pick=pick, i=i):
                    out = json.loads(json.dumps(h.server.reply("GET", path, "", b"")))
                    edits(pick(out))[i][1]()
                    h.send(200, json.dumps(out).encode())
                self.server.override = {("GET", path): reply}
                self.server.log.clear()
                self.denied("AGENT_MISMATCH", a.start, JOB, JC, source=src)
                self.assertEqual([p for p in self.server.posts() if p.endswith("/events")], [], (path, i))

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

        def meta(h):
            h.send(200, json.dumps({"id": "file_0", "size_bytes": 1, "scope": {"type": "session", "id": "sesn_2"}}).encode())
        self.server.override = {("GET", "/v1/files/file_0"): meta}
        self.denied("WRONG_FILE_SCOPE", a.download_file, "file_0", 100)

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
            self.server.ran = False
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
        self.assertEqual(len([p for _, p, _, _ in self.server.log if p.endswith("/events")]), dt.MAX_EVENT_PAGES)


class WithRunner(World):
    """The adapter under the unchanged runner and store."""

    def run_job(self, gate_for_test=eh.permitting):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        s = store.Store(Path(d.name) / "acc.db", LIMITS)
        self.addCleanup(s.close)
        holder, clock = [], Clock()
        a = self.adapter(may_send=lambda send=None: holder[0].may_send(send), journal=store_journal(s, clock, holder))
        self.admitted_reads = len(self.github.paths)
        remote, checks = FakeRemote(), FakeChecks(APP)
        with gate_for_test():
            r = runner.Runner(s, store.DurableLedger(s), clock, POL, owner="p", dev=a, api=a, sandbox=TreeSandbox(),
                              reviewer=SeqReviewer("APPROVE"), remote=remote, checks=checks, gate_app=APP, poster=Poster())
            holder.append(r)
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

    def test_the_production_gate_sends_nothing_at_all(self):
        got, s, remote = self.run_job(contextlib.nullcontext)
        self.assertEqual(self.github.source_reads(), [])
        self.assertEqual((got["outcome"], got["code"]), ("PAUSED", "LIVE_DISABLED"), got)
        self.assertEqual((self.server.log, self.github.paths[self.admitted_reads:]), ([], []))   # not even read again
        self.assertEqual((s.spend(JOB)["by_provider"].get("anthropic", 0), remote.count("open_pr")), (0, 0))


class Static(unittest.TestCase):
    def test_nothing_imports_it_and_it_reads_no_secret_source(self):
        for p in ROOT.rglob("*.py"):
            if p.name not in ("devtransport.py", "test_devtransport.py", "test_send_journal.py"):
                self.assertNotIn("devtransport", p.read_text(encoding="utf-8"), p)
        tree = ast.parse((ROOT / "acc" / "devtransport.py").read_text(encoding="utf-8"))
        names = {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        self.assertFalse(names & {"os", "subprocess", "logging", "pathlib", "anthropic"})
        calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        self.assertFalse(calls & {"open", "print", "eval", "exec"})


if __name__ == "__main__":
    unittest.main()
