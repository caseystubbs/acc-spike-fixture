"""The real GitHub client and the workflow entry point, against a loopback stub. Nothing leaves this machine."""
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer

from acc import run_intake
from acc.github import GitHub, GitHubError
from tests.helpers import NOW, REPO, authoritative, issue_body, payload, start

TOKEN = "test-token-NOT-A-REAL-SECRET"


class Stub:
    def __init__(self, fail_post=False):
        self.comments, self.requests, self.fail_post = [], [], fail_post
        self.issue = self.comment = None
        self.get_status = {}  # {"issue": 500, "comment": 404} to make a read fail
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                stub.requests.append(("GET", self.path, self.headers.get("Authorization")))
                path = urllib.parse.urlsplit(self.path).path
                kind = "comment" if "/issues/comments/" in path else "issue" if not path.endswith("/comments") else None
                if kind:
                    if kind in stub.get_status:
                        return self._send(stub.get_status[kind], {})
                    return self._send(200, stub.comment if kind == "comment" else stub.issue)
                page = int(urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("page", ["1"])[0])
                self._send(200, stub.comments[(page - 1) * 100:page * 100])

            def do_POST(self):
                stub.requests.append(("POST", self.path, self.headers.get("Authorization")))
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if stub.fail_post:
                    return self._send(500, {})
                c = {"id": 9000 + len(stub.comments), "body": body["body"],
                     "user": {"login": "github-actions[bot]", "type": "Bot"}}
                stub.comments.append(c)
                self._send(201, c)

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class EntryPointTests(unittest.TestCase):
    def setUp(self):
        self.stub = Stub()
        self.addCleanup(self.stub.close)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def env(self, p, **extra):
        path = os.path.join(self.tmp.name, "event.json")
        with open(path, "w") as f:
            json.dump(p, f)
        self.stub.issue, self.stub.comment = authoritative(p)
        return {"GITHUB_EVENT_NAME": "issue_comment", "GITHUB_EVENT_PATH": path, "GITHUB_REPOSITORY": REPO,
                "GITHUB_TOKEN": TOKEN, "GITHUB_API_URL": self.stub.url,
                "GITHUB_STEP_SUMMARY": os.path.join(self.tmp.name, "summary.md"), **extra}

    def run_main(self, p, **extra):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = run_intake.main(self.env(p, **extra), now=NOW)
        return code, out.getvalue(), err.getvalue()

    def test_valid_start_posts_one_assigned_record_end_to_end(self):
        code, out, err = self.run_main(payload(start(), cid=1))
        self.assertEqual((code, out.strip(), err), (0, "acc-intake: post ASSIGNED", ""))
        posts = [r for r in self.stub.requests if r[0] == "POST"]
        self.assertEqual(len(posts), 1)
        self.assertTrue(all(r[2] == f"Bearer {TOKEN}" for r in self.stub.requests))
        # a second, different start comment is a duplicate: still exactly one ASSIGNED
        code, out, _ = self.run_main(payload(start(), cid=2))
        self.assertEqual((code, out.strip()), (0, "acc-intake: post DUPLICATE_START"))
        assigned = [c for c in self.stub.comments if "**ACC · ASSIGNED**" in c["body"]]
        self.assertEqual(len(assigned), 1)

    def test_token_is_never_written_anywhere(self):
        _, out, err = self.run_main(payload(start(), cid=1))
        with open(os.path.join(self.tmp.name, "summary.md")) as f:
            summary = f.read()
        blob = out + err + summary + json.dumps(self.stub.comments)
        self.assertNotIn(TOKEN, blob)

    def test_silent_outcomes_make_no_api_calls(self):
        for p in (payload(start(), login="mallory"), payload(start(), login="github-actions[bot]", typ="Bot"),
                  payload("hello there"), payload(start(), pr=True)):
            code, out, _ = self.run_main(p)
            self.assertEqual(code, 0)
            self.assertTrue(out.startswith("acc-intake: ignore "))
        self.assertEqual(self.stub.requests, [])

    def test_other_event_names_are_ignored(self):
        code, out, _ = self.run_main(payload(start()), GITHUB_EVENT_NAME="push")
        self.assertEqual((code, out.strip(), self.stub.requests), (0, "acc-intake: ignore IGNORED_EVENT", []))

    def test_api_failure_exits_nonzero_without_leaking_the_token(self):
        self.stub.fail_post = True
        code, out, err = self.run_main(payload(start(), cid=1))
        self.assertEqual(code, 1)
        self.assertNotIn(TOKEN, out + err)
        self.assertEqual(len([r for r in self.stub.requests if r[0] == "POST"]), 1)  # no blind retry of a write

    def test_failed_authoritative_read_writes_nothing_and_fails_the_run(self):
        for kind, status in (("issue", 500), ("comment", 500), ("comment", 403), ("issue", 404)):
            with self.subTest(kind=kind, status=status):
                self.stub.get_status, self.stub.requests = {kind: status}, []
                code, out, err = self.run_main(payload(start(), cid=1))
                self.assertEqual((code, out), (1, ""))
                self.assertNotIn(TOKEN, err)
                self.assertEqual([r for r in self.stub.requests if r[0] == "POST"], [])
        self.assertEqual(self.stub.comments, [])

    def test_deleted_command_is_a_recorded_denial_not_a_start(self):
        self.stub.get_status = {"comment": 404}
        code, out, _ = self.run_main(payload(start(), cid=1))
        self.assertEqual((code, out.strip()), (0, "acc-intake: post COMMAND_CHANGED"))
        self.assertFalse(any("**ACC · ASSIGNED**" in c["body"] for c in self.stub.comments))

    def test_missing_token_or_event_file_fails_closed(self):
        self.assertEqual(self.run_main(payload(start()), GITHUB_TOKEN="")[0], 1)
        env = self.env(payload(start()))
        env["GITHUB_EVENT_PATH"] = os.path.join(self.tmp.name, "missing.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(run_intake.main(env, now=NOW), 1)


class ClientTests(unittest.TestCase):
    def test_non_https_api_urls_rejected(self):
        for url in ("http://api.github.com", "http://evil.example", "ftp://x", "file:///etc/passwd", "api.github.com"):
            with self.subTest(url), self.assertRaises(GitHubError):
                GitHub(REPO, TOKEN, url)
        GitHub(REPO, TOKEN, "https://api.github.com")

    def test_authoritative_reads_use_the_right_paths_and_report_status(self):
        s = Stub()
        self.addCleanup(s.close)
        s.issue, s.comment = authoritative(payload("x", cid=77))
        gh = GitHub(REPO, TOKEN, s.url)
        self.assertEqual(gh.get_issue(6)["number"], 6)
        self.assertEqual(gh.get_comment(77)["id"], 77)
        self.assertEqual([r[1] for r in s.requests], [f"/repos/{REPO}/issues/6", f"/repos/{REPO}/issues/comments/77"])
        with self.assertRaises(GitHubError):  # a response for a different issue is rejected, not trusted
            gh.get_issue(7)
        s.get_status = {"comment": 404}
        with self.assertRaises(GitHubError) as cm:
            gh.get_comment(77)
        self.assertEqual(cm.exception.status, 404)

    def test_pagination_reads_every_comment(self):
        s = Stub()
        self.addCleanup(s.close)
        s.comments = [{"id": i, "body": "x", "user": {}} for i in range(230)]
        self.assertEqual(len(GitHub(REPO, TOKEN, s.url).list_comments(6)), 230)

    def test_too_many_comments_fails_closed(self):
        s = Stub()
        self.addCleanup(s.close)
        s.comments = [{"id": i} for i in range(1000)]
        with self.assertRaises(GitHubError):
            GitHub(REPO, TOKEN, s.url).list_comments(6)


if __name__ == "__main__":
    unittest.main()
