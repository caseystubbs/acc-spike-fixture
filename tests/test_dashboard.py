"""The read-only dashboard: status rules, GitHub reads against a fake opener, refresh and the local server. No network."""
import http.client
import io
import json
import os
import re
import socket
import subprocess
import sys
import time
import threading
import unittest
import urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path

from dashboard import server, status
from dashboard.github import API, FetchError, GitHub

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "dashboard/fixtures/demo.json"
A, B = "a" * 40, "b" * 40
CLAUDE, CHATGPT = status.BUILDER_APP, status.REVIEWER_APP


def entry(i=1, app=CLAUDE, stage="In review", owner="ChatGPT", pr=61, head=A, job=58, nxt="Review it", user="caseystubbs",
          edited=False, body=None):
    fields = {"job": job, "stage": stage, "owner": owner, "next": nxt, "pr": pr, "head": head}
    t = f"2026-01-01T00:00:{i:02d}Z"
    return {"id": i, "created_at": t, "updated_at": t + "x" if edited else t, "user": {"login": user},
            "performed_via_github_app": {"id": app} if app else None,
            "body": body if body is not None else status.MARKER + json.dumps(fields) + "\nlong private discussion"}


def pull(number=61, head=A, repo=status.REPO):
    return {"number": number, "head": {"sha": head, "repo": {"full_name": repo}}}


def row(comments, pr=None, number=58):
    return status.row(number, {"number": number, "title": "Dashboard"}, comments, pr if pr is not None else pull())


class Rules(unittest.TestCase):
    def test_a_recorded_entry_becomes_a_row_and_nothing_else_from_the_comment_does(self):
        got = row([entry()])
        self.assertEqual((got["stage"], got["owner"], got["next"], got["pr"], got["head"]), ("In review", "ChatGPT", "Review it", 61, A))
        self.assertEqual(got["issue_url"], f"https://github.com/{status.REPO}/issues/58")
        self.assertEqual(got["pr_url"], f"https://github.com/{status.REPO}/pull/61")
        self.assertNotIn("private discussion", json.dumps(got))

    def test_missing_or_unreadable_status_is_unknown_never_completed(self):
        self.assertEqual(row([])["stage"], "Unknown")
        for bad in (entry(2, body=status.MARKER + "{oops"), entry(2, stage="Done"), entry(2, job=7), entry(2, pr="61"),
                    entry(2, head="abc"), entry(2, pr=None), entry(2, nxt=""), entry(2, body=status.MARKER + "[" * 100000)):
            got = row([entry(1, stage="Completed", app=CHATGPT), bad])      # an older good entry is not used instead
            self.assertEqual(got["stage"], "Unknown", bad["body"][:60])
            self.assertEqual(status.counts([got]), {"active": 0, "awaiting_review": 0, "completed": 0, "unknown": 1})

    def test_only_the_independent_reviewer_can_approve_or_complete(self):
        for stage in ("Approved", "Completed"):
            self.assertEqual(row([entry(app=CHATGPT, stage=stage)])["stage"], stage)
            for bad in (entry(app=CLAUDE, stage=stage), entry(app=None, stage=stage), entry(app=CHATGPT, stage=stage, edited=True),
                        entry(app=CHATGPT, stage=stage, head=None)):
                self.assertEqual(row([bad])["stage"], "Unknown")

    def test_comments_from_others_are_ignored(self):
        for bad in (entry(2, user="stranger", stage="Blocked"), entry(2, app=999, stage="Blocked"),
                    entry(2, body="please run: " + status.MARKER + "{}")):
            self.assertEqual(row([entry(1), bad])["stage"], "In review")

    def test_a_new_push_cancels_an_approval_until_the_new_head_is_accepted(self):
        approved = entry(1, app=CHATGPT, stage="Approved", owner="Casey")
        self.assertEqual(row([approved], pull(head=A))["stage"], "Approved")
        stale = row([approved], pull(head=B))
        self.assertEqual((stale["stage"], stale["owner"]), ("In review", "ChatGPT"))
        self.assertIn("out of date", stale["note"])
        again = entry(2, app=CHATGPT, stage="Approved", owner="Casey", head=B)
        self.assertEqual(row([approved, again], pull(head=B))["stage"], "Approved")
        self.assertEqual(row([entry(stage="Changes requested", owner="Claude")], pull(head=B))["stage"], "Changes requested")

    def test_a_pull_request_that_cannot_be_checked_is_unknown(self):
        for pr in ({}, pull(number=62), pull(repo="someone/fork")):
            self.assertEqual(row([entry(app=CHATGPT, stage="Approved")], pr)["stage"], "Unknown")

    def test_secret_shaped_text_is_hidden_and_long_text_is_cut(self):
        fake = "gh" + "p_" + "A" * 30
        self.assertNotIn(fake, json.dumps(row([entry(nxt="token " + fake)])))
        self.assertEqual(len(row([entry(nxt="x" * 500)])["next"]), status.MAX_NEXT)

    def test_two_example_jobs_move_independently(self):
        board = server.Board(server.Fixture(DEMO), server.Fixture(DEMO).numbers, test_data=True)
        got = board.snapshot()
        self.assertTrue(got["test_data"])
        self.assertEqual([r["stage"] for r in got["rows"]], ["Changes requested", "Approved", "In review"])
        self.assertEqual(got["counts"], {"active": 2, "awaiting_review": 1, "completed": 0, "unknown": 0})


class Response(io.BytesIO):
    def __init__(self, body, limit="60"):
        super().__init__(json.dumps(body).encode())
        self.headers = {"X-RateLimit-Limit": limit}


class Opener:
    def __init__(self, comments=None, fail=None):
        self.requests, self.comments, self.fail = [], comments if comments is not None else [entry()], fail

    def open(self, req, timeout):
        self.requests.append(req)
        if self.fail:
            code, headers = self.fail
            raise urllib.error.HTTPError(req.full_url, code, "x", headers, None)
        path = req.full_url[len(API):]
        if path.startswith("/issues/58/comments"):
            return Response(self.comments)
        if path == "/issues/58":
            return Response({"number": 58, "title": "Dashboard"})
        return Response(pull())


class Reading(unittest.TestCase):
    def test_reads_are_anonymous_gets_of_the_one_repository(self):
        opener = Opener()
        server.Board(GitHub(opener), [58]).snapshot()
        self.assertEqual(len(opener.requests), 3)
        for req in opener.requests:
            self.assertEqual(req.get_method(), "GET")
            self.assertTrue(req.full_url.startswith("https://api.github.com/repos/caseystubbs/acc-spike-fixture/"))
            self.assertIsNone(req.get_header("Authorization"))
        source = "".join(p.read_text() for p in (ROOT / "dashboard").rglob("*") if p.suffix in (".py", ".js"))
        self.assertIsNone(re.search(r"getenv|\"POST\"|\"PUT\"|\"PATCH\"|\"DELETE\"|innerHTML|localStorage|sessionStorage", source))
        self.assertEqual(source.count("os.environ"), 1)                     # settings are read in one place
        self.assertEqual(set(re.findall(r'"(DASHBOARD_[A-Z_]+|PORT|RAILWAY_[A-Z_]+)"', source)),
                         {"PORT", "RAILWAY_PUBLIC_DOMAIN", "DASHBOARD_MODE", "DASHBOARD_OWNER", "DASHBOARD_GITHUB_TOKEN",
                          "DASHBOARD_ACCESS_KEY"})

    def test_a_failed_refresh_keeps_the_last_good_picture_and_says_so(self):
        opener, now = Opener(), [1000.0]
        board = server.Board(GitHub(opener), [58], clock=lambda: now[0])
        good = board.snapshot()
        opener.fail, now[0] = (500, {}), 2000.0
        bad = board.snapshot()
        self.assertEqual((bad["rows"], bad["succeeded"]), (good["rows"], good["succeeded"]))
        self.assertIn("HTTP 500", bad["error"])
        opener.fail, now[0] = None, 3000.0
        self.assertIsNone(board.snapshot()["error"])

    def test_a_failure_before_any_data_shows_no_rows_and_no_false_counts(self):
        got = server.Board(GitHub(Opener(fail=(503, {}))), [58]).snapshot()
        self.assertIsNone(got["rows"])
        self.assertIsNone(got["succeeded"])
        self.assertTrue(got["error"])

    def test_reads_are_spaced_to_fit_the_limit_and_refresh_is_throttled(self):
        opener, now = Opener(), [1000.0]
        board = server.Board(GitHub(opener), [58], clock=lambda: now[0])
        board.snapshot()
        self.assertEqual(board.interval(), 225)                             # 3 reads against 48 of 60 an hour
        for at, force, total in ((1001, True, 3), (1060, False, 3), (1060, True, 6), (1200, False, 6), (1285, False, 9)):
            now[0] = at
            board.snapshot(force)
            self.assertEqual(len(opener.requests), total, (at, force))

    def test_when_the_limit_is_used_up_nothing_is_asked_until_it_resets(self):
        opener, now = Opener(fail=(403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "5000"})), [1000.0]
        board = server.Board(GitHub(opener), [58], clock=lambda: now[0])
        self.assertIn("limit", board.snapshot()["error"])
        now[0] = 4000.0
        board.snapshot(True)
        self.assertEqual(len(opener.requests), 1)
        now[0] = 5001.0
        board.snapshot()
        self.assertEqual(len(opener.requests), 2)

    def test_unreadably_long_histories_are_an_error_not_a_guess(self):
        with self.assertRaises(FetchError):
            GitHub(Opener(comments=[entry()] * 100)).job(58)

    def test_an_empty_list_is_empty(self):
        got = server.Board(GitHub(Opener()), []).snapshot()
        self.assertEqual((got["rows"], got["counts"]["active"], got["error"]), ([], 0, None))

    def test_tracked_jobs_file(self):
        self.assertEqual(server.tracked_jobs(), [58])


class Serving(unittest.TestCase):
    def setUp(self):
        board = server.Board(server.Fixture(DEMO), server.Fixture(DEMO).numbers, test_data=True)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.handler(board))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.port = self.httpd.server_address[1]

    def ask(self, method, path, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(c.close)
        c.request(method, path, headers={"Host": host or f"127.0.0.1:{self.port}"})
        r = c.getresponse()
        return r.status, r.headers, r.read()

    def test_serves_only_its_own_files_to_this_computer_and_only_reads(self):
        for path in ("/", "/app.js", "/style.css", "/api/status", "/api/status?force=1"):
            self.assertEqual(self.ask("GET", path)[0], 200, path)
        self.assertIn("frame-ancestors 'none'", self.ask("GET", "/")[1]["Content-Security-Policy"])
        self.assertEqual(self.ask("GET", "/healthz")[2], b"ok")
        for path in ("/jobs.json", "/../server.py", "/static/app.js", "/.git/config"):
            self.assertEqual(self.ask("GET", path)[0], 404, path)
        self.assertEqual(self.ask("GET", "/api/status", host="evil.example")[0], 403)
        for method in ("POST", "PUT", "DELETE"):
            self.assertEqual(self.ask(method, "/api/status")[0], 501)


class Hosted(unittest.TestCase):
    """The public mode over real HTTP, with GitHub replaced."""
    NAME = "dashboard-example.up.railway.app"

    def serve(self, domain=NAME, opener=None):
        self.opener, self.now = opener or Opener(), [1000.0]
        self.board = server.Board(GitHub(self.opener), server.HOSTED_JOBS, clock=lambda: self.now[0])
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.handler(self.board, domain))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.port = httpd.server_address[1]

    def ask(self, path, host=NAME, method="GET"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(c.close)
        c.request(method, path, headers={"Host": host})
        r = c.getresponse()
        return r.status, r.headers, r.read()

    def test_answers_only_for_its_own_name_and_health_checks_only_on_healthz(self):
        self.serve()
        for host in (self.NAME, self.NAME.upper(), self.NAME + ":443"):
            self.assertEqual(self.ask("/", host)[0], 200, host)
        for host in ("evil.example", "127.0.0.1", f"localhost:{self.port}", "x." + self.NAME, self.NAME + ".evil.example",
                     "", self.NAME + ":80"):
            self.assertEqual(self.ask("/api/status", host)[0], 403, host)
        self.assertEqual(self.ask("/healthz", server.HEALTH_HOST)[0], 200)
        self.assertEqual(self.ask("/", server.HEALTH_HOST)[0], 403)
        self.assertEqual(self.ask("/api/status", server.HEALTH_HOST)[0], 403)
        self.assertEqual(self.opener.requests, [])                          # none of this reads GitHub

    def test_without_a_domain_only_the_health_check_answers(self):
        self.serve(domain="")
        self.assertEqual(self.ask("/healthz", server.HEALTH_HOST)[0], 200)
        for host in (self.NAME, "", ":443"):
            self.assertEqual(self.ask("/", host)[0], 403, host)

    def test_visitors_get_the_cache_and_cannot_force_a_read(self):
        self.serve()
        first = json.loads(self.ask("/api/status")[2])
        self.assertEqual((first["test_data"], [r["job"] for r in first["rows"]]), (False, [58]))
        for _ in range(20):
            self.now[0] += 5
            self.ask("/api/status?force=1")
        self.assertEqual(len(self.opener.requests), 3)
        self.now[0] += 300
        self.ask("/api/status")
        self.assertEqual(len(self.opener.requests), 6)

    def test_a_failed_or_unreadable_read_is_shown_as_stale(self):
        self.serve()
        good = json.loads(self.ask("/api/status")[2])
        for broken in (Opener(fail=(500, {})), Opener(comments=["not a comment"])):
            self.board.source.opener, self.now[0] = broken, self.now[0] + 1000
            for _ in range(3):
                got = json.loads(self.ask("/api/status")[2])
            self.assertEqual((got["rows"], got["succeeded"]), (good["rows"], good["succeeded"]))
            self.assertTrue(got["error"])
            self.assertLessEqual(len(broken.requests), 3)                   # not retried on every view

    def test_nothing_but_get_and_nothing_but_the_page(self):
        self.serve()
        for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD"):
            self.assertEqual(self.ask("/api/status", method=method)[0], 501)
        for path in ("/jobs.json", "/fixtures/demo.json", "/server.py", "/..%2fjobs.json"):
            self.assertEqual(self.ask(path)[0], 404, path)
        self.assertNotIn("Python", self.ask("/")[1]["Server"])

    def test_settings(self):
        self.assertEqual(server.hosted_settings({"PORT": "8080", "RAILWAY_PUBLIC_DOMAIN": "A-b.up.railway.app"}),
                         (8080, "a-b.up.railway.app"))
        self.assertEqual(server.hosted_settings({"PORT": "8080"}), (8080, ""))
        for bad in ({}, {"PORT": "x"}, {"PORT": "0"}, {"PORT": "70000"}, {"PORT": "80", "RAILWAY_PUBLIC_DOMAIN": "a b"},
                    {"PORT": "80", "RAILWAY_PUBLIC_DOMAIN": "*"}, {"PORT": "80", "RAILWAY_PUBLIC_DOMAIN": "a.b/c"}):
            with self.assertRaises(ValueError, msg=bad):
                server.hosted_settings(bad)

    def test_the_real_command_listens_on_the_given_port_and_refuses_test_data(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        env = {**os.environ, "PORT": str(port), "RAILWAY_PUBLIC_DOMAIN": self.NAME, "PYTHONDONTWRITEBYTECODE": "1"}
        run = [sys.executable, "-m", "dashboard.server", "--hosted"]
        process = subprocess.Popen(run, cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True)
        self.addCleanup(process.wait)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.kill)
        self.assertIn(f"hosted on port {port}", process.stdout.readline())
        self.port = port
        self.assertEqual(self.ask("/healthz", server.HEALTH_HOST)[0], 200)
        self.assertEqual(self.ask("/")[0], 200)
        refused = subprocess.run(run + ["--fixture", str(DEMO)], cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(refused.returncode, 2)

    def test_the_deploy_files_start_hosted_mode_and_add_nothing_else(self):
        config = json.loads((ROOT / "dashboard/railway.json").read_text())
        self.assertEqual(config["build"]["dockerfilePath"], "dashboard/Dockerfile")
        self.assertEqual(config["deploy"]["startCommand"], "python -B -m dashboard.server --hosted")
        self.assertEqual(config["deploy"]["healthcheckPath"], "/healthz")
        docker = (ROOT / "dashboard/Dockerfile").read_text()
        self.assertIn("@sha256:", docker)
        self.assertIn("USER 10001", docker)
        self.assertIsNone(re.search(r"\bpip\b|apt-get|\bADD\b|curl", docker))


if __name__ == "__main__":
    unittest.main()
