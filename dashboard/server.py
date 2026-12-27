"""Dashboard server, GET only.

`python3 -m dashboard.server`           local preview, listens on this computer only.
`python3 -m dashboard.server --hosted`  read-only service: listens on 0.0.0.0:$PORT, answers only for the Railway
                                        domain it was given, and visitors cannot force GitHub reads.

DASHBOARD_MODE chooses what is shown. Unset or `tracked`: the jobs in jobs.json (hosted: issue #58 only). `public`:
recent agent work in the public repositories of DASHBOARD_OWNER, read without any credential. `private`: all
repositories of that owner the read-only token can see, and every page requires the viewer's password first.

The page asks this server every 60 seconds. GitHub is asked less often when the anonymous hourly limit requires it.
"""
import argparse
import base64
import binascii
import hmac
import json
import math
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from dashboard.discover import OWNER_NAME, discover
from dashboard.github import FetchError, GitHub
from dashboard.status import counts, row

HERE = Path(__file__).resolve().parent
STATIC = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}
FORCE_AFTER = 30                                                    # the Refresh button cannot ask GitHub more often
HOSTED_JOBS = [58]                                                  # the only issue a public service may show
HEALTH_HOST = "healthcheck.railway.app"                             # the Host of Railway's health checks
MODES = ("tracked", "public", "private")
MIN_KEY = 24                                   # the password's length is the protection against guessing; make it random
TOKEN_PREFIX = "github_pat_"                   # a fine-grained token only; its read-only grant is chosen when it is made
DOMAIN = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tracked_jobs(path=HERE / "jobs.json"):
    jobs = json.loads(Path(path).read_text(encoding="utf-8"))["jobs"]
    if type(jobs) is not list or any(type(n) is not int or n <= 0 for n in jobs) or len(set(jobs)) != len(jobs):
        raise ValueError("jobs.json must list distinct issue numbers")
    return jobs


class Fixture:
    """TEST DATA from a file, fed through the same rules as GitHub's answers."""
    limit, requests = None, 0

    def __init__(self, path):
        self.data = json.loads(Path(path).read_text(encoding="utf-8"))["jobs"]
        self.numbers = [j["issue"]["number"] for j in self.data]

    def job(self, number):
        found = next(j for j in self.data if j["issue"]["number"] == number)
        return found["issue"], found["comments"], found.get("pull")


class FakeGitHub:
    """TEST DATA: invented GitHub answers from a file, read by the real discovery code. A path not listed is empty."""
    limit, requests, denied = None, 0, False

    def __init__(self, path):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.owner, self.now, self.answers = data["owner"], data["now"], data["answers"]

    def get(self, path):
        return self.answers.get(path.split("?")[0], []) if path.endswith("page=1") else []


class Board:
    scope = "Tracked jobs in caseystubbs/acc-spike-fixture"
    warnings = ()
    inventory = coverage = None

    """The last complete good picture, plus whether the latest attempt to renew it failed."""

    def __init__(self, source, jobs, test_data=False, clock=time.time):
        self.source, self.jobs, self.test_data, self.clock = source, jobs, test_data, clock
        self.rows = self.succeeded = self.attempted = self.error = None
        self.next_try, self.cost = 0.0, 0
        self.lock = threading.Lock()

    def interval(self):
        """Seconds between GitHub reads: 60, or longer so a whole hour stays within 80% of the limit GitHub reports."""
        limit = self.source.limit or 60
        return max(60, math.ceil(self.cost * 3600 / (limit * 0.8)))

    def refresh(self):
        before = self.source.requests
        self.attempted = now = self.clock()
        try:
            rows = self.read()
        except FetchError as e:
            if e.denied:                                      # access was withdrawn: stop showing what it gave
                self.clear()
            self.error = str(e)
            self.cost = max(self.cost, self.source.requests - before)
            self.next_try = max(e.reset or 0, now + self.interval())
            return
        except Exception:  # noqa: BLE001  an unexpected shape must not turn every page view into another GitHub read
            self.error = "GitHub sent something the dashboard could not read."
            self.cost = max(self.cost, self.source.requests - before)
            self.next_try = now + self.interval()
            return
        self.cost = self.source.requests - before
        self.rows, self.succeeded, self.error = rows, now, None
        self.next_try = now + self.interval()

    def clear(self):
        self.rows, self.succeeded, self.warnings = None, None, ()
        self.inventory = self.coverage = None

    def read(self):
        return [row(n, *self.source.job(n)) for n in self.jobs]

    def snapshot(self, force=False):
        with self.lock:
            now = self.clock()
            if now >= self.next_try or (force and now - (self.attempted or 0) >= FORCE_AFTER and not self.limited(now)):
                self.refresh()
            return {"test_data": self.test_data, "scope": self.scope, "warnings": list(self.warnings),
                    "inventory": self.inventory, "coverage": self.coverage, "rows": self.rows, "counts": counts(self.rows or []),
                    "succeeded": iso(self.succeeded) if self.succeeded else None, "error": self.error,
                    "next_read": iso(self.next_try)}

    def limited(self, now):
        return bool(self.error and "limit" in self.error and now < self.next_try)


class Discovery(Board):
    """The same cache, filled by looking through one owner's repositories."""

    def __init__(self, source, owner, private, test_data=False, clock=time.time):
        super().__init__(source, [], test_data, clock)
        self.owner, self.private = owner, private
        self.scope = f"Recent agent work, last 14 days: {'private and public' if private else 'public'} repositories of {owner}"

    def read(self):
        rows, self.warnings = discover(self.source, self.owner, self.private, self.clock(), self)
        return rows

    def keep(self, test):
        if self.rows is not None:
            self.rows = [r for r in self.rows if test(r["project"])]
        if self.inventory is not None:
            self.inventory = [p for p in self.inventory if test(p["name"])]

    def publish(self, inventory, coverage):
        self.inventory, self.coverage = inventory, coverage


def signed_in(header, key):
    """HTTP Basic, any user name. True only for the exact password."""
    kind, _, value = (header or "").partition(" ")
    try:
        given = base64.b64decode(value, validate=True).partition(b":")[2] if kind.lower() == "basic" else b""
    except (binascii.Error, ValueError):
        return False
    return hmac.compare_digest(given, key.encode())


def mode_settings(env):
    """(mode, owner, token, viewer key). Anything missing or out of place refuses to start."""
    mode = env.get("DASHBOARD_MODE") or "tracked"
    owner, token, key = (env.get(n) or "" for n in ("DASHBOARD_OWNER", "DASHBOARD_GITHUB_TOKEN", "DASHBOARD_ACCESS_KEY"))
    if mode not in MODES:
        raise ValueError("DASHBOARD_MODE must be tracked, public or private")
    if mode != "private" and (token or key):
        raise ValueError("a token or password is set but the mode is not private")
    if mode != "tracked" and not OWNER_NAME.fullmatch(owner):
        raise ValueError("DASHBOARD_OWNER must name one GitHub account")
    if mode == "private":
        if not (token.startswith(TOKEN_PREFIX) and token.isascii() and token.isprintable() and " " not in token):
            raise ValueError("private mode needs a fine-grained token in DASHBOARD_GITHUB_TOKEN")
        if not (len(key) >= MIN_KEY and key.isascii() and key.isprintable() and key != token):
            raise ValueError(f"private mode needs a DASHBOARD_ACCESS_KEY of at least {MIN_KEY} characters")
    return mode, owner, token or None, key or None


def hosted_settings(env):
    """(port, domain). The domain may be absent before Railway has generated one; then only the health check answers."""
    port = env.get("PORT", "")
    if not (port.isascii() and port.isdigit() and 0 < int(port) < 65536):
        raise ValueError("hosted mode needs PORT")
    domain = env.get("RAILWAY_PUBLIC_DOMAIN", "").lower()
    if domain and not (len(domain) <= 253 and DOMAIN.fullmatch(domain)):
        raise ValueError("RAILWAY_PUBLIC_DOMAIN is not a host name")
    return int(port), domain


def handler(board, domain=None, key=None):
    """`domain` None: local mode. A string (possibly empty): hosted mode, answering only for that name.
    With a `key`, nothing but the health check is answered without the password."""
    hosted = domain is not None

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "dashboard", ""
        timeout = 15                                                  # a stalled client does not hold a thread for ever

        def do_GET(self):
            path, _, query = self.path.partition("?")
            host = (self.headers.get("Host") or "").lower()
            if hosted:
                allowed = {domain, domain + ":443"} if domain else set()
                if path == "/healthz":
                    allowed.add(HEALTH_HOST)
            else:
                port = self.server.server_address[1]
                allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if host not in allowed:
                return self.send(403, "text/plain", b"forbidden")     # another site pointing its name at this server
            if path == "/healthz":
                return self.send(200, "text/plain", b"ok")            # the process is up; says nothing about GitHub
            if key is not None:
                if hosted and self.headers.get("X-Forwarded-Proto") != "https":
                    return self.send(403, "text/plain", b"https required")
                if not signed_in(self.headers.get("Authorization"), key):
                    return self.send(401, "text/plain", b"sign-in required",
                                     ("WWW-Authenticate", 'Basic realm="dashboard", charset="UTF-8"'))
            if path == "/api/status":
                force = query == "force=1" and not hosted             # the public cannot spend the GitHub read limit
                return self.send(200, "application/json", json.dumps(board.snapshot(force)).encode())
            if path in STATIC:
                name, kind = STATIC[path]
                return self.send(200, kind, (HERE / "static" / name).read_bytes())
            return self.send(404, "text/plain", b"not found")

        def send(self, status, kind, body, *extra):
            self.send_response(status)
            for key, value in extra + (("Content-Type", kind + "; charset=utf-8"), ("Content-Length", str(len(body))),
                               ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                               ("Referrer-Policy", "no-referrer"),
                               ("Strict-Transport-Security", "max-age=31536000"),
                               ("Content-Security-Policy",
                                "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")):
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        print("request failed", file=sys.stderr)                      # no traceback: it could quote what was read


def main(argv=None, env=None):
    p = argparse.ArgumentParser(description="Read-only Project Dashboard.")
    p.add_argument("--port", type=int, default=8058, help="local preview only")
    p.add_argument("--fixture", help="local preview only: show TEST DATA from this file instead of reading GitHub")
    p.add_argument("--fixture-discovery", help="local preview only: run discovery over invented GitHub answers")
    p.add_argument("--hosted", action="store_true", help="public service: 0.0.0.0, $PORT, $RAILWAY_PUBLIC_DOMAIN")
    a = p.parse_args(argv)
    env = os.environ if env is None else env
    address, port, domain = "127.0.0.1", a.port, None
    test_data = bool(a.fixture or a.fixture_discovery)
    try:
        mode, owner, token, key = ("tracked", "", None, None) if test_data else mode_settings(env)
        if a.hosted:
            if test_data:
                p.error("test data is never served publicly")
            port, domain = hosted_settings(env)
            address = "0.0.0.0"
    except ValueError as e:
        p.error(str(e))
    if a.fixture_discovery:
        source = FakeGitHub(a.fixture_discovery)
        board = Discovery(source, source.owner, False, test_data=True, clock=lambda: source.now)
    elif mode == "tracked":
        if a.hosted and tracked_jobs() != HOSTED_JOBS:
            p.error("the hosted service shows issue #58 only")
        source = Fixture(a.fixture) if a.fixture else GitHub()
        board = Board(source, source.numbers if a.fixture else tracked_jobs(), test_data=test_data)
    else:
        board = Discovery(GitHub(token=token, base="https://api.github.com"), owner, mode == "private")
    server = Server((address, port), handler(board, domain, key))
    where = (f"hosted on port {server.server_address[1]} for {domain or 'no domain yet (health check only)'}" if a.hosted
             else f"on http://127.0.0.1:{server.server_address[1]}/")
    print(f"Project Dashboard {where}" + (" (TEST DATA)" if test_data else f" ({mode} mode)"), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
