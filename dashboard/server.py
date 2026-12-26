"""Dashboard server, GET only.

`python3 -m dashboard.server`           local preview, listens on this computer only.
`python3 -m dashboard.server --hosted`  public read-only service: listens on 0.0.0.0:$PORT, answers only for the Railway
                                        domain it was given, shows only issue #58, and visitors cannot force GitHub reads.

The page asks this server every 60 seconds. GitHub is asked less often when the anonymous hourly limit requires it.
"""
import argparse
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

from dashboard.github import FetchError, GitHub
from dashboard.status import counts, row

HERE = Path(__file__).resolve().parent
STATIC = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}
FORCE_AFTER = 30                                                    # the Refresh button cannot ask GitHub more often
HOSTED_JOBS = [58]                                                  # the only issue a public service may show
HEALTH_HOST = "healthcheck.railway.app"                             # the Host of Railway's health checks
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


class Board:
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
            rows = [row(n, *self.source.job(n)) for n in self.jobs]
        except FetchError as e:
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

    def snapshot(self, force=False):
        with self.lock:
            now = self.clock()
            if now >= self.next_try or (force and now - (self.attempted or 0) >= FORCE_AFTER and not self.limited(now)):
                self.refresh()
            return {"test_data": self.test_data, "rows": self.rows, "counts": counts(self.rows or []),
                    "succeeded": iso(self.succeeded) if self.succeeded else None, "error": self.error,
                    "next_read": iso(self.next_try)}

    def limited(self, now):
        return bool(self.error and "limit" in self.error and now < self.next_try)


def hosted_settings(env):
    """(port, domain). The domain may be absent before Railway has generated one; then only the health check answers."""
    port = env.get("PORT", "")
    if not (port.isascii() and port.isdigit() and 0 < int(port) < 65536):
        raise ValueError("hosted mode needs PORT")
    domain = env.get("RAILWAY_PUBLIC_DOMAIN", "").lower()
    if domain and not (len(domain) <= 253 and DOMAIN.fullmatch(domain)):
        raise ValueError("RAILWAY_PUBLIC_DOMAIN is not a host name")
    return int(port), domain


def handler(board, domain=None):
    """`domain` None: local mode. A string (possibly empty): hosted mode, answering only for that name."""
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
            if path == "/api/status":
                force = query == "force=1" and not hosted             # the public cannot spend the GitHub read limit
                return self.send(200, "application/json", json.dumps(board.snapshot(force)).encode())
            if path in STATIC:
                name, kind = STATIC[path]
                return self.send(200, kind, (HERE / "static" / name).read_bytes())
            return self.send(404, "text/plain", b"not found")

        def send(self, status, kind, body):
            self.send_response(status)
            for key, value in (("Content-Type", kind + "; charset=utf-8"), ("Content-Length", str(len(body))),
                               ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                               ("Referrer-Policy", "no-referrer"),
                               ("Content-Security-Policy",
                                "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")):
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


def main(argv=None, env=None):
    p = argparse.ArgumentParser(description="Read-only Project Dashboard.")
    p.add_argument("--port", type=int, default=8058, help="local preview only")
    p.add_argument("--fixture", help="local preview only: show TEST DATA from this file instead of reading GitHub")
    p.add_argument("--hosted", action="store_true", help="public service: 0.0.0.0, $PORT, $RAILWAY_PUBLIC_DOMAIN")
    a = p.parse_args(argv)
    address, port, domain = "127.0.0.1", a.port, None
    if a.hosted:
        if a.fixture:
            p.error("test data is never served publicly")
        try:
            port, domain = hosted_settings(os.environ if env is None else env)
        except ValueError as e:
            p.error(str(e))
        if tracked_jobs() != HOSTED_JOBS:
            p.error("the hosted service shows issue #58 only")
        address = "0.0.0.0"
    source = Fixture(a.fixture) if a.fixture else GitHub()
    board = Board(source, source.numbers if a.fixture else tracked_jobs(), test_data=bool(a.fixture))
    server = ThreadingHTTPServer((address, port), handler(board, domain))
    where = (f"hosted on port {server.server_address[1]} for {domain or 'no domain yet (health check only)'}" if a.hosted
             else f"on http://127.0.0.1:{server.server_address[1]}/")
    print(f"Project Dashboard {where}" + (" (TEST DATA)" if a.fixture else ""), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
