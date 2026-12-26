"""The developer connection: a real client for the provider's Managed Agents and Files endpoints, and the trusted source
snapshot it uploads. NOT WIRED: nothing imports this module, and the runner still reaches a developer only through its
denying effect gate.

It never reads an environment variable or a file and never writes a log. The key is handed in as a `Credential`, the
connection as a factory, GitHub as the existing read-only reader. Every failure is a fixed code. Nothing is retried: the
provider offers no idempotency key, so a request whose outcome is unknown may have happened.

One adapter serves one job. It is both the runner's developer port (`prepare_source`, `start`, `cumulative_cents`,
`settled_cents`, `interrupt`, `revision_blocker`) and the artifact port `acc.agent` reads (`get_session` ...).

Endpoints and fields follow platform.claude.com/docs: api/beta/{environments,agents,sessions,sessions/events,files} and
managed-agents/{budgets,files}. See DEV_TRANSPORT.md beside this file for what is and is not proven."""
from __future__ import annotations

import hashlib
import http.client
import io
import json
import re
import socket
import ssl
import tarfile
import time
import urllib.parse

from . import agent
from .agent import AdapterDenied

HOST = "api.anthropic.com"
VERSION = "2026-10-21"
AGENTS_BETA = "managed-agents-2026-04-01"
BRANCH = "main"
MAX_JSON, MAX_REQUEST = 2_000_000, 4_000_000
MAX_SOURCE_FILES, MAX_SOURCE_BYTES = 400, 3_000_000
MAX_EVENT_PAGES, TIMEOUT_SECONDS, DEADLINE_SECONDS = 10, 20, 60
LISTINGS, LISTING_WAIT_SECONDS = 3, 2                     # output files can appear a few seconds after the session is idle
_ID = re.compile(r"[A-Za-z0-9_-]{1,80}")
_SHA1 = re.compile(r"[0-9a-f]{40}")
_CENTS = re.compile(r"0|[1-9][0-9]{0,8}")
_KEY = re.compile(r"[A-Za-z0-9_-]{20,300}")
_WORKSPACE = re.compile(r"wrkspc_[A-Za-z0-9]{8,60}")
_PLAIN = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")


def _need(ok, code):
    if not ok:
        raise AdapterDenied(code)


def _is_id(v):
    return type(v) is str and _ID.fullmatch(v) is not None


class Credential:
    """A workspace-scoped developer key with the facts required to use it. The expiry and the provider-side spend limit are
    ATTESTED by whoever supplies them: this code cannot read either from the provider. The workspace IS checked, against
    every response. A key without an expiry or a recorded limit is refused."""

    def __init__(self, key, *, expires_at, cap_cents, workspace_id):
        _need(type(key) is str and _KEY.fullmatch(key), "BAD_CREDENTIAL")
        _need(type(expires_at) is int and type(cap_cents) is int and expires_at > 0 and cap_cents > 0, "UNVERIFIED_CREDENTIAL")
        _need(type(workspace_id) is str and _WORKSPACE.fullmatch(workspace_id), "UNVERIFIED_CREDENTIAL")
        self._key, self.expires_at, self.cap_cents, self.workspace_id = key, expires_at, cap_cents, workspace_id

    def __repr__(self):
        return "Credential(redacted)"

    def header(self, now):
        _need(now < self.expires_at, "CREDENTIAL_EXPIRED")
        return "Bearer " + self._key


def https_connection():
    """The only production connection: one fixed host, verified TLS. http.client follows no redirect and reads no proxy."""
    return http.client.HTTPSConnection(HOST, timeout=TIMEOUT_SECONDS, context=ssl.create_default_context())


class _Deadline(io.RawIOBase):
    """The socket as http.client sees it, with one deadline for the whole call: every send and receive gets only the time
    left, so a slow drip cannot outlast it. No timer and no second thread (the coordinator must stay single-threaded)."""

    def __init__(self, sock, seconds):
        self._sock, self._end = sock, time.monotonic() + seconds

    def expired(self):
        return time.monotonic() >= self._end

    def _arm(self):
        left = self._end - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self._sock.settimeout(min(TIMEOUT_SECONDS, left))

    def readable(self):
        return True

    def readinto(self, b):
        self._arm()
        return self._sock.recv_into(b)

    def sendall(self, data):
        self._arm()
        self._sock.sendall(data)

    def makefile(self, *a, **k):
        return io.BufferedReader(self)

    def close(self):
        pass                                                # http.client closes early; the call closes the real socket


class Http:
    """One bounded request to the fixed host. `connect()` returns a fresh http.client connection."""

    def __init__(self, credential, connect, clock, deadline_seconds=DEADLINE_SECONDS):
        self.cred, self._connect, self._clock, self._deadline = credential, connect, clock, deadline_seconds

    def request(self, method, path, *, body=None, content_type=None, beta=False, limit=MAX_JSON):
        headers = {"Authorization": self.cred.header(self._clock()), "anthropic-version": VERSION,
                   "Accept-Encoding": "identity", "Connection": "close", "User-Agent": "acc-developer"}
        if beta:
            headers["anthropic-beta"] = AGENTS_BETA
        if body is not None:
            _need(len(body) <= MAX_REQUEST, "REQUEST_TOO_LARGE")
            headers["Content-Type"] = content_type
        conn, sock, bounded = None, None, None
        try:
            conn = self._connect()
            conn.connect()                                  # bounded by the connection's own timeout
            sock = conn.sock
            conn.sock = bounded = _Deadline(sock, self._deadline)
            conn.request(method, path, body=body, headers=headers)
            r = conn.getresponse()
            _need(not 300 <= r.status < 400, "REDIRECT_REFUSED")
            _need(r.status == 200, f"HTTP_{r.status}" if 100 <= r.status < 600 else "HTTP_0")
            _need(r.getheader("anthropic-workspace-id") == self.cred.workspace_id, "WRONG_WORKSPACE")
            _need((r.getheader("content-encoding") or "identity").lower() == "identity", "ENCODING_REFUSED")
            _need(r.chunked or r.length is not None, "UNFRAMED_BODY")    # otherwise a cut connection looks complete
            _need(r.length is None or r.length <= limit, "BODY_TOO_LARGE")
            out = bytearray()
            while True:
                part = r.read1(65536)
                if not part:
                    break
                out += part
                _need(len(out) <= limit, "BODY_TOO_LARGE")
            _need(not bounded.expired(), "TIMEOUT")
            _need(r.chunked or r.length == 0, "TRUNCATED_BODY")
            return bytes(out)
        except AdapterDenied:
            raise
        except Exception:  # noqa: BLE001  anything else may quote a header or the URL: fixed code, no chain
            raise AdapterDenied("TIMEOUT" if bounded is not None and bounded.expired() else "NETWORK") from None
        finally:
            if sock is not None:
                sock.close()
            if conn is not None:
                conn.close()

    def json(self, method, path, payload=None, *, beta=True, **kw):
        body = None if payload is None else json.dumps(payload, sort_keys=True).encode()
        if body is not None:
            kw.update(body=body, content_type="application/json")
        return _strict_object(self.request(method, path, beta=beta, **kw))


def _strict_object(raw):
    def pairs(items):
        d = dict(items)
        if len(d) != len(items):
            raise ValueError
        return d

    def constant(_):
        raise ValueError
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise AdapterDenied("BAD_RESPONSE") from None
    _need(type(obj) is dict, "BAD_RESPONSE")
    return obj


# --- source snapshot ----------------------------------------------------------------------------------------------

def _git_id(kind, data):
    return hashlib.sha1(kind + b" %d\x00" % len(data) + data, usedforsecurity=False).hexdigest()


def _tree_id(entries):
    """git's own tree hash of {path: (mode, blob sha)}. A listing with a file missing, added or changed cannot match."""
    root = {}
    for path, leaf in entries.items():
        node = root
        *dirs, name = path.split("/")
        for d in dirs:
            node = node.setdefault(d, {})
            _need(type(node) is dict, "BAD_SOURCE_TREE")
        _need(name not in node, "BAD_SOURCE_TREE")
        node[name] = leaf

    def build(node):
        rows = []
        for name, v in node.items():
            mode, sha, key = ("40000", build(v), name + "/") if type(v) is dict else (v[0], v[1], name)
            rows.append((key.encode(), f"{mode} {name}".encode() + b"\x00" + bytes.fromhex(sha)))
        return _git_id(b"tree", b"".join(row for _, row in sorted(rows)))
    return build(root)


def read_source(github, repo, base_sha):
    """The exact files of `base_sha`, which must be the tip of `main`: {path: (mode, bytes)}. `github` is the read-only
    reader of integration.http. Every blob and the whole tree are re-hashed here."""
    import base64
    _need(type(base_sha) is str and _SHA1.fullmatch(base_sha), "BAD_SOURCE_TREE")

    def get(path):
        got = github.json(f"/repos/{repo}/{path}")
        _need(type(got) is dict, "SOURCE_READ_FAILED")
        return got
    try:
        _need(get(f"git/ref/heads/{BRANCH}")["object"]["sha"] == base_sha, "SOURCE_BASE_MISMATCH")
        commit = get(f"git/commits/{base_sha}")
        tree_sha = commit["tree"]["sha"]
        _need(commit["sha"] == base_sha and type(tree_sha) is str and _SHA1.fullmatch(tree_sha), "SOURCE_READ_FAILED")
        tree = get(f"git/trees/{tree_sha}?recursive=1")
        _need(tree["truncated"] is False, "SOURCE_TOO_LARGE")
        entries, total = {}, 0
        for e in tree["tree"]:
            if e["type"] == "tree":
                continue
            path, mode, sha, size = e["path"], e["mode"], e["sha"], e["size"]
            _need(e["type"] == "blob" and mode in ("100644", "100755"), "SOURCE_SPECIAL_FILE")   # no link, no submodule
            _need(type(path) is str and _PLAIN.fullmatch(path) and not {".", "..", ".git"} & set(path.split("/"))
                  and len(path) <= 200 and path not in entries, "SOURCE_BAD_PATH")
            _need(type(sha) is str and _SHA1.fullmatch(sha) and type(size) is int and size >= 0, "SOURCE_READ_FAILED")
            total += size
            entries[path] = (mode, sha)
            _need(len(entries) <= MAX_SOURCE_FILES and total <= MAX_SOURCE_BYTES, "SOURCE_TOO_LARGE")
        _need(entries and _tree_id(entries) == tree_sha, "SOURCE_TREE_MISMATCH")
        files = {}
        for path, (mode, sha) in entries.items():
            blob = get(f"git/blobs/{sha}")
            _need(blob["encoding"] == "base64", "SOURCE_READ_FAILED")
            data = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
            _need(_git_id(b"blob", data) == sha, "SOURCE_BLOB_MISMATCH")
            files[path] = (mode, data)
        return files
    except AdapterDenied:
        raise
    except Exception:  # noqa: BLE001  missing field, wrong type, bad base64 or a transport error
        raise AdapterDenied("SOURCE_READ_FAILED") from None


def archive(files):
    """A deterministic tar: the same files always give the same bytes."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(files):
            mode, data = files[path]
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), 0o755 if mode == "100755" else 0o644
            try:
                tar.addfile(info, io.BytesIO(data))
            except ValueError:
                raise AdapterDenied("SOURCE_BAD_PATH") from None
    return out.getvalue()


# --- the adapter ---------------------------------------------------------------------------------------------------

class DeveloperAdapter:
    def __init__(self, http_, github, job, job_id, clock, *, session_cap_cents, waiter):
        _need(_is_id(job_id), "BAD_JOB_ID")
        _need(type(session_cap_cents) is int and session_cap_cents > 0, "BAD_SESSION_CAP")
        self.http, self.github, self.job, self.job_id, self.clock, self.waiter = http_, github, job, job_id, clock, waiter
        self.cap = min(job.budget_cents, session_cap_cents)    # pass the runner's develop reservation as the session cap
        self._source, self._started, self._outputs = None, False, {}
        self.binding = {"acc_job": job_id, "acc_repo": job.repository.lower(), "acc_base": job.base_sha,
                        "acc_contract": job.sha256()}

    def _job(self, job_id, job):
        _need(job_id == self.job_id and job.sha256() == self.binding["acc_contract"], "WRONG_JOB")
        cred = self.http.cred
        _need(self.cap <= cred.cap_cents, "OVER_CREDENTIAL_CAP")
        _need(self.clock() + job.timeout_minutes * 60 < cred.expires_at, "CREDENTIAL_EXPIRES_TOO_SOON")

    # -- developer port -------------------------------------------------------------------------------------------

    def prepare_source(self, job_id, job):
        self._job(job_id, job)
        files = read_source(self.github, job.repository.lower(), job.base_sha)
        data = archive(files)
        probe = next((p for p in sorted(files) if _PLAIN.fullmatch(p)), None)
        keep = max(3600, job.timeout_minutes * 60 + 3600)       # the provider removes the upload by itself
        mark = "acc" + hashlib.sha256(data).hexdigest()
        _need(mark.encode() not in data, "SOURCE_BAD_PATH")
        body = (f"--{mark}\r\nContent-Disposition: form-data; name=\"expires_in_seconds\"\r\n\r\n{keep}\r\n"
                f"--{mark}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"source.tar\"\r\n"
                f"Content-Type: application/x-tar\r\n\r\n").encode() + data + f"\r\n--{mark}--\r\n".encode()
        got = _strict_object(self.http.request("POST", "/v1/files", body=body,
                                               content_type=f"multipart/form-data; boundary={mark}"))
        _need(_is_id(got.get("id")) and got.get("size_bytes") == len(data), "BAD_RESPONSE")
        self._source = {"base_sha": job.base_sha, "archive_sha256": hashlib.sha256(data).hexdigest(), "file_id": got["id"],
                        "probe_path": probe, "probe_sha256": hashlib.sha256(files[probe][1]).hexdigest(),
                        "files": len(files)}
        return dict(self._source)

    def start(self, job_id, job, source=None):
        """Environment, agent, then the one paid call. Once only, whatever happens. The returned cost is the whole session
        cap, not a measurement: a new session's spend is not yet known, so the worst case stays counted."""
        self._job(job_id, job)
        _need(not self._started, "ALREADY_STARTED")
        self._started = True
        _need(type(source) is dict and source.get("base_sha") == job.base_sha and _is_id(source.get("file_id")),
              "BAD_SOURCE")
        spec = agent.build_specs(job, job_id, source["file_id"],
                                 {"path": source["probe_path"], "sha256": source["probe_sha256"]})
        spec["session"]["budget"]["max_list_cost"]["amount"] = str(self.cap)
        env = self.http.json("POST", "/v1/environments", {"name": f"acc-{job_id}", "config": spec["environment"]})
        self._check_environment(env)
        made = self.http.json("POST", "/v1/agents", spec["agent"])
        self._check_agent(made, spec["agent"])
        session = self.http.json("POST", "/v1/sessions", {
            **spec["session"], "environment_id": env["id"], "metadata": dict(self.binding),
            "agent": {"type": "agent", "id": made["id"], "version": made["version"]}})
        _need(_is_id(session.get("id")), "BAD_RESPONSE")
        try:
            self._check_session(session, session["id"])
            _need(session["environment_id"] == env["id"] and session["agent"]["id"] == made["id"]
                  and session["budget"]["max_list_cost"] == {"amount": str(self.cap), "currency": "USD"}
                  and [(r["type"], r["file_id"]) for r in session["resources"]] == [("file", source["file_id"])],
                  "SESSION_MISMATCH")
        except Exception:  # noqa: BLE001  it may already be running: one interrupt, then report
            self._try_interrupt(session["id"])
            raise AdapterDenied("SESSION_MISMATCH") from None
        return {"session_id": session["id"], "cost_cents": self.cap}

    def _check_environment(self, env):
        config = env.get("config")
        net = config.get("networking") if type(config) is dict else None
        _need(_is_id(env.get("id")) and type(net) is dict and config.get("type") == "cloud" and net.get("type") == "limited"
              and net.get("allowed_hosts") == [] and net.get("allow_package_managers") is False
              and net.get("allow_mcp_servers") is False, "ENVIRONMENT_MISMATCH")

    def _check_agent(self, made, wanted):
        model, tools = made.get("model"), made.get("tools")
        model = model.get("id") if type(model) is dict else model
        _need(_is_id(made.get("id")) and type(made.get("version")) is int and model == wanted["model"]
              and type(tools) is list and all(type(t) is dict for t in tools) and not made.get("mcp_servers")
              and not made.get("skills") and not made.get("multiagent"), "AGENT_MISMATCH")
        _need(sorted(str(t.get("type")) for t in tools) == ["agent_toolset_20260401", "custom"], "AGENT_MISMATCH")
        for t in tools:
            if t["type"] == "custom":
                _need(t.get("name") == agent.TOOL_NAME, "AGENT_MISMATCH")
            else:
                off = {c.get("name") for c in t.get("configs") or [] if type(c) is dict and c.get("enabled") is False}
                _need({"web_fetch", "web_search"} <= off, "AGENT_MISMATCH")

    def _check_session(self, s, sid):
        _need(s.get("id") == sid and s.get("metadata") == self.binding, "WRONG_SESSION")
        _need(s.get("status") in ("idle", "running", "rescheduling", "terminated"), "BAD_RESPONSE")

    def _session(self, sid):
        _need(_is_id(sid), "BAD_SESSION_ID")
        s = self.http.json("GET", f"/v1/sessions/{sid}")
        self._check_session(s, sid)
        return s

    @staticmethod
    def _cents(session):
        """The provider's list cost, plus one cent because it is rounded. Anything else is unknown, never zero."""
        usage = session.get("usage")
        cost = usage.get("list_cost") if type(usage) is dict else None
        _need(type(cost) is dict and cost.get("currency") == "USD" and type(cost.get("amount")) is str
              and _CENTS.fullmatch(cost["amount"]), "USAGE_UNREADABLE")
        return int(cost["amount"]) + 1

    def cumulative_cents(self, sid):
        s = self._session(sid)
        _need(s["status"] not in ("running", "rescheduling"), "NOT_IDLE")
        if s["status"] == "idle":
            why = (agent._latest_idle(self.list_events(sid)) or {}).get("stop_reason")
            why = why.get("type") if type(why) is dict else None
            _need(why != "budget_reached", "BUDGET_PAUSED")
            _need(why != "requires_action", "GUIDANCE_PENDING")
            _need(why == "end_turn", "NOT_IDLE")                # an unknown or missing reason is not a finished turn
        return self._cents(s)

    def settled_cents(self, sid):
        try:
            s = self._session(sid)
            return self._cents(s) if s["status"] in ("idle", "terminated") else None
        except AdapterDenied:
            return None

    def interrupt(self, sid):
        self.send_events(sid, [{"type": "user.interrupt"}])

    def _try_interrupt(self, sid):
        try:
            self.interrupt(sid)
        except AdapterDenied:
            pass

    def revision_blocker(self, sid):
        return "REVISE_NOT_SUPPORTED"                          # this increment starts one turn and collects it

    def revise(self, sid, findings):
        raise AdapterDenied("REVISE_NOT_SUPPORTED")

    # -- the artifact port acc.agent reads ---------------------------------------------------------------------------

    def get_session(self, sid):
        return {"status": self._session(sid)["status"]}

    def list_events(self, sid):
        _need(_is_id(sid), "BAD_SESSION_ID")
        events, page = [], None
        for _ in range(MAX_EVENT_PAGES):
            query = {"limit": "100", "order": "asc", **({"page": page} if page else {})}
            got = self.http.json("GET", f"/v1/sessions/{sid}/events?{urllib.parse.urlencode(query)}")
            batch, page = got.get("data"), got.get("next_page")
            _need(type(batch) is list and all(type(e) is dict for e in batch), "BAD_RESPONSE")
            events += batch
            if page is None:
                return events
            _need(type(page) is str and 0 < len(page) <= 500, "BAD_RESPONSE")
        raise AdapterDenied("TOO_MANY_EVENTS")

    def send_events(self, sid, events):
        _need(_is_id(sid) and type(events) is list and 1 <= len(events) <= 2, "SEND_SHAPE")
        for e in events:
            agent.check_outbound(e)
        self.http.json("POST", f"/v1/sessions/{sid}/events", {"events": events})

    def list_files(self, scope_id):
        """The session's output files. Mounted inputs are listed too, marked not downloadable, and are left out."""
        self._session(scope_id)                                # only this job's session
        for attempt in range(LISTINGS):
            got = self.http.json("GET", "/v1/files?" + urllib.parse.urlencode({"scope_id": scope_id, "limit": "100"}))
            data = got.get("data")
            _need(type(data) is list and all(type(f) is dict for f in data) and got.get("next_page") is None,
                  "BAD_RESPONSE")
            outputs = [f for f in data if f.get("downloadable") is True]
            if len(outputs) >= len(agent.ARTIFACTS) or attempt == LISTINGS - 1:
                break
            self.waiter(LISTING_WAIT_SECONDS)
        for f in outputs:
            _need(f.get("scope") == {"type": "session", "id": scope_id} and _is_id(f.get("id")), "WRONG_FILE_SCOPE")
        self._outputs = {f["id"]: f.get("size_bytes") for f in outputs}
        return [{"id": f["id"], "filename": f.get("filename"), "size_bytes": f.get("size_bytes")} for f in outputs]

    def download_file(self, file_id, max_bytes):
        _need(file_id in self._outputs, "UNLISTED_FILE")       # only what this session's own listing named
        _need(type(max_bytes) is int and 0 < max_bytes <= MAX_JSON, "BAD_LIMIT")
        return self.http.request("GET", f"/v1/files/{file_id}/content", limit=max_bytes)
