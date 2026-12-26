"""The developer connection: a client for the provider's Managed Agents and Files endpoints, and the source snapshot it
uploads. NOT WIRED: nothing imports this module, and the runner still reaches a developer only through its denying gate.

It never reads an environment variable and never writes a log. The key is handed in as a `Credential`, the connection as a
factory, GitHub as the existing read-only reader, the approved file list as a manifest, and the durable record as a
`Journal`. Every failure is a fixed code. Every step that changes something at the provider is recorded before it is sent
and never sent twice: an intent without a result stays unresolved for a person.

One adapter serves one job. It is both the runner's developer port (`prepare_source`, `start`, `cumulative_cents`,
`settled_cents`, `interrupt`, `revision_blocker`) and the artifact port `acc.agent` reads (`get_session` ...).

Endpoints and fields follow platform.claude.com/docs: api/beta/{environments,agents,sessions,sessions/events,files},
managed-agents/{budgets,files} and manage-claude/api-keys. See DEV_TRANSPORT.md for what is and is not proven."""
from __future__ import annotations

import base64
import hashlib
import http.client
import io
import json
import re
import socket
import sqlite3
import ssl
import tarfile
import time
import urllib.parse
from dataclasses import dataclass, replace

from . import agent
from .agent import AdapterDenied

HOST = "api.anthropic.com"
VERSION = "2026-10-21"
AGENTS_BETA = "managed-agents-2026-04-01"
BRANCH = "main"
# The protected gate: the check the ruleset requires, and the one app that may post it. The approval of a manifest is that
# check on the pull request that added it.
GATE_APP_ID, GATE_CHECK = 6302518, "acc/gate"
MANIFEST_DIR, MANIFEST_SCHEMA, MAX_MANIFEST_BYTES = "acc/manifests", "acc.source.v1", 16_384
MAX_JSON, MAX_REQUEST = 2_000_000, 4_000_000
MAX_SOURCE_FILES, MAX_SOURCE_BYTES, MAX_FILE_BYTES, MAX_TREE_ENTRIES = 100, 1_000_000, 200_000, 2_000
MAX_EVENT_PAGES, TIMEOUT_SECONDS, DEADLINE_SECONDS = 10, 20, 60
LISTINGS, LISTING_WAIT_SECONDS = 3, 2                     # output files can appear a few seconds after the session is idle
_ID = re.compile(r"[A-Za-z0-9_-]{1,80}")
_SHA1 = re.compile(r"[0-9a-f]{40}")
_CENTS = re.compile(r"0|[1-9][0-9]{0,8}")
_KEY = re.compile(r"[A-Za-z0-9_-]{20,300}")
_WORKSPACE = re.compile(r"wrkspc_[A-Za-z0-9]{8,60}")
_PLAIN = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")
_SENSITIVE = re.compile(r"(?i)(^\.|secret|credential|passw|private|token|id_[rd]sa|id_ed25519|"
                        r"\.(pem|key|p12|pfx|jks|keystore|der|crt|env|zip|gz|tgz|tar|bz2|xz|7z|bin|exe|so|pyc|db|sqlite3?)$)")
MAX_LINE = 2_000
_TOOLS = ("bash", "edit", "read", "write", "glob", "grep", "web_fetch", "web_search")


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

    def request(self, method, path, *, body=None, content_type=None, beta=False, limit=MAX_JSON, admit=None):
        """A request that is not a GET must name its last check: `admit()` runs after the connection is up and immediately
        before the request is written, and raises to refuse it. Nothing can stop bytes already being written."""
        _need(method == "GET" or callable(admit), "NO_SEND_CHECK")
        headers = {"Authorization": self.cred.header(self._clock()), "anthropic-version": VERSION,
                   "anthropic-workspace-id": self.cred.workspace_id,      # named BEFORE the server does anything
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
            if admit is not None:
                admit()                                      # nothing slow comes between this and the write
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
        body = None if payload is None else _encode(payload)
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


def approved_manifest(manifest, job):
    """The files a person or an independent reviewer approved to leave the repository for this exact job and base:
    {"contract_sha256", "base_sha", "files": {path: git blob sha}}. This module never derives or widens it."""
    _need(type(manifest) is dict and set(manifest) == {"contract_sha256", "base_sha", "files"}
          and manifest["contract_sha256"] == job.sha256() and manifest["base_sha"] == job.base_sha, "BAD_MANIFEST_BINDING")
    files = manifest["files"]
    _need(type(files) is dict and 0 < len(files) <= MAX_SOURCE_FILES, "BAD_SOURCE_MANIFEST")
    for path, sha in files.items():
        _need(type(path) is str and _PLAIN.fullmatch(path) and len(path) <= 200 and type(sha) is str
              and _SHA1.fullmatch(sha), "BAD_SOURCE_MANIFEST")
        _need(not any(_SENSITIVE.search(part) for part in path.split("/")), "SENSITIVE_PATH")
    return dict(files)


def _screen(data):
    """Refuse what cannot be read and what looks like a secret. A pattern scan proves nothing: the approval does."""
    _need(b"\x00" not in data, "OPAQUE_SOURCE")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise AdapterDenied("OPAQUE_SOURCE") from None
    _need(all(len(line) <= MAX_LINE for line in text.split("\n")), "OPAQUE_SOURCE")
    _need(not agent.contains_secret(text), "SECRET_IN_SOURCE")


def _get(github, repo, path):
    got = github.json(f"/repos/{repo}/{path}")
    _need(type(got) is dict, "SOURCE_READ_FAILED")
    return got


def _commit(github, repo, sha):
    """(tree sha, parent shas)."""
    got = _get(github, repo, f"git/commits/{sha}")
    tree = got["tree"]["sha"]
    _need(got["sha"] == sha and type(tree) is str and _SHA1.fullmatch(tree), "SOURCE_READ_FAILED")
    return tree, [p["sha"] for p in got.get("parents", [])]


def _listing(github, repo, tree_sha):
    """{path: (mode, blob sha)} and {path: size} of the whole tree, proven by re-hashing it."""
    tree = _get(github, repo, f"git/trees/{tree_sha}?recursive=1")
    _need(tree["truncated"] is False, "SOURCE_TOO_LARGE")
    entries, sizes = {}, {}
    for e in tree["tree"]:
        if e["type"] == "tree":
            continue
        path, mode, sha = e["path"], e["mode"], e["sha"]
        _need(e["type"] == "blob" and mode in ("100644", "100755"), "SOURCE_SPECIAL_FILE")   # no link, no submodule
        _need(type(path) is str and _PLAIN.fullmatch(path) and not {".", "..", ".git"} & set(path.split("/"))
              and len(path) <= 200 and path not in entries, "SOURCE_BAD_PATH")
        _need(type(sha) is str and _SHA1.fullmatch(sha), "SOURCE_READ_FAILED")
        entries[path], sizes[path] = (mode, sha), e["size"]
        _need(len(entries) <= MAX_TREE_ENTRIES, "SOURCE_TOO_LARGE")
    _need(entries and _tree_id(entries) == tree_sha, "SOURCE_TREE_MISMATCH")
    return entries, sizes


def _blob(github, repo, sha, limit):
    blob = _get(github, repo, f"git/blobs/{sha}")
    _need(blob["encoding"] == "base64" and type(blob["content"]) is str and len(blob["content"]) <= 2 * limit,
          "SOURCE_TOO_LARGE")
    data = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
    _need(len(data) <= limit, "SOURCE_TOO_LARGE")
    _need(_git_id(b"blob", data) == sha, "SOURCE_BLOB_MISMATCH")
    return data


# --- authenticated admission of the files that may leave --------------------------------------------------------------

def contract_digest(job):
    """The contract without `base_sha`: an approval committed INTO the base cannot name the commit that contains it. The
    base and its tree are bound by that containment and recorded in the admission."""
    body = {k: v for k, v in job.canonical().items() if k != "base_sha"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Admitted:
    """What `authenticate` established. Only it makes one (an in-process convention, not a defence against hostile code)."""
    job_id: str
    contract: str
    base_sha: str
    tree_sha: str
    head_sha: str
    check_id: int
    manifest_blob: str
    workspace: str
    epoch: int
    files: tuple                       # ((path, blob sha, size), ...)

    @property
    def digest(self):
        return hashlib.sha256(json.dumps(list(vars(self).values()), separators=(",", ":")).encode()).hexdigest()

    def manifest(self, job):
        return {"contract_sha256": job.sha256(), "base_sha": self.base_sha, "files": {p: s for p, s, _ in self.files}}


def authenticate(github, job, job_id, workspace_id):
    """Read-only. The approval is a file the protected app-pinned gate let into `main`, not a value a caller supplies:

    base = tip of main = a merge commit of exactly two parents whose tree is that of the merged head; the only change from
    the first parent is the added `acc/manifests/<job>.json`; and every `acc/gate` check the pinned gate app has on that
    head succeeded. No source blob is read here. A later commit on main voids it; a success check cannot be withdrawn."""
    _need(_is_id(job_id), "BAD_JOB_ID")
    repo, base, path = job.repository.lower(), job.base_sha, f"{MANIFEST_DIR}/{job_id}.json"
    try:
        _need(_get(github, repo, f"git/ref/heads/{BRANCH}")["object"]["sha"] == base, "SOURCE_BASE_MISMATCH")
        tree, parents = _commit(github, repo, base)
        _need(len(parents) == 2 and all(type(p) is str and _SHA1.fullmatch(p) for p in parents), "UNAPPROVED_BASE")
        parent, head = parents
        _need(_commit(github, repo, head)[0] == tree, "UNAPPROVED_BASE")
        got = _get(github, repo, f"commits/{head}/check-runs?filter=all&per_page=100")   # not only the latest
        runs = got["check_runs"]
        _need(type(runs) is list and got["total_count"] == len(runs) <= 100, "GATE_UNKNOWN")
        ours = [r for r in runs if r["app"]["id"] == GATE_APP_ID and r["name"] == GATE_CHECK]
        _need(ours and all(r["status"] == "completed" and r["conclusion"] == "success" and r["head_sha"] == head
                           and type(r["id"]) is int for r in ours), "GATE_NOT_PASSED")
        entries, sizes = _listing(github, repo, tree)
        _need(path in entries and entries[path][0] == "100644", "NO_MANIFEST")
        before, _ = _listing(github, repo, _commit(github, repo, parent)[0])
        _need(path not in before and {**before, path: entries[path]} == entries, "APPROVAL_NOT_SPECIFIC")
        doc = _strict_object(_blob(github, repo, entries[path][1], MAX_MANIFEST_BYTES))
        _need(set(doc) == {"schema", "job", "repository", "workspace", "epoch", "contract", "files"}
              and doc["schema"] == MANIFEST_SCHEMA and doc["job"] == job_id and doc["repository"] == repo
              and doc["workspace"] == workspace_id and doc["contract"] == contract_digest(job)
              and type(doc["epoch"]) is int and doc["epoch"] >= 1, "BAD_MANIFEST_BINDING")
        files = doc["files"]
        _need(type(files) is dict and all(type(v) is dict and set(v) == {"blob", "size"} and type(v["size"]) is int
                                          for v in files.values()), "BAD_SOURCE_MANIFEST")
        approved_manifest({"contract_sha256": job.sha256(), "base_sha": base,
                           "files": {p: v["blob"] for p, v in files.items()}}, job)
        _need(path not in files, "BAD_SOURCE_MANIFEST")
        for p, v in files.items():
            _need(entries.get(p, ("", ""))[1] == v["blob"], "MANIFEST_MISMATCH")
            _need(sizes[p] == v["size"], "SOURCE_SIZE_MISMATCH")
        return Admitted(job_id, job.sha256(), base, tree, head, max(r["id"] for r in ours), entries[path][1], workspace_id,
                        doc["epoch"], tuple(sorted((p, v["blob"], v["size"]) for p, v in files.items())))
    except AdapterDenied:
        raise
    except Exception:  # noqa: BLE001  anything missing, mistyped or unreadable is a refusal
        raise AdapterDenied("SOURCE_READ_FAILED") from None


def read_source(github, repo, base_sha, approved):
    """The approved files of `base_sha`, which must be the tip of `main`: {path: (mode, bytes)}. The whole tree is
    re-hashed, so each approved path is proven to be that blob; only approved blobs are fetched. `github` is the read-only
    reader of integration.http. Sizes are measured on the decoded bytes, never taken from the listing."""
    _need(type(base_sha) is str and _SHA1.fullmatch(base_sha), "BAD_SOURCE_TREE")

    try:
        _need(_get(github, repo, f"git/ref/heads/{BRANCH}")["object"]["sha"] == base_sha, "SOURCE_BASE_MISMATCH")
        entries, sizes = _listing(github, repo, _commit(github, repo, base_sha)[0])
        _need(all(entries.get(p, ("", ""))[1] == sha for p, sha in approved.items()), "MANIFEST_MISMATCH")
        files, total = {}, 0
        for path in sorted(approved):
            mode, sha = entries[path]
            data = _blob(github, repo, sha, MAX_FILE_BYTES)
            total += len(data)
            _need(total <= MAX_SOURCE_BYTES, "SOURCE_TOO_LARGE")
            _need(type(sizes[path]) is int and sizes[path] == len(data), "SOURCE_SIZE_MISMATCH")
            _screen(data)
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


# --- durable record -------------------------------------------------------------------------------------------------

class Journal:
    """Create-only records, one per (job, step), flushed before the caller goes on. It is created once and never on open:
    a missing file stops everything. NOT covered: restoring the file to an earlier moment."""

    def __init__(self, path):
        self._uri = "file:" + urllib.parse.quote(str(path)) + "?mode=rw"
        self._run("select count(*) from receipts")

    @classmethod
    def initialise(cls, path):
        db = sqlite3.connect(str(path))
        try:
            with db:
                db.execute("create table receipts(job text, step text, body text not null, primary key(job, step))")
        except sqlite3.Error:
            raise AdapterDenied("JOURNAL_UNAVAILABLE") from None
        finally:
            db.close()
        return cls(path)

    def _run(self, sql, args=()):
        try:
            db = sqlite3.connect(self._uri, uri=True, timeout=5, isolation_level=None)
            try:
                db.execute("pragma synchronous=full")
                return db.execute(sql, args).fetchone()
            finally:
                db.close()
        except sqlite3.IntegrityError:
            raise AdapterDenied("ALREADY_RECORDED") from None
        except sqlite3.Error:
            raise AdapterDenied("JOURNAL_UNAVAILABLE") from None

    def get(self, job, step):
        row = self._run("select body from receipts where job=? and step=?", (job, step))
        return None if row is None else _strict_object(row[0].encode())

    def put(self, job, step, body):
        self._run("insert into receipts values (?,?,?)", (job, step, json.dumps(body, sort_keys=True)))

    note = put

    def identity(self, job):
        got = (self.get(job, step) for step in ("session", "verified"))
        return [(g.get("scope"), g.get("value")) for g in got if type(g) is dict]


class StoreJournal:
    """The same port over the job store (the witnessed one in the coordinator): the intent is fenced by the lease and epoch,
    denied after a stop and, when witnessed, bound into the chain before the request is written. `lease` returns the
    holder's current lease; without one nothing can be written, while records can still be read."""

    def __init__(self, store, clock, lease):
        self.store, self.clock, self.lease, self._sent = store, clock, lease, {}

    def _lease(self, job):
        got = self.lease()
        _need(got is not None and got.job_id == job, "NOT_CLAIMED")
        return got

    def get(self, job, step):
        intended = step.startswith("intent:")
        got = self.store.send_record(job, step.removeprefix("intent:"))
        return None if got is None else got[0 if intended else 1]

    def put(self, job, step, body):
        lease, name = self._lease(job), step.removeprefix("intent:")
        if step.startswith("intent:"):
            self.store.send_intent(lease, self.clock, name, body)
            self._sent[name] = body
        else:                                                  # an answer: only onto the intent this instance sent
            self.store.send_receipt(lease, self.clock, name, body, intent=self._sent.get(name, {}))

    def note(self, job, step, body):
        self.store.send_note(self._lease(job), self.clock, step, body)

    def identity(self, job):
        return self.store.send_identity(job)


def _encode(payload):
    return json.dumps(payload, sort_keys=True).encode()


# --- the adapter ---------------------------------------------------------------------------------------------------

class DeveloperAdapter:
    def __init__(self, http_, github, job, job_id, clock, *, journal, admitted, session_cap_cents, waiter, may_send):
        _need(_is_id(job_id), "BAD_JOB_ID")
        _need(type(session_cap_cents) is int and session_cap_cents > 0, "BAD_SESSION_CAP")
        self.http, self.github, self.job, self.job_id, self.clock, self.waiter = http_, github, job, job_id, clock, waiter
        _need(type(admitted) is Admitted and admitted.job_id == job_id and admitted.contract == job.sha256()
              and admitted.workspace == http_.cred.workspace_id, "NOT_ADMITTED_SOURCE")
        self.journal, self.admitted = journal, admitted
        self.approved, self.manifest_epoch = admitted.manifest(job)["files"], admitted.epoch
        _need(callable(may_send), "NO_SEND_CHECK")
        self.may_send = may_send                               # the runner's `may_send`: None means this change may be sent
        self.cap = min(job.budget_cents, session_cap_cents)    # pass the runner's develop reservation as the session cap
        self._outputs = {}
        self._created, self._message, self._stopped = None, None, False   # what only this process knows
        self.binding = {"acc_job": job_id, "acc_repo": job.repository.lower(), "acc_base": job.base_sha,
                        "acc_contract": job.sha256()}
        self._scope = {"contract": job.sha256(), "workspace": http_.cred.workspace_id,
                       "manifest": admitted.digest}

    def _job(self, job_id, job):
        _need(job_id == self.job_id and job.sha256() == self.binding["acc_contract"], "WRONG_JOB")
        cred = self.http.cred
        _need(self.cap <= cred.cap_cents, "OVER_CREDENTIAL_CAP")
        _need(self.clock() + job.timeout_minutes * 60 < cred.expires_at, "CREDENTIAL_EXPIRES_TOO_SOON")

    def _record(self, step):
        """A stored receipt, only if it was written for this contract, workspace and manifest."""
        got = self.journal.get(self.job_id, step)
        if got is None:
            return None
        _need(type(got) is dict and got.get("scope") == self._scope, "RECEIPT_MISMATCH")
        return got.get("value")

    def _intend(self, step, method, path, body):
        """Durably, before the request is written: exactly which request is about to be made."""
        request = {"method": method, "path": path, "body_sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}
        intent = {"scope": self._scope, "value": True, "request": request}
        self.journal.put(self.job_id, "intent:" + step, intent)
        return step, intent

    def _readmit(self):
        """The approval is established again, live, before source is read and before the first resource is created."""
        fresh = authenticate(self.github, self.job, self.job_id, self.http.cred.workspace_id)
        _need(fresh.digest == self.admitted.digest, "STALE_MANIFEST")

    def _keep(self, step, value):
        self.journal.put(self.job_id, step, {"scope": self._scope, "value": value})

    def _admit(self, send):
        """The last check of one change, run by the transport after it has connected and immediately before it writes: the
        approval read again from GitHub, then the runner's one durable admission of this exact recorded request. Nothing
        slow follows. A change on either side after its own read is not seen. Never used for the interrupt."""
        def check():
            self._readmit()
            try:
                ok = self.may_send(send) is None
            except Exception:  # noqa: BLE001  a check that cannot be completed is a refusal
                ok = False
            _need(ok, "SEND_DENIED")
            if send[0] == "message":
                self._message = True                           # from here the paid turn may have been accepted
        return check

    def _preflight(self):
        """A read before any write: the server must answer for the named workspace."""
        self.http.json("GET", "/v1/files?limit=1", beta=False)

    # -- developer port -------------------------------------------------------------------------------------------

    def prepare_source(self, job_id, job):
        """Upload the approved files once. A second call returns the recorded receipt; an upload whose outcome is unknown
        stays unresolved."""
        self._job(job_id, job)
        done = self._record("source")
        if done is not None:
            return dict(done["receipt"])
        _need(self._record("intent:source") is None, "UNRESOLVED_SOURCE")
        self._readmit()
        files = read_source(self.github, job.repository.lower(), job.base_sha, self.approved)
        _need(all(len(files[p][1]) == size for p, _, size in self.admitted.files), "SOURCE_SIZE_MISMATCH")
        data = archive(files)
        probe = sorted(files)[0]
        keep = max(3600, job.timeout_minutes * 60 + 3600)       # the provider removes the upload by itself
        mark = "acc" + hashlib.sha256(data).hexdigest()
        _need(mark.encode() not in data, "SOURCE_BAD_PATH")
        body = (f"--{mark}\r\nContent-Disposition: form-data; name=\"expires_in_seconds\"\r\n\r\n{keep}\r\n"
                f"--{mark}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"source.tar\"\r\n"
                f"Content-Type: application/x-tar\r\n\r\n").encode() + data + f"\r\n--{mark}--\r\n".encode()
        self._preflight()
        sent = self._intend("source", "POST", "/v1/files", body)
        got = _strict_object(self.http.request("POST", "/v1/files", body=body, admit=self._admit(sent),
                                               content_type=f"multipart/form-data; boundary={mark}"))
        _need(_is_id(got.get("id")) and got.get("size_bytes") == len(data), "BAD_RESPONSE")
        receipt = {"base_sha": job.base_sha, "archive_sha256": hashlib.sha256(data).hexdigest(), "file_id": got["id"],
                   "probe_path": probe, "probe_sha256": hashlib.sha256(files[probe][1]).hexdigest(), "files": len(files)}
        self._keep("source", {"receipt": receipt, "bytes": len(data)})   # the runner takes the receipt's keys only
        return dict(receipt)

    def start(self, job_id, job, source=None):
        """Create an inert session (no message, so nothing is spent), read environment, agent and session back and check
        them exactly, and only then send the one message that starts paid work. The returned cost is the whole session cap:
        spend is not yet known, so the worst case stays counted."""
        self._job(job_id, job)
        stored = self._record("source") or {}
        receipt = stored.get("receipt")
        _need(receipt is not None and type(source) is dict and source == receipt
              and type(source.get("files")) is int, "SOURCE_RECEIPT_MISMATCH")
        _need(self._record("intent:environment") is None, "ALREADY_STARTED")
        spec = agent.build_specs(job, job_id, receipt["file_id"],
                                 {"path": receipt["probe_path"], "sha256": receipt["probe_sha256"]})
        spec["environment"]["networking"]["allow_mcp_servers"] = False
        spec["session"]["budget"]["max_list_cost"]["amount"] = str(self.cap)
        first = spec["session"].pop("initial_events")          # held back until everything below has been checked
        self._readmit()
        self._preflight()
        held = self.http.json("GET", f"/v1/files/{receipt['file_id']}", beta=False)
        size = held.get("size_bytes")                          # metadata only: it does not prove the stored content
        _need(held.get("id") == receipt["file_id"] and type(size) is int and size == stored.get("bytes"),
              "SOURCE_RECEIPT_MISMATCH")

        def create(step, path, body):
            sent = self._intend(step, "POST", path, _encode(body))
            got = self.http.json("POST", path, body, admit=self._admit(sent))
            _need(_is_id(got.get("id")), "BAD_RESPONSE")
            if step == "session":
                self._created = got["id"]                      # known here even if it cannot be recorded
            self._keep(step, got["id"])
            return got["id"]
        env = create("environment", "/v1/environments", {"name": f"acc-{job_id}", "config": spec["environment"]})
        self._check_environment(self.http.json("GET", f"/v1/environments/{env}"), env, spec["environment"])
        made = create("agent", "/v1/agents", spec["agent"])
        read = self.http.json("GET", f"/v1/agents/{made}")
        version = read.get("version")
        self._check_agent(read, made, version, spec["agent"])
        sid = create("session", "/v1/sessions", {**spec["session"], "environment_id": env, "metadata": dict(self.binding),
                                                 "agent": {"type": "agent", "id": made, "version": version}})
        s = self.http.json("GET", f"/v1/sessions/{sid}")
        self._check_session(s, sid)
        self._check_agent(s.get("agent"), made, version, spec["agent"])
        mounts = s.get("resources")
        _need(s["status"] == "idle" and s.get("environment_id") == env and not s.get("vault_ids")
              and s.get("budget") == {"type": "limit", "max_list_cost": {"amount": str(self.cap), "currency": "USD"}}
              and type(mounts) is list and len(mounts) == 1 and type(mounts[0]) is dict
              and mounts[0].get("type") == "file" and mounts[0].get("file_id") == receipt["file_id"]
              and mounts[0].get("mount_path") in (agent.SOURCE_MOUNT, agent.SOURCE_ARCHIVE), "SESSION_MISMATCH")
        _need(self._cents(s) == 1, "SESSION_NOT_INERT")        # a reported list cost of exactly zero, plus the margin
        _need(self._record("session") == sid, "JOURNAL_MISMATCH")     # a local fact, only over the recorded session
        self.journal.note(self.job_id, "verified", {"scope": self._scope, "value": sid})
        events = f"/v1/sessions/{sid}/events"
        self._message = False                                  # nothing written until the last check passes
        sent = self._intend("message", "POST", events, _encode({"events": first}))
        self.http.json("POST", events, {"events": first}, admit=self._admit(sent))
        self._keep("message", True)                            # the answer, associated with that intent
        return {"session_id": sid, "cost_cents": self.cap}

    def _check_environment(self, env, eid, wanted):
        config = env.get("config")
        _need(env.get("id") == eid and type(config) is dict and config.get("type") == "cloud"
              and config.get("networking") == wanted["networking"]
              and not any((config.get("packages") or {}).get(k) for k in ("apt", "cargo", "gem", "go", "npm", "pip")),
              "ENVIRONMENT_MISMATCH")

    def _check_agent(self, got, aid, version, wanted):
        _need(type(got) is dict and got.get("id") == aid and type(version) is int and got.get("version") == version,
              "AGENT_MISMATCH")
        model, tools = got.get("model"), got.get("tools")
        if type(model) is dict:
            _need(model.get("speed") in (None, "standard"), "AGENT_MISMATCH")
            model = model.get("id")
        _need(model == wanted["model"] and got.get("system") == wanted["system"] and not got.get("mcp_servers")
              and not got.get("skills") and not got.get("multiagent") and type(tools) is list
              and all(type(t) is dict for t in tools)
              and sorted(str(t.get("type")) for t in tools) == ["agent_toolset_20260401", "custom"], "AGENT_MISMATCH")
        for t in tools:
            if t["type"] == "custom":
                _need(t == agent.GUIDANCE_TOOL, "AGENT_MISMATCH")
                continue
            configs = t.get("configs")
            _need(set(t) <= {"type", "configs", "default_config"} and type(configs) is list, "AGENT_MISMATCH")
            state = {}
            for c in configs:                                  # one plain entry per tool: nothing to resolve by order
                _need(type(c) is dict and set(c) <= {"name", "type", "enabled", "permission_policy"}
                      and c.get("name") in _TOOLS and c["name"] not in state and c.get("type", c["name"]) == c["name"]
                      and type(c.get("enabled")) is bool, "AGENT_MISMATCH")
                state[c["name"]] = c["enabled"]
            _need(state.get("web_fetch") is False and state.get("web_search") is False, "AGENT_MISMATCH")

    def _check_session(self, s, sid):
        _need(s.get("id") == sid and s.get("metadata") == self.binding, "WRONG_SESSION")
        _need(s.get("status") in ("idle", "running", "rescheduling", "terminated"), "BAD_RESPONSE")

    def _session(self, sid):
        """The one gate to a session: it must be the session this job's journal recorded as verified, checked before any
        request names it, and the provider must still describe it as this job's."""
        _need(_is_id(sid), "BAD_SESSION_ID")
        _need(self._record("verified") == sid, "FOREIGN_SESSION")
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

    def _owned(self):
        """The session this job may stop: the id the provider returned to this process; else what the journal's records of
        this approval each say. Never a description alone."""
        if self._created is not None:
            return {self._created}
        try:
            return {sid for scope, sid in self.journal.identity(self.job_id) if scope == self._scope and _is_id(sid)}
        except Exception:  # noqa: BLE001  unavailable: then nothing is known
            return set()

    def _stoppable(self, sid):
        """For a stop only: exactly the one owned session, and the provider must also describe it as this job's. Unknown or
        contradictory identity is refused, for a person."""
        _need(_is_id(sid), "BAD_SESSION_ID")
        owned = self._owned()
        _need(owned, "SESSION_UNKNOWN")
        _need(owned == {sid}, "FOREIGN_SESSION")
        self._check_session(self.http.json("GET", f"/v1/sessions/{sid}"), sid)

    def stop_unsaved(self):
        """For the runner, when a paid turn may be running and it has no session id: one best-effort stop of the owned
        session. Nothing if this process knows the message was not written, or the journal shows it was never intended.
        Raises when a stop was due and could not be sent. It neither confirms the stop nor recalls anything."""
        if self._stopped or self._message is False:
            return
        if self._message is None:
            try:
                if self._record("intent:message") is None:
                    return
            except Exception:  # noqa: BLE001  unreadable: it may have been sent
                pass
        owned = self._owned()
        _need(len(owned) == 1, "SESSION_UNKNOWN")
        self.interrupt(*owned)
        self._stopped = True

    def interrupt(self, sid):               # a stop action: not subject to `may_send`
        self.send_events(sid, [{"type": "user.interrupt"}])

    def revision_blocker(self, sid):
        return "REVISE_NOT_SUPPORTED"                          # this increment starts one turn and collects it

    def revise(self, sid, findings):
        raise AdapterDenied("REVISE_NOT_SUPPORTED")

    # -- the artifact port acc.agent reads ---------------------------------------------------------------------------

    def get_session(self, sid):
        return {"status": self._session(sid)["status"]}

    def list_events(self, sid):
        self._session(sid)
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
        """Only a single interrupt. Every other event would start or resume paid work, which `start` alone may do."""
        _need(events == [{"type": "user.interrupt"}], "SEND_NOT_SUPPORTED")
        self._stoppable(sid)
        path = f"/v1/sessions/{sid}/events"
        try:                                                   # recorded when it can be; a stop is never blocked by a record
            self._intend("interrupt", "POST", path, _encode({"events": events}))
        except Exception:  # noqa: BLE001  already recorded, or the store refuses or is unavailable
            pass
        self.http.json("POST", path, {"events": events}, admit=lambda: None)     # one per call, best effort, not once ever

    def list_files(self, scope_id):
        """The session's output files. Mounted inputs are listed too, marked not downloadable, and are left out."""
        self._session(scope_id)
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
        self._outputs = {f["id"]: (scope_id, f.get("size_bytes")) for f in outputs}
        return [{"id": f["id"], "filename": f.get("filename"), "size_bytes": f.get("size_bytes")} for f in outputs]

    def download_file(self, file_id, max_bytes):
        _need(file_id in self._outputs, "UNLISTED_FILE")       # only what this session's own listing named
        _need(type(max_bytes) is int and 0 < max_bytes <= MAX_JSON, "BAD_LIMIT")
        sid, size = self._outputs[file_id]
        self._session(sid)
        meta = self.http.json("GET", f"/v1/files/{file_id}", beta=False)
        _need(meta.get("id") == file_id and meta.get("scope") == {"type": "session", "id": sid}
              and meta.get("size_bytes") == size, "WRONG_FILE_SCOPE")
        return self.http.request("GET", f"/v1/files/{file_id}/content", limit=max_bytes)
