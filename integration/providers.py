"""P3A (offline): the two provider transports named in issue #6, raw HTTP, no SDK, never exercised against a real API.

  OpenAIReviewer      reviewer(req) -> {"text": <review JSON>, "cost_cents": int}     POST https://api.openai.com/v1/responses
  ManagedAgentsHttp   get_session / list_events / list_files / download_file / send_events         https://api.anthropic.com
  ManagedAgentsDeveloper   start(job_id, job) / revise(session_id, findings)

Properties (all asserted by tests/test_providers.py with an injected opener; no test touches a network):
  * Each class asks integration.activation.new_gate() for its gate, which in production always denies: every request is an
    effect and is refused with LIVE_DISABLED. Nothing here activates anything.
  * The API key is a constructor argument. This module never reads the environment, never logs, never puts a key in an
    error, a repr, or a returned value. Errors are fixed codes.
  * One host per class, fixed paths only (no caller-built URL), POST only where listed, no redirects followed, response size
    bounded (fail, never truncate), model output is data: it is returned as text for the existing strict parser.
  * Cost is computed from the provider's own usage numbers and rounded UP to whole cents; a missing usage block is an
    error (the runner then treats the cost as unknown and pauses), never a zero.
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from . import activation

OPENAI_HOST = "https://api.openai.com"
ANTHROPIC_HOST = "https://api.anthropic.com"
OPENAI_MODEL = "gpt-6.2-sol"
ANTHROPIC_VERSION = "2026-10-21"
ANTHROPIC_BETA = "managed-agents-2026-04-01"
MAX_OUTPUT_TOKENS = 3000
MAX_RESPONSE_BYTES = 2_000_000
MAX_INPUT_BYTES = 200_000
MAX_EVENT_PAGES = 20
MAX_UPLOAD_BYTES = 3_000_000
# USD per million tokens for the one allowed reviewer model (spike measurement: input 2, cached input 0.10, output 10).
PRICE_IN, PRICE_CACHED, PRICE_OUT = 2.0, 0.10, 10.0
_ID = re.compile(r"[A-Za-z0-9_-]{1,80}")
_OPEN_SEND = frozenset({"user.message", "user.custom_tool_result", "user.interrupt", "user.tool_confirmation"})


class ProviderError(Exception):
    """Fixed code only. Never carries a URL, header, key, or response text."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _need(ok, code):
    if not ok:
        raise ProviderError(code)


def _key(k):
    _need(type(k) is str and 20 <= len(k) <= 300 and k.isascii() and k.isprintable() and k == k.strip()
          and " " not in k, "NO_KEY")
    return k


def _send(opener, req, limit):
    """One request; returns (status, bytes). Anything unexpected is a fixed code that cannot quote the request."""
    try:
        with opener(req, timeout=60) as r:
            status, body = r.status, r.read(limit + 1)
    except urllib.error.HTTPError as e:
        code = e.code if type(e.code) is int else 0
        raise ProviderError(f"HTTP_{code}") from None
    except Exception:  # noqa: BLE001  (an opener's error text may quote the URL or headers)
        raise ProviderError("NETWORK") from None
    _need(status == 200, f"HTTP_{status}")
    _need(len(body) <= limit, "OVERSIZE")
    return body


def _json(body):
    try:
        v = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ProviderError("BAD_RESPONSE") from None
    _need(type(v) is dict, "BAD_RESPONSE")
    return v


# --- OpenAI Responses reviewer ------------------------------------------------------------------------------------

def cost_cents(usage) -> int:
    """Whole cents, rounded up, from the provider's usage block. A missing or malformed block is an error."""
    _need(type(usage) is dict, "NO_USAGE")
    i, o = usage.get("input_tokens"), usage.get("output_tokens")
    d = usage.get("input_tokens_details")
    c = d.get("cached_tokens", 0) if type(d) is dict else 0
    for n in (i, o, c):
        _need(type(n) is int and not isinstance(n, bool) and n >= 0, "NO_USAGE")
    _need(c <= i, "NO_USAGE")
    micro = (i - c) * PRICE_IN + c * PRICE_CACHED + o * PRICE_OUT          # micro-dollars
    return -(-int(round(micro * 100)) // 1_000_000)                       # ceil to cents, integer arithmetic


def _output_text(resp: dict) -> str:
    _need(resp.get("status") == "completed", "NOT_COMPLETED")
    parts = []
    for item in resp.get("output") or []:
        if type(item) is dict and item.get("type") == "message":
            for c in item.get("content") or []:
                if type(c) is dict and c.get("type") == "output_text" and type(c.get("text")) is str:
                    parts.append(c["text"])
                elif type(c) is dict and c.get("type") == "refusal":
                    raise ProviderError("MODEL_REFUSED")
    _need(len(parts) == 1, "NO_OUTPUT")
    return parts[0]


class OpenAIReviewer:
    """Callable with the runner's reviewer contract. Untrusted material goes in one user message as JSON; the instructions
    and the strict schema come from acc.review (the same ones the offline tests use)."""

    def __init__(self, api_key, opener=None):
        self._k = _key(api_key)
        self._open = opener or urllib.request.build_opener(_NoRedirect()).open
        self._fx = activation.new_gate()

    def __repr__(self):
        return "OpenAIReviewer(model=%s)" % OPENAI_MODEL

    def __call__(self, req: dict) -> dict:
        _need(type(req) is dict and {"instructions", "schema", "patch"} <= set(req), "BAD_REQUEST")
        body = {"model": OPENAI_MODEL, "reasoning": {"effort": "low"}, "max_output_tokens": MAX_OUTPUT_TOKENS,
                "store": False, "instructions": req["instructions"],
                "input": [{"role": "user", "content": json.dumps({k: v for k, v in req.items()
                                                                  if k not in ("instructions", "schema")},
                                                                 sort_keys=True)}],
                "text": {"format": {"type": "json_schema", "name": "review", "strict": True, "schema": req["schema"]}}}
        raw = json.dumps(body).encode()
        _need(len(raw) <= MAX_INPUT_BYTES, "INPUT_TOO_LARGE")
        http = urllib.request.Request(OPENAI_HOST + "/v1/responses", data=raw, method="POST", headers={
            "Authorization": "Bearer " + self._k, "Content-Type": "application/json", "User-Agent": "acc-reviewer"})
        resp = _json(self._fx.call("provider_reviewer", _send, self._open, http, MAX_RESPONSE_BYTES))
        return {"text": _output_text(resp), "cost_cents": cost_cents(resp.get("usage"))}


# --- Claude Managed Agents ----------------------------------------------------------------------------------------

class ManagedAgentsHttp:
    """The transport acc.agent.GuardedTransport wraps. Reads, plus one POST that can only be a session event send."""

    def __init__(self, api_key, opener=None):
        self._k = _key(api_key)
        self._open = opener or urllib.request.build_opener(_NoRedirect()).open
        self._fx = activation.new_gate()

    def __repr__(self):
        return "ManagedAgentsHttp()"

    def _req(self, method, path, body=None, beta=True):
        data = None if body is None else json.dumps(body).encode()
        h = {"x-api-key": self._k, "anthropic-version": ANTHROPIC_VERSION, "User-Agent": "acc-agent"}
        if beta:
            h["anthropic-beta"] = ANTHROPIC_BETA
        if data is not None:
            h["Content-Type"] = "application/json"
        return urllib.request.Request(ANTHROPIC_HOST + path, data=data, method=method, headers=h)

    def _call(self, req, limit=MAX_RESPONSE_BYTES):
        return self._fx.call("provider_transport", _send, self._open, req, limit)

    def get_session(self, sid):
        _need(type(sid) is str and _ID.fullmatch(sid), "BAD_ID")
        return _json(self._call(self._req("GET", f"/v1/sessions/{sid}")))

    def list_events(self, sid):
        _need(type(sid) is str and _ID.fullmatch(sid), "BAD_ID")
        out, page = [], None
        for _ in range(MAX_EVENT_PAGES):
            q = "" if page is None else "?" + urllib.parse.urlencode({"page": page})
            r = _json(self._call(self._req("GET", f"/v1/sessions/{sid}/events{q}")))
            data = r.get("data")
            _need(type(data) is list, "BAD_RESPONSE")
            out.extend(data)
            page = r.get("next_page")
            if not page:
                return out
            _need(type(page) is str and _ID.fullmatch(page), "BAD_RESPONSE")
        raise ProviderError("TOO_MANY_PAGES")                              # never return a silently truncated history

    def list_files(self, scope_id):
        _need(type(scope_id) is str and _ID.fullmatch(scope_id), "BAD_ID")
        r = _json(self._call(self._req("GET", "/v1/files?" + urllib.parse.urlencode({"scope_id": scope_id}))))
        _need(type(r.get("data")) is list and not r.get("has_more"), "BAD_RESPONSE")
        return r["data"]

    def download_file(self, file_id, max_bytes):
        _need(type(file_id) is str and _ID.fullmatch(file_id), "BAD_ID")
        _need(type(max_bytes) is int and 0 < max_bytes <= 1_000_000, "BAD_LIMIT")
        return self._call(self._req("GET", f"/v1/files/{file_id}/content", beta=False), limit=max_bytes)

    def send_events(self, sid, events):
        _need(type(sid) is str and _ID.fullmatch(sid), "BAD_ID")
        _need(type(events) is list and 1 <= len(events) <= 2
              and all(type(e) is dict and e.get("type") in _OPEN_SEND for e in events), "BAD_EVENTS")
        return _json(self._call(self._req("POST", f"/v1/sessions/{sid}/events", {"events": events})))

    def finished_usage_cents(self, sid):
        """Cumulative cost of a turn that has really finished: the session is idle AND its latest stop reason is end_turn.
        Idle with budget_reached or requires_action is not finished work (and a budget raise would silently resume it)."""
        sess = self.get_session(sid)
        _need(sess.get("status") == "idle", "NOT_IDLE")
        idle = [e for e in self.list_events(sid) if type(e) is dict and e.get("type") == "session.status_idle"]
        last = max(idle, key=lambda e: str(e.get("processed_at", "")), default=None)
        stop = ((last or {}).get("stop_reason") or {}).get("type")
        _need(stop != "budget_reached", "BUDGET_PAUSED")
        _need(stop != "requires_action", "GUIDANCE_PENDING")
        _need(stop == "end_turn", "NOT_FINISHED")
        return self._cost_of(sess)

    @staticmethod
    def _cost_of(sess):
        u = sess.get("usage")
        lc = u.get("list_cost") if type(u) is dict else None
        _need(type(lc) is dict and lc.get("currency") == "USD" and type(lc.get("amount")) is str
              and re.fullmatch(r"0|[1-9][0-9]{0,8}", lc["amount"]), "NO_USAGE")
        return int(lc["amount"])

    def usage_cents(self, sid, require_idle=False):
        """Bounded actual read: the provider's own cumulative list cost for the session, whole cents. Missing or malformed
        is an error (never zero). With require_idle, a session still working is NOT_IDLE: its figure is not final."""
        sess = self.get_session(sid)
        _need(not require_idle or sess.get("status") == "idle", "NOT_IDLE")
        return self._cost_of(sess)

    def set_budget(self, sid, cents):
        """Change the session's hard cap (create-time budgets only; the provider requires it to exceed consumed cost)."""
        _need(type(sid) is str and _ID.fullmatch(sid) and type(cents) is int and 0 < cents <= 1_000_000, "BAD_BUDGET")
        body = {"budget": {"type": "limit", "max_list_cost": {"amount": str(cents), "currency": "USD"}}}
        return _json(self._call(self._req("POST", f"/v1/sessions/{sid}", body)))

    def upload(self, filename, data):
        """Files API upload of one bounded, in-memory file. The only multipart request this module builds."""
        _need(type(filename) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", filename), "BAD_FILENAME")
        _need(type(data) is bytes and 0 < len(data) <= MAX_UPLOAD_BYTES, "BAD_UPLOAD")
        boundary = "acc" + hashlib.sha256(data).hexdigest()[:32]
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
        req = self._req("POST", "/v1/files", beta=False)
        req.data = body
        req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
        r = _json(self._call(req))
        _need(type(r.get("id")) is str and _ID.fullmatch(r["id"]), "BAD_RESPONSE")
        return r["id"]

    # creation lives outside the transport the adapter sees (acc.agent has no create method on purpose)
    def create(self, kind, body):
        path = {"environment": "/v1/environments", "agent": "/v1/agents", "session": "/v1/sessions"}.get(kind)
        _need(path is not None and type(body) is dict, "BAD_CREATE")
        r = _json(self._call(self._req("POST", path, body)))
        _need(type(r.get("id")) is str and _ID.fullmatch(r["id"]), "BAD_RESPONSE")
        return r


class ManagedAgentsDeveloper:
    """dev.prepare_source / start / revise for the runner.

    Cost model. A session budget is a PRE-ADMISSION control only: the provider lets the request that crosses it finish, so
    cumulative cost can exceed the cap. `start`/`revise` therefore report the cap as the amount reserved up front, and the
    runner reads `cumulative_cents` (provider usage, only once the session is idle) after each paid turn and durably books
    any excess over what it has already counted. Nothing here assumes a cap is a ceiling.

    Source. The trusted snapshot is uploaded once (`prepare_source`) and the runner stores the returned provenance record
    durably before the paid session starts; `start` mounts that exact file."""

    def __init__(self, http: ManagedAgentsHttp, source_uploader, build_specs, check_outbound, *, start_cap_cents=60,
                 revise_cap_cents=40):
        # build_specs / check_outbound are acc.agent's (injected: this package imports nothing from acc)
        self._h, self._up, self._specs, self._check = http, source_uploader, build_specs, check_outbound
        _need(all(type(n) is int and 0 < n <= 100_000 for n in (start_cap_cents, revise_cap_cents)), "BAD_CAP")
        self._start_cap, self._revise_cap = start_cap_cents, revise_cap_cents

    def prepare_source(self, job_id, job):
        return dict(self._up(job_id, job))

    def start(self, job_id, job, source=None):
        src = source if source is not None else self.prepare_source(job_id, job)
        _need(type(src) is dict and src.get("base_sha") == job.base_sha, "SOURCE_BASE_MISMATCH")
        spec = self._specs(job, job_id, src["file_id"], {"path": src["probe_path"], "sha256": src["probe_sha256"]})
        cap = min(int(job.budget_cents), self._start_cap)
        sess = dict(spec["session"])
        sess["budget"] = {"type": "limit", "max_list_cost": {"amount": str(cap), "currency": "USD"}}
        events = sess.pop("initial_events")
        env = self._h.create("environment", {"name": f"acc-{job_id}", "config": spec["environment"]})
        ag = self._h.create("agent", spec["agent"])
        s = self._h.create("session", {**sess, "agent": {"type": "agent", "id": ag["id"], "version": ag.get("version", 1)},
                                       "environment_id": env["id"], "async_tools": {"type": "enabled"}})
        self._h.send_events(s["id"], events)
        return {"session_id": s["id"], "cost_cents": cap, "source": src}

    def cumulative_cents(self, session_id):
        """Provider cumulative cost after the turn finished. NOT_IDLE while the session still works; malformed is an error."""
        return self._h.finished_usage_cents(session_id)

    def settled_cents(self, session_id):
        """Reconciliation after an interrupt: the session must be idle (any stop reason); returns its cumulative cost."""
        return self._h.usage_cents(session_id, require_idle=True)

    def interrupt(self, session_id):
        """Stop a session that is still spending. Sends exactly one user.interrupt event."""
        ev = {"type": "user.interrupt"}
        self._check(ev)
        return self._h.send_events(session_id, [ev])

    def revision_blocker(self, session_id):
        """None if a revision may be sent; otherwise a fixed code. Raising a budget resumes any budget-paused work, so a
        session that is not cleanly finished (end_turn) is never given one."""
        try:
            self._h.finished_usage_cents(session_id)
        except ProviderError as e:
            return e.code
        return None

    def revise(self, session_id, findings):
        text = ("Revise the candidate. Fix only these blocking findings, then rewrite candidate.patch, manifest.json and "
                "test-result.json:\n" + json.dumps(findings, sort_keys=True))
        ev = {"type": "user.message", "content": [{"type": "text", "text": text}]}
        self._check(ev)
        used = self._h.finished_usage_cents(session_id)                 # not finished or unreadable: raises, nothing is sent
        self._h.set_budget(session_id, used + self._revise_cap)         # admission cap relative to real consumption
        self._h.send_events(session_id, [ev])
        return {"revision": True, "cost_cents": self._revise_cap}
