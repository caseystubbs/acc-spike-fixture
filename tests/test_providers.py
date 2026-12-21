"""P3A offline acceptance: the OpenAI Responses reviewer and Claude Managed Agents HTTP adapters.
No network: every request goes to a recording fake opener. Production gate is checked to deny."""
import json
import unittest
import urllib.error

from acc import agent, review
from integration import activation, providers as P
from integration.providers import ProviderError
from tests import effect_harness as eh
from tests.test_agent_adapter import JC

SRC = {"base_sha": "0" * 40, "archive_sha256": "a" * 64, "files": 2, "file_id": "file_src1", "probe_path": "README.md",
       "probe_sha256": "b" * 64}
KEY = "k" * 12 + "SECRETVALUE" + "9" * 12


class Resp:
    def __init__(self, body, status=200):
        self.body, self.status = body if isinstance(body, bytes) else json.dumps(body).encode(), status

    def read(self, n=-1):
        return self.body[:n] if n >= 0 else self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Opener:
    def __init__(self, *responses):
        self.rs, self.reqs = list(responses), []

    def __call__(self, req, timeout=None):
        self.reqs.append(req)
        r = self.rs.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def completed(text, usage=None):
    return {"status": "completed", "output": [{"type": "message", "content": [{"type": "output_text", "text": text}]}],
            "usage": usage or {"input_tokens": 1000, "output_tokens": 200, "input_tokens_details": {"cached_tokens": 0}}}


REQ = {"instructions": review.REVIEW_SYSTEM, "schema": review.REVIEW_SCHEMA, "patch": "diff --git a/x b/x\n",
       "criteria": ["c"], "candidate_sha256": "a" * 64}


def code(fn, *a, **k):
    try:
        fn(*a, **k)
    except ProviderError as e:
        return e.code
    raise AssertionError("no error")


class Reviewer(unittest.TestCase):
    def make(self, *rs):
        op = Opener(*rs)
        with eh.permitting():
            return P.OpenAIReviewer(KEY, opener=op), op

    def test_request_shape_and_result(self):
        rv, op = self.make(Resp(completed('{"decision":"APPROVE"}')))
        out = rv(REQ)
        self.assertEqual(out["text"], '{"decision":"APPROVE"}')
        r = op.reqs[0]
        self.assertEqual((r.full_url, r.get_method()), ("https://api.openai.com/v1/responses", "POST"))
        body = json.loads(r.data)
        self.assertEqual((body["model"], body["store"], body["max_output_tokens"]), ("gpt-6.2-sol", False, 3000))
        self.assertTrue(body["text"]["format"]["strict"])
        self.assertEqual(body["text"]["format"]["schema"], review.REVIEW_SCHEMA)
        self.assertEqual(r.get_header("Authorization"), "Bearer " + KEY)
        self.assertNotIn(KEY, r.data.decode())
        self.assertNotIn(KEY, repr(rv))

    def test_cost_is_computed_from_usage_and_rounded_up(self):
        # 1000 in * $2/M + 200 out * $10/M = $0.004 -> 1 cent
        self.assertEqual(P.cost_cents({"input_tokens": 1000, "output_tokens": 200}), 1)
        # 400000 in + 100000 out = 0.8 + 1.0 = $1.80 -> 180 cents; cached input is cheaper
        self.assertEqual(P.cost_cents({"input_tokens": 400000, "output_tokens": 100000}), 180)
        self.assertEqual(P.cost_cents({"input_tokens": 400000, "output_tokens": 100000,
                                       "input_tokens_details": {"cached_tokens": 400000}}), 104)
        for bad in (None, {}, {"input_tokens": -1, "output_tokens": 0}, {"input_tokens": True, "output_tokens": 0},
                    {"input_tokens": 5, "output_tokens": 1, "input_tokens_details": {"cached_tokens": 9}}):
            self.assertEqual(code(P.cost_cents, bad), "NO_USAGE")

    def test_incomplete_missing_usage_refusal_and_junk_fail_closed(self):
        for resp, want in ((dict(completed("x"), status="incomplete"), "NOT_COMPLETED"),
                           ({k: v for k, v in completed("x").items() if k != "usage"}, "NO_USAGE"),
                           (dict(completed("x"), output=[{"type": "message", "content": [{"type": "refusal"}]}]), "MODEL_REFUSED"),
                           (dict(completed("x"), output=[]), "NO_OUTPUT"),
                           ([1], "BAD_RESPONSE")):
            rv, _ = self.make(Resp(resp))
            self.assertEqual(code(rv, REQ), want, want)
        rv, _ = self.make(Resp(b"not json"))
        self.assertEqual(code(rv, REQ), "BAD_RESPONSE")

    def test_transport_errors_never_leak_the_key_or_url(self):
        for exc, want in ((urllib.error.HTTPError("https://api.openai.com/x", 429, "Bearer " + KEY, {}, None), "HTTP_429"),
                          (urllib.error.URLError("Bearer " + KEY), "NETWORK"), (OSError(KEY), "NETWORK")):
            rv, _ = self.make(exc)
            with self.assertRaises(ProviderError) as cm:
                rv(REQ)
            self.assertEqual(cm.exception.code, want)
            self.assertNotIn(KEY, str(cm.exception) + repr(cm.exception))
            self.assertIsNone(cm.exception.__cause__)
        rv, _ = self.make(Resp(completed("x"), status=302))
        self.assertEqual(code(rv, REQ), "HTTP_302")
        rv, _ = self.make(Resp(b"x" * (P.MAX_RESPONSE_BYTES + 1)))
        self.assertEqual(code(rv, REQ), "OVERSIZE")

    def test_bad_key_oversize_input_and_malformed_request(self):
        for k in ("", "short", " " + KEY, KEY + "\n", None, "k é" * 10):
            self.assertEqual(code(P.OpenAIReviewer, k), "NO_KEY")
        rv, op = self.make()
        self.assertEqual(code(rv, dict(REQ, patch="x" * (P.MAX_INPUT_BYTES + 1))), "INPUT_TOO_LARGE")
        self.assertEqual(code(rv, {"instructions": "x"}), "BAD_REQUEST")
        self.assertEqual(op.reqs, [])

    def test_production_gate_denies_before_any_request(self):
        op = Opener(Resp(completed("x")))
        rv = P.OpenAIReviewer(KEY, opener=op)                 # no harness: the production gate
        with self.assertRaises(activation.EffectDenied):
            rv(REQ)
        self.assertEqual(op.reqs, [])


class Agents(unittest.TestCase):
    def make(self, *rs):
        op = Opener(*rs)
        with eh.permitting():
            return P.ManagedAgentsHttp(KEY, opener=op), op

    def test_reads_use_fixed_paths_and_headers(self):
        h, op = self.make(Resp({"status": "idle"}), Resp({"data": [{"id": "e1"}]}), Resp({"data": [{"id": "f1"}]}),
                          Resp(b"bytes"))
        self.assertEqual(h.get_session("sesn_1"), {"status": "idle"})
        self.assertEqual(h.list_events("sesn_1"), [{"id": "e1"}])
        self.assertEqual(h.list_files("sesn_1"), [{"id": "f1"}])
        self.assertEqual(h.download_file("file_1", 100), b"bytes")
        self.assertEqual([r.full_url for r in op.reqs], [
            "https://api.anthropic.com/v1/sessions/sesn_1", "https://api.anthropic.com/v1/sessions/sesn_1/events",
            "https://api.anthropic.com/v1/files?scope_id=sesn_1", "https://api.anthropic.com/v1/files/file_1/content"])
        self.assertTrue(all(r.get_method() == "GET" for r in op.reqs))
        self.assertEqual(op.reqs[0].get_header("X-api-key"), KEY)
        self.assertEqual(op.reqs[0].get_header("Anthropic-beta"), "managed-agents-2026-04-01")
        self.assertEqual(op.reqs[0].get_header("Anthropic-version"), "2026-10-21")
        self.assertIsNone(op.reqs[3].get_header("Anthropic-beta"))

    def test_event_pagination_is_bounded_and_never_truncates(self):
        h, op = self.make(Resp({"data": [1], "next_page": "p2"}), Resp({"data": [2]}))
        self.assertEqual(h.list_events("s"), [1, 2])
        self.assertTrue(op.reqs[1].full_url.endswith("events?page=p2"))
        h, _ = self.make(*[Resp({"data": [0], "next_page": "p"}) for _ in range(P.MAX_EVENT_PAGES)])
        self.assertEqual(code(h.list_events, "s"), "TOO_MANY_PAGES")
        h, _ = self.make(Resp({"data": [], "next_page": "../x"}))
        self.assertEqual(code(h.list_events, "s"), "BAD_RESPONSE")
        h, _ = self.make(Resp({"data": [], "has_more": True}))
        self.assertEqual(code(h.list_files, "s"), "BAD_RESPONSE")

    def test_ids_limits_and_oversize_downloads_are_refused(self):
        h, op = self.make(Resp(b"x" * 11))
        for bad in ("../x", "a b", "", None, "a/b", "x?y"):
            self.assertEqual(code(h.get_session, bad), "BAD_ID")
            self.assertEqual(code(h.list_files, bad), "BAD_ID")
            self.assertEqual(code(h.download_file, bad, 10), "BAD_ID")
        self.assertEqual(code(h.download_file, "f", 0), "BAD_LIMIT")
        self.assertEqual(code(h.download_file, "f", 10**7), "BAD_LIMIT")
        self.assertEqual(op.reqs, [])
        self.assertEqual(code(h.download_file, "f", 10), "OVERSIZE")

    def test_send_only_allowed_event_types_and_only_to_events(self):
        h, op = self.make(Resp({"ok": 1}))
        ev = {"type": "user.message", "content": [{"type": "text", "text": "hi"}]}
        h.send_events("sesn_1", [ev])
        r = op.reqs[0]
        self.assertEqual((r.get_method(), r.full_url), ("POST", "https://api.anthropic.com/v1/sessions/sesn_1/events"))
        self.assertEqual(json.loads(r.data), {"events": [ev]})
        for bad in ([], [ev, ev, ev], [{"type": "user.define_outcome"}], [{"type": "agent.message"}], "x", [1]):
            self.assertEqual(code(h.send_events, "sesn_1", bad), "BAD_EVENTS")
        self.assertEqual(len(op.reqs), 1)

    def test_creation_paths_are_a_closed_set(self):
        h, op = self.make(Resp({"id": "env_1"}))
        self.assertEqual(h.create("environment", {"name": "n"})["id"], "env_1")
        self.assertEqual(op.reqs[0].full_url, "https://api.anthropic.com/v1/environments")
        self.assertEqual(code(h.create, "../vaults", {}), "BAD_CREATE")
        self.assertEqual(code(h.create, "session", []), "BAD_CREATE")
        h, _ = self.make(Resp({"id": "../x"}))
        self.assertEqual(code(h.create, "agent", {}), "BAD_RESPONSE")

    def test_errors_never_leak_the_key(self):
        h, _ = self.make(urllib.error.HTTPError("https://x", 500, KEY, {"x-api-key": KEY}, None), OSError(KEY))
        for want in ("HTTP_500", "NETWORK"):
            with self.assertRaises(ProviderError) as cm:
                h.get_session("s")
            self.assertEqual(cm.exception.code, want)
            self.assertNotIn(KEY, str(cm.exception) + repr(cm.exception))

    def test_production_gate_denies_every_request_including_through_the_guarded_transport(self):
        op = Opener(Resp({"status": "idle"}))
        h = P.ManagedAgentsHttp(KEY, opener=op)
        with self.assertRaises(activation.EffectDenied):
            h.get_session("s")
        with self.assertRaises(activation.EffectDenied):
            agent.GuardedTransport(h).send_events("sesn_1", [{"type": "user.message", "content": [{"type": "text", "text": "x"}]}])
        self.assertEqual(op.reqs, [])


class Developer(unittest.TestCase):
    def test_start_creates_env_agent_session_with_budget_and_sends_the_task_once(self):
        op = Opener(Resp({"id": "env_1"}), Resp({"id": "agent_1", "version": 3}), Resp({"id": "sesn_1"}), Resp({"ok": 1}))
        with eh.permitting():
            dev = P.ManagedAgentsDeveloper(P.ManagedAgentsHttp(KEY, opener=op), lambda j, job: dict(SRC, base_sha=job.base_sha), agent.build_specs, agent.check_outbound)
            got = dev.start("job1", JC)
        self.assertEqual((got["session_id"], got["cost_cents"], got["source"]["file_id"]), ("sesn_1", 60, "file_src1"))
        urls = [(r.get_method(), r.full_url.replace("https://api.anthropic.com", "")) for r in op.reqs]
        self.assertEqual(urls, [("POST", "/v1/environments"), ("POST", "/v1/agents"), ("POST", "/v1/sessions"),
                                ("POST", "/v1/sessions/sesn_1/events")])
        sess = json.loads(op.reqs[2].data)
        self.assertEqual(sess["agent"], {"type": "agent", "id": "agent_1", "version": 3})
        self.assertEqual(sess["environment_id"], "env_1")
        self.assertEqual(sess["budget"]["max_list_cost"]["amount"], "60")           # clamped to the runner reserve, below the job budget
        self.assertNotIn("initial_events", sess)
        self.assertEqual(json.loads(op.reqs[3].data)["events"][0]["type"], "user.message")
        ag = json.loads(op.reqs[1].data)
        self.assertEqual(ag["model"], JC.developer_model)
        self.assertFalse(any(KEY in r.data.decode() for r in op.reqs if r.data))
        spec_text = json.dumps(ag)
        self.assertIn('"enabled": false', spec_text)   # web tools off

    def test_a_failed_step_raises_so_the_runner_marks_the_attempt_ambiguous(self):
        op = Opener(Resp({"id": "env_1"}), urllib.error.HTTPError("u", 500, "m", {}, None))
        with eh.permitting():
            dev = P.ManagedAgentsDeveloper(P.ManagedAgentsHttp(KEY, opener=op), lambda j, job: dict(SRC, base_sha=job.base_sha), agent.build_specs, agent.check_outbound)
            with self.assertRaises(ProviderError):
                dev.start("job1", JC)

    def test_revise_raises_the_provider_cap_then_sends_one_guarded_message(self):
        u = Resp({"status": "idle", "usage": {"list_cost": {"amount": "55", "currency": "USD"}}})
        end = Resp({"data": [{"id": "i0", "type": "session.status_idle", "stop_reason": {"type": "end_turn"}, "processed_at": "t"}]})
        op = Opener(u, end, Resp({"ok": 1}), Resp({"ok": 1}))
        with eh.permitting():
            dev = P.ManagedAgentsDeveloper(P.ManagedAgentsHttp(KEY, opener=op), None, agent.build_specs, agent.check_outbound)
            got = dev.revise("sesn_1", [{"file": "a.py", "line": 3, "category": "correctness", "issue": "bug"}])
        self.assertEqual(got["cost_cents"], 40)        # the enforced increment: an upper bound, never an undercount
        self.assertEqual([(r.get_method(), r.full_url.rsplit(".com", 1)[1]) for r in op.reqs],
                         [("GET", "/v1/sessions/sesn_1"), ("GET", "/v1/sessions/sesn_1/events"), ("POST", "/v1/sessions/sesn_1"),
                          ("POST", "/v1/sessions/sesn_1/events")])
        self.assertEqual(json.loads(op.reqs[2].data), {"budget": {"type": "limit", "max_list_cost": {"amount": "95", "currency": "USD"}}})
        with eh.permitting():
            op = Opener()
            dev = P.ManagedAgentsDeveloper(P.ManagedAgentsHttp(KEY, opener=op), None, agent.build_specs, agent.check_outbound)
            with self.assertRaises(agent.AdapterDenied):
                dev.revise("sesn_1", [{"issue": "use key " + "sk-an" + "t-" + "a" * 20}])
            self.assertEqual(op.reqs, [])               # refused before any request

    def test_no_environment_access_in_the_module(self):
        import pathlib
        text = (pathlib.Path(P.__file__)).read_text()
        for needle in ("os.environ", "getenv", "subprocess", "import requests", "import anthropic", "import openai"):
            self.assertNotIn(needle, text)


if __name__ == "__main__":
    unittest.main()
