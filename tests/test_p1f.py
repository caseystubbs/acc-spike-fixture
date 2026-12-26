"""The P1F job end to end against fake providers: every phase runs through `controller.main`, state passing as job outputs.
The candidate runs in a local interpreter here: these tests do not exercise the container's isolation, and preflight only
checks that the image starts with no network."""
import base64
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from p1f import controller as c

ROOT = Path(__file__).resolve().parent.parent
GOOD = ("def format_cents(c):\n    if type(c) is not int:\n        raise TypeError\n"
        "    s = f'${abs(c) // 100:,}.{abs(c) % 100:02d}'\n    return s if c >= 0 else '-' + s\n")
PARTIAL = GOOD.replace("    s =", "    if c < 0:\n        raise ValueError\n    s =")
TESTS = ("import unittest\nimport money\n\n\nclass T(unittest.TestCase):\n    def test_five(self):\n"
         "        self.assertEqual(money.format_cents(5), '$0.05')\n")
KEY_D, KEY_R, APP, BASE = "developer-key", "reviewer-key", "app-token", "a" * 40
ENV = {"GITHUB_REPOSITORY": c.REPO, "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_NUMBER": "1", "GITHUB_RUN_ATTEMPT": "1",
       "GITHUB_WORKFLOW_REF": f"{c.REPO}/.github/workflows/acc-p1f.yml@refs/heads/main", "GITHUB_RUN_ID": "77",
       "GITHUB_SHA": BASE, "CONTROL_ISSUE": "60", "CAPS_CHECKED": "yes", "ANTHROPIC_API_KEY": KEY_D,
       "OPENAI_API_KEY": KEY_R, "GH_TOKEN": "gh-token", "APP_TOKEN": APP}


def local(folder, argv, stdin=""):
    done = subprocess.run([sys.executable, *argv[1:]], input=stdin, capture_output=True, text=True, cwd=folder, timeout=60)
    return done.returncode, done.stdout


class World:
    """All three services. `log` holds every request; `fail` maps (method, path) to a status."""

    def __init__(self, submissions=(PARTIAL, GOOD), decisions=("REVISE", "APPROVE")):
        self.log, self.fail, self.events, self.open, self.calls = [], {}, [], True, 0
        self.queue = [("request_guidance", {"question": "Negative format?", "recommendation": "minus"}),
                      *[("submit_candidate", {"module": m, "tests": TESTS}) for m in submissions]]
        self.decisions, self.writes, self.session, self.budget, self.main_sha = list(decisions), [], None, None, BASE
        self.comments, self.status, self.reverse, self.clock = [], "idle", False, 0

    def stamp(self, event):
        self.clock += 1
        self.events.append({**event, "processed_at": f"{self.clock:06d}"})

    def agent_turn(self):
        self.calls += 1
        if not self.queue or self.queue[0] is None:
            del self.queue[:1]
            self.stamp({"type": "session.status_idle", "stop_reason": {"type": "end_turn"}})
            return
        name, payload = self.queue.pop(0)
        use = f"sevt_{self.calls}"
        self.stamp({"type": "agent.custom_tool_use", "id": use, "name": name, "input": payload})
        self.stamp({"type": "session.status_idle", "stop_reason": {"type": "requires_action", "event_ids": [use]}})

    def __call__(self, method, url, headers, body=None):
        host, path = re.fullmatch(r"https://([^/]+)(/[^?]*)(?:\?.*)?", url).groups()
        self.log.append((method, host, path, headers, body))
        if (method, path) in self.fail:
            return self.fail[(method, path)], b""
        out = self.route(method, host, path, headers, body)
        return (404, b"") if out is None else (200, json.dumps(out).encode())

    def route(self, method, host, path, headers, body):
        if host == "api.openai.com":
            assert headers["Authorization"] == "Bearer " + KEY_R
            if path.startswith("/v1/models/"):
                return {"id": c.REVIEW_MODEL}
            name = body["text"]["format"]["name"]
            text = {"plan": {"plan": "Ask, then write."}, "guidance": {"choice": "minus", "note": "Use a leading minus."}}.get(name)
            if text is None:
                verdict = self.decisions.pop(0)
                text = {"decision": verdict, "blocking_findings": [] if verdict == "APPROVE" else ["negatives are refused"],
                        "rationale": "because"}
            return {"status": "completed", "usage": {"input_tokens": 1000, "output_tokens": 200},
                    "output": [{"type": "message", "content": [{"type": "output_text", "text": json.dumps(text)}]}]}
        if host == "api.anthropic.com":
            assert headers["x-api-key"] == KEY_D
            if path.startswith("/v1/models/"):
                return {"id": c.DEV_MODEL}
            if path == "/v1/environments":
                return {"id": "env_1"}
            if path == "/v1/environments/env_1":
                return {"config": {"networking": {"type": "limited", "allowed_hosts": [], "allow_package_managers": False}}}
            if path.startswith("/v1/agents"):
                return {"id": "agent_1", "version": 1}
            if path == "/v1/sessions" and method == "GET":
                return {"data": [{"id": "sesn_1", "title": "acc-p1f-77"}]}
            if path == "/v1/sessions":
                self.budget = body["budget"]
                return {"id": "sesn_1"}
            if path == "/v1/sessions/sesn_1":
                return {"id": "sesn_1", "status": self.status, "budget": self.budget, "resources": [],
                        "usage": {"list_cost": {"amount": "12", "currency": "USD"}}}
            if path == "/v1/sessions/sesn_1/events":
                if method == "GET":
                    return {"data": self.events[::-1] if self.reverse else list(self.events)}
                for event in body["events"]:
                    self.stamp(event)
                    if event["type"] == "user.interrupt":
                        self.status = "idle"
                    elif event["type"] != "user.tool_confirmation":
                        self.agent_turn()
                return {}
            return None
        assert host == "api.github.com"
        repo = f"/repos/{c.REPO}"
        if method == "GET":
            if path == f"{repo}/issues/60":
                return {"state": "open" if self.open else "closed"}
            if path == f"{repo}/git/ref/heads/main":
                return {"object": {"sha": self.main_sha}}
            if path == f"{repo}/git/commits/{BASE}":
                return {"tree": {"sha": "t" * 40}}
            return None
        if path == f"{repo}/issues/60/comments":
            self.comments.append(body["body"])
            return {}
        assert headers["Authorization"] == "Bearer " + APP, "writes use the App token only"
        self.writes.append((path[len(repo):], body))
        return {"sha": f"{len(self.writes):040d}", "number": 90}


class Job(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.output = Path(folder.name, "out")
        self.state = self.evidence = None
        self.world = World()
        patcher = mock.patch("builtins.print")
        self.printed = patcher.start()
        self.addCleanup(patcher.stop)

    def phase(self, name, **env):
        """One job: fresh process state, inputs and outputs only through the environment and the output file."""
        self.output.write_text("")
        full = {**ENV, "GITHUB_OUTPUT": str(self.output), "STATE": self.state or "", "EVIDENCE": self.evidence or "", **env}
        if name == "test":
            with mock.patch.object(c.test_candidate, "__defaults__", (local, None)):
                code = c.main(["x", name], full, self.world)
        else:
            code = c.main(["x", name], full, self.world)
        for line in self.output.read_text().splitlines():
            key, value = line.split("=", 1)
            setattr(self, key, value)
        return code

    def read(self, value=None):
        return json.loads(base64.b64decode(value or self.state))

    def run_all(self):
        for name in ("start", "test", "judge", "test", "judge", "publish"):
            if self.phase(name):
                return name
        return None

    def test_one_submission_question_rejection_fix_and_one_pull_request(self):
        self.assertIsNone(self.run_all())
        state = self.read()
        self.assertEqual([r["decision"] for r in state["reviews"]], ["REVISE", "APPROVE"])
        self.assertEqual([r["harness_passed"] for r in state["reviews"]], [False, True])
        self.assertEqual(state["pr"], 90)
        self.assertEqual([p for p, _ in self.world.writes], ["/git/blobs", "/git/blobs", "/git/trees", "/git/commits",
                                                             "/git/refs", "/pulls"])
        self.assertEqual([e["path"] for e in self.world.writes[2][1]["tree"]], list(c.FILES))
        self.assertEqual(self.world.writes[0][1]["content"], GOOD)
        self.assertEqual(self.world.writes[4][1]["ref"], "refs/heads/agent/p1f-77")
        self.assertEqual(state["calls"], 4)
        self.assertLess(state["reviewer_cents"], 4 * c.CALL_CAP_CENTS)
        self.assertEqual(self.world.budget["max_list_cost"]["amount"], str(c.DEV_CAP_CENTS))
        self.assertEqual(self.phase("report", PHASE_RESULTS=json.dumps({"publish": "success"})), 0)
        report = self.world.comments[0]
        for text in ("PULL REQUEST OPENED", "Rejection then fix demonstrated: yes", "developer 12 (cap 100)", "#90"):
            self.assertIn(text, report)
        self.assertNotRegex(report, r"ACC (START|CHECK)|RECEIPT-V1|HALT-V1|/spike t")

    def test_no_secret_reaches_an_output_a_log_or_the_report(self):
        self.run_all()
        self.phase("report", PHASE_RESULTS="{}")
        seen = base64.b64decode(self.state).decode() + str(self.printed.call_args_list) + str(self.world.comments)
        for secret in (KEY_D, KEY_R, APP):
            self.assertNotIn(secret, seen)

    def test_every_keyed_phase_runs_only_once_ever(self):
        for change in ({"GITHUB_RUN_NUMBER": "2"}, {"GITHUB_RUN_ATTEMPT": "2"}, {"GITHUB_REF": "refs/heads/x"},
                       {"GITHUB_REPOSITORY": "other/repo"},
                       {"GITHUB_WORKFLOW_REF": f"{c.REPO}/.github/workflows/other.yml@refs/heads/main"}):
            for name in ("start", "judge", "publish"):
                self.assertEqual(self.phase(name, **change), 1, (change, name))
        self.assertEqual(self.world.log, [])

    def test_unattested_caps_or_a_closed_control_issue_send_nothing_billable(self):
        self.assertEqual(self.phase("start", CAPS_CHECKED=""), 1)
        self.assertEqual(self.world.log, [])
        self.world.open = False
        self.assertEqual(self.phase("start"), 1)
        self.assertEqual({(m, h) for m, h, _, _, _ in self.world.log}, {("GET", "api.github.com")})

    def test_closing_the_control_issue_stops_the_next_billable_request(self):
        for name in ("start", "test"):
            self.assertEqual(self.phase(name), 0)
        self.world.open, self.world.log = False, []
        self.assertEqual(self.phase("judge"), 1)
        self.assertEqual({h for _, h, _, _, _ in self.world.log}, {"api.github.com"})
        self.assertEqual(self.read()["stop"], "judge:STOPPED_BY_OWNER")

    def test_an_unknown_or_failed_send_is_never_repeated_and_the_session_is_stopped(self):
        self.world.fail[("POST", "/v1/sessions/sesn_1/events")] = 500
        self.assertEqual(self.phase("start"), 1)
        sends = [1 for m, _, p, _, _ in self.world.log if m == "POST" and p.endswith("/events")]
        self.assertEqual(len(sends), 1)
        self.assertEqual(self.read()["session"], "sesn_1")          # saved before the send, so the report can stop it
        self.world.fail.clear()
        self.world.status, self.world.log = "running", []
        self.assertEqual(self.phase("report", PHASE_RESULTS=json.dumps({"start": "failure"})), 0)
        self.assertIn(("POST", "/v1/sessions/sesn_1/events"), [(m, p) for m, _, p, _, _ in self.world.log])
        self.assertIn("DID NOT COMPLETE", self.world.comments[0])

    def test_a_candidate_that_fails_twice_is_never_published(self):
        self.world = World(submissions=(PARTIAL, PARTIAL), decisions=("APPROVE", "APPROVE"))   # harness overrules
        self.assertEqual(self.run_all(), "judge")
        self.assertEqual(self.read()["stop"], "judge:REJECTED_AFTER_REVISION")
        self.assertEqual(self.phase("publish"), 1)
        self.assertEqual(self.world.writes, [])

    def test_a_reviewer_refusal_blocks_even_when_the_harness_passes(self):
        self.world = World(submissions=(GOOD, GOOD), decisions=("REVISE", "ESCALATE"))
        self.assertEqual(self.run_all(), "judge")
        self.assertEqual(self.world.writes, [])

    def test_evidence_for_another_candidate_is_refused(self):
        self.assertEqual(self.phase("start"), 0)
        self.assertEqual(self.phase("test"), 0)
        self.evidence = base64.b64encode(json.dumps({**self.read(self.evidence), "sha": "0" * 64}).encode()).decode()
        self.assertEqual(self.phase("judge"), 1)
        self.assertEqual(self.read()["stop"], "judge:EVIDENCE_FOR_ANOTHER_CANDIDATE")

    def test_changed_bytes_after_approval_or_a_moved_base_are_not_published(self):
        for name in ("start", "test", "judge", "test", "judge"):
            self.assertEqual(self.phase(name), 0)
        good, state = self.state, self.read()
        state["candidate"]["module"] += "\n"
        self.state = base64.b64encode(json.dumps(state).encode()).decode()
        self.assertEqual(self.phase("publish"), 1)
        self.state, self.world.main_sha = good, "b" * 40
        self.assertEqual(self.phase("publish"), 1)
        self.assertEqual(self.world.writes, [])

    def test_an_oversized_or_secret_shaped_candidate_stops_the_job(self):
        for bad in ("x" * (c.MAX_FILE_BYTES + 1), "KEY = 'sk-an" + "t-abcdefghijklmnop'"):
            self.world, self.state = World(submissions=(bad,)), None
            self.assertEqual(self.phase("start"), 1)
            self.assertEqual(self.read()["stop"], "start:CANDIDATE_REFUSED")

    def test_submitting_before_asking_is_sent_back(self):
        self.world.queue.insert(0, ("submit_candidate", {"module": GOOD, "tests": TESTS}))
        self.assertEqual(self.phase("start"), 0)
        self.assertEqual(self.read()["candidate"]["module"], PARTIAL)

    def test_event_order_from_the_service_does_not_matter(self):
        self.world.reverse = True
        self.assertIsNone(self.run_all())

    def test_a_prose_reply_gets_one_reminder_and_a_repeated_question_costs_no_review_call(self):
        self.world.queue.insert(0, None)
        self.world.queue.insert(2, ("request_guidance", {"question": "Again?", "recommendation": "minus"}))
        self.assertIsNone(self.run_all())
        self.assertEqual(self.read()["calls"], 4)
        self.world, self.state = World(), None
        self.world.queue = [None, None]
        self.assertEqual(self.phase("start"), 1)
        self.assertEqual(self.read()["stop"], "start:NO_SUBMISSION")

    def test_the_report_finds_and_stops_a_session_whose_id_was_lost(self):
        self.world.status = "running"
        self.assertEqual(self.phase("report", PHASE_RESULTS=json.dumps({"start": "cancelled"})), 0)
        self.assertIn(("POST", "/v1/sessions/sesn_1/events"), [(m, p) for m, _, p, _, _ in self.world.log])

    def test_reviewer_spend_is_bounded_before_each_call(self):
        ctx = c.context({**ENV, "GITHUB_OUTPUT": str(self.output)}, {"calls": c.MAX_CALLS, "reviewer_cents": 0}, self.world)
        with self.assertRaises(c.Stop):
            c.ask(ctx, "plan", "x", {}, c.PLAN_SCHEMA)
        ctx["state"]["calls"] = 0
        with self.assertRaises(c.Stop):
            c.ask(ctx, "plan", "x", {"big": "x" * c.MAX_REQUEST_BYTES}, c.PLAN_SCHEMA)
        self.assertEqual([h for _, h, _, _, _ in self.world.log if h == "api.openai.com"], [])
        self.assertLessEqual(c.DEV_CAP_CENTS + c.MAX_CALLS * c.CALL_CAP_CENTS, 400)

    def test_preflight_sends_no_message_and_removes_what_it_made(self):
        self.assertEqual(self.phase("preflight"), 0)
        made = [(m, p) for m, h, p, _, _ in self.world.log if h != "api.github.com"]
        self.assertFalse([p for m, p in made if m == "POST" and p.endswith("/events")])
        self.assertNotIn("/v1/responses", str(made))
        self.assertIn(("DELETE", "/v1/sessions/sesn_1"), made)


class Workflow(unittest.TestCase):
    TEXT = (ROOT / ".github/workflows/acc-p1f.yml").read_text()

    def jobs(self):
        parts = re.split(r"(?m)^  (\w+):\n", self.TEXT.split("\njobs:\n")[1])
        return dict(zip(parts[1::2], parts[2::2]))

    def test_the_jobs_that_run_the_candidate_hold_nothing(self):
        for name in ("test1", "test2"):
            body = self.jobs()[name]
            for needle in ("secrets.", "environment:", "token", "write"):
                self.assertNotIn(needle, body, (name, needle))
        self.assertIn('"--network", "none"', (ROOT / "p1f/controller.py").read_text())

    def test_only_publish_holds_the_app_key_and_no_provider_key(self):
        for name, body in self.jobs().items():
            self.assertEqual("ACC_APP" in body, name == "publish", name)
        self.assertNotIn("API_KEY", self.jobs()["publish"])

    def test_only_an_owner_dispatch_on_main_can_start_it_and_actions_are_pinned(self):
        self.assertEqual(re.findall(r"(?m)^  (\w+):$", self.TEXT.split("\non:\n")[1].split("\npermissions:")[0]),
                         ["workflow_dispatch"])
        for body in self.jobs().values():
            self.assertIn("github.ref == 'refs/heads/main'", body) if "environment:" in body else None
        for use in re.findall(r"uses: (\S+)", self.TEXT):
            self.assertRegex(use, r"@[0-9a-f]{40}$")
        for line in re.findall(r"(?m)^\s+run: (.*)$", self.TEXT):
            self.assertNotIn("${{", line)


if __name__ == "__main__":
    unittest.main()
