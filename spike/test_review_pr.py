"""Offline tests for spike/review_pr.py. Run: cd spike && python -B -I -m unittest test_review_pr (no network, no key)."""
import hashlib, json, sys, unittest
from pathlib import Path
from types import SimpleNamespace as NS

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import review_pr as rp  # noqa: E402

SHA, BASE = "a" * 40, "b" * 40
DIFF = b"diff --git a/x.py b/x.py\n+print(1)\n"
NAME = f"acc-review pr=7 sha={SHA}"
ENV = {"REVIEW_PR": "7", "REVIEW_SHA": SHA, "GITHUB_REPOSITORY": "o/r", "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ID": "9"}


def pr(sha=SHA, state="open", head_repo="o/r"):
    return json.dumps({"state": state, "head": {"sha": sha, "repo": {"full_name": head_repo}},
                       "base": {"sha": BASE, "repo": {"full_name": "o/r"}}}).encode()


class Net:
    def __init__(self, **kw):
        self.diff, self.runs, self.heads, self.state = kw.get("diff", DIFF), kw.get("runs", []), kw.get("heads", [SHA, SHA]), kw.get("state", "open")
        self.head_repo = kw.get("head_repo", "o/r")
        self.calls = []

    def __call__(self, path, accept):
        self.calls.append((path, accept))
        if path.endswith("/pulls/7") and "diff" in accept:
            return 200, self.diff
        if path.endswith("/pulls/7"):
            return 200, pr(self.heads.pop(0) if self.heads else SHA, self.state, self.head_repo)
        if "/actions/runs" in path:
            return 200, json.dumps({"workflow_runs": self.runs}).encode()
        return 404, b""


class Client:
    def __init__(self, review=None, key_ok=True, status="completed"):
        self.created, self.review, self.key_ok, self.status = 0, review, key_ok, status
        self.models = NS(retrieve=self._retrieve)
        self.responses = NS(create=self._create)

    def _retrieve(self, m):
        if not self.key_ok:
            raise type("E", (Exception,), {"status_code": 401})()
        return NS(id=m)

    def _create(self, **kw):
        self.created += 1
        self.kw = kw
        rev = self.review if self.review is not None else {"decision": "APPROVE", "head_sha": SHA, "blocking_findings": [],
                                                          "non_blocking_findings": [], "rationale": "ok"}
        return NS(status=self.status, output_text=json.dumps(rev),
                  usage=NS(input_tokens=1000, output_tokens=200, input_tokens_details=NS(cached_tokens=0)))


def go(env=None, net=None, client=None):
    client = client or Client()
    try:
        return rp.run({**ENV, **(env or {})}, net or Net(), client, NAME), client
    except rp.Refused as e:
        return e.code, client


class ReviewPr(unittest.TestCase):
    def test_a_good_exact_sha_review_makes_one_bounded_call_and_is_bound(self):
        out, c = go()
        self.assertEqual(c.created, 1)
        self.assertEqual(out["review"]["decision"], "APPROVE")
        self.assertEqual(out["diff_sha256"], hashlib.sha256(DIFF).hexdigest())
        self.assertEqual(out["cost_usd"], round((1000 * 2 + 200 * 10) / 1e6, 5))
        self.assertTrue(out["cost_within_cap"])
        self.assertEqual((c.kw["model"], c.kw["store"], c.kw["max_output_tokens"]), ("gpt-6.2-sol", False, 3000))

    def test_every_precondition_refuses_before_any_paid_call(self):
        cases = [
            ("BAD_PR", dict(env={"REVIEW_PR": "x"})), ("BAD_SHA", dict(env={"REVIEW_SHA": "abc"})),
            ("BAD_CAP", dict(env={"REVIEW_CAP_CENTS": "16"})), ("BAD_CAP", dict(env={"REVIEW_CAP_CENTS": "0"})),
            ("NOT_MAIN", dict(env={"GITHUB_REF": "refs/heads/x"})),
            ("OTHER_ROLE_CREDENTIAL_PRESENT", dict(env={"ANTHROPIC_API_KEY": "x"})),
            ("OTHER_ROLE_CREDENTIAL_PRESENT", dict(env={"ACC_READONLY_TOKEN": "x"})),
            ("KEY_OR_MODEL_REJECTED:401", dict(client=Client(key_ok=False))),
            ("HEAD_SHA_MISMATCH", dict(net=Net(heads=["c" * 40]))),
            ("HEAD_MOVED_DURING_FETCH", dict(net=Net(heads=[SHA, "c" * 40]))),
            ("PR_NOT_OPEN_SAME_REPO", dict(net=Net(state="closed"))),
            ("PR_NOT_OPEN_SAME_REPO", dict(net=Net(head_repo="evil/fork"))),
            ("DIFF_UNAVAILABLE_OR_TOO_LARGE", dict(net=Net(diff=b"x" * (rp.MAX_DIFF_BYTES + 1)))),
            ("DIFF_UNAVAILABLE_OR_TOO_LARGE", dict(net=Net(diff=b""))),
            ("SECRET_SHAPED_TEXT_IN_DIFF", dict(net=Net(diff=b"+k = 'ghp_" + b"a" * 20 + b"'\n"))),
            ("ALREADY_REVIEWED_OR_RUNNING", dict(net=Net(runs=[{"id": 1, "display_title": NAME, "status": "completed", "conclusion": "success"}]))),
            ("ALREADY_REVIEWED_OR_RUNNING", dict(net=Net(runs=[{"id": 1, "display_title": NAME, "status": "in_progress"}]))),
            ("WORST_CASE_COST_ABOVE_CAP", dict(net=Net(diff=b"x" * 79_000), env={"REVIEW_CAP_CENTS": "5"})),
        ]
        for want, kw in cases:
            out, c = go(**kw)
            self.assertEqual(out, want)
            self.assertEqual(c.created, 0, want)

    def test_a_failed_or_other_run_does_not_block_and_a_different_sha_is_not_a_duplicate(self):
        runs = [{"id": 1, "display_title": NAME, "status": "completed", "conclusion": "failure"},
                {"id": 2, "display_title": "acc-review pr=7 sha=" + "c" * 40, "status": "completed", "conclusion": "success"},
                {"id": 9, "display_title": NAME, "status": "in_progress"}]            # this very run
        out, c = go(net=Net(runs=runs))
        self.assertEqual(c.created, 1)

    def test_a_review_for_another_sha_or_inconsistent_or_malformed_is_rejected_without_retry(self):
        bad = [{"decision": "APPROVE", "head_sha": "c" * 40, "blocking_findings": [], "non_blocking_findings": [], "rationale": ""},
               {"decision": "APPROVE", "head_sha": SHA, "blocking_findings": [{"file": "x", "line": 1, "issue": "y"}],
                "non_blocking_findings": [], "rationale": ""},
               {"decision": "MERGE", "head_sha": SHA, "blocking_findings": [], "non_blocking_findings": [], "rationale": ""}]
        for rev, want in zip(bad, ("REVIEW_NOT_BOUND_TO_SHA", "INCONSISTENT_REVIEW", "MALFORMED_REVIEW")):
            out, c = go(client=Client(review=rev))
            self.assertEqual(out, want)
            self.assertEqual(c.created, 1)

    def test_an_incomplete_response_is_refused_without_a_second_call(self):
        out, c = go(client=Client(status="incomplete"))
        self.assertEqual((out, c.created), ("RESPONSE_NOT_COMPLETED", 1))

    def test_worst_case_is_within_the_cap_for_the_largest_allowed_diff(self):
        self.assertLessEqual(rp.worst_case_cents(rp.MAX_DIFF_BYTES), rp.DEFAULT_CAP_CENTS)
        self.assertLessEqual(rp.DEFAULT_CAP_CENTS, rp.MAX_CAP_CENTS)

    def test_the_workflow_is_read_only_main_only_and_passes_inputs_through_env(self):
        t = (HERE.parent / ".github/workflows/acc-review.yml").read_text()
        for needle in ("workflow_dispatch", "github.ref == 'refs/heads/main'", "environment: acc-trusted", "contents: read",
                       "pull-requests: read", "actions: read", "permissions: {}", "persist-credentials: false"):
            self.assertIn(needle, t)
        for bad in (": write", "pull_request:", "issue_comment", "ANTHROPIC", "ACC_APP", "pull_request_target"):
            self.assertNotIn(bad, t)
        self.assertEqual(t.count("secrets."), 1)
        self.assertIn("secrets.OPENAI_API_KEY", t)
        for line in t.splitlines():
            if line.strip().startswith("run:"):
                self.assertNotIn("${{", line)


if __name__ == "__main__":
    unittest.main()
