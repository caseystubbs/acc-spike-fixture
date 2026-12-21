"""Offline tests for spike/review_pr.py. Run: cd spike && python -B -m unittest discover -s . -p "test_review_pr.py" (no network, no key)."""
import ast, hashlib, json, sys, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import review_pr as rp  # noqa: E402

SHA, BASE = "a" * 40, "b" * 40
DIFF = b"diff --git a/x.py b/x.py\n+print(1)\n"
NAME = f"acc-review pr=7 sha={SHA}"
ENV = {"REVIEW_PR": "7", "REVIEW_SHA": SHA, "GITHUB_REPOSITORY": "o/r", "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ID": "9",
       "GITHUB_RUN_ATTEMPT": "1"}
KEYED = {**ENV, "OPENAI_API_KEY": "k" * 30}
GOOD = {"decision": "APPROVE", "head_sha": SHA, "blocking_findings": [], "non_blocking_findings": [], "rationale": "ok"}


def pr(sha=SHA, state="open", head_repo="o/r"):
    return json.dumps({"state": state, "head": {"sha": sha, "repo": {"full_name": head_repo}},
                       "base": {"sha": BASE, "repo": {"full_name": "o/r"}}}).encode()


def run_rec(i, name=NAME, status="completed", conclusion="failure", paid="success"):
    return {"id": i, "display_title": name, "status": status, "conclusion": conclusion, "_paid": paid}


class Net:
    """GitHub: pulls, diff, paginated run list, jobs. Records every call."""
    def __init__(self, **kw):
        self.diff, self.runs, self.heads = kw.get("diff", DIFF), kw.get("runs", []), kw.get("heads", [SHA, SHA])
        self.state, self.head_repo, self.calls = kw.get("state", "open"), kw.get("head_repo", "o/r"), []

    def __call__(self, path, accept):
        self.calls.append(path)
        if path.endswith("/pulls/7") and "diff" in accept:
            return 200, self.diff
        if path.endswith("/pulls/7"):
            return 200, pr(self.heads.pop(0) if self.heads else SHA, self.state, self.head_repo)
        if "/actions/workflows/acc-review.yml/runs" in path:
            page = int(path.split("&page=")[1])
            chunk = self.runs[(page - 1) * 100: page * 100]
            return 200, json.dumps({"total_count": len(self.runs),
                                    "workflow_runs": [{k: v for k, v in r.items() if k != "_paid"} for r in chunk]}).encode()
        if "/jobs" in path:
            rid = int(path.split("/runs/")[1].split("/")[0])
            r = next(x for x in self.runs if x["id"] == rid)
            steps = [{"name": "checks", "status": "completed", "conclusion": "success"},
                     {"name": "paid-review", "status": "completed" if r["_paid"] != "queued" else "queued",
                      "conclusion": None if r["_paid"] == "queued" else r["_paid"]}]
            return 200, json.dumps({"jobs": [{"steps": steps}]}).encode()
        return 404, b""


class OA:
    """OpenAI over the injected transport: models metadata (GET) and responses (POST)."""
    def __init__(self, review=None, key_ok=True, status="completed", usage=None, boom=None, text=None, http=200):
        self.calls, self.key_ok, self.boom, self.http = [], key_ok, boom, http
        self.resp = {"status": status, "usage": usage or {"input_tokens": 1000, "output_tokens": 200,
                                                          "input_tokens_details": {"cached_tokens": 0}},
                     "output": [{"type": "message", "content": [{"type": "output_text", "text": text if text is not None else json.dumps(review or GOOD)}]}]}

    def __call__(self, method, path, raw):
        self.calls.append((method, path))
        if method == "GET":
            return (200 if self.key_ok else 401), b"{}"
        if self.boom:
            raise self.boom
        self.raw = raw
        return self.http, json.dumps(self.resp).encode()

    @property
    def posts(self):
        return [c for c in self.calls if c[0] == "POST"]


def go(env=None, net=None, oa=None, mode="paid-review"):
    oa, state = oa or OA(), {"paid_call_made": False}
    try:
        rp.run({**(KEYED if mode != "checks" else ENV), **(env or {})}, mode, net or Net(), oa, NAME, state)
        return state, oa
    except rp.Refused as e:
        state["refused"] = e.code
        return state, oa


class Tests(unittest.TestCase):
    def test_a_good_exact_sha_review_makes_one_bounded_call(self):
        st, oa = go()
        self.assertEqual(len(oa.posts), 1)
        self.assertEqual(st["review"]["decision"], "APPROVE")
        self.assertTrue(st["paid_call_made"])
        self.assertEqual(st["diff_sha256"], hashlib.sha256(DIFF).hexdigest())
        self.assertEqual(st["cost_usd"], round((1000 * 2 + 200 * 10) / 1e6, 5))
        sent = json.loads(oa.raw)
        self.assertEqual((sent["model"], sent["store"], sent["max_output_tokens"]), ("gpt-6.2-sol", False, rp.MAX_OUTPUT_TOKENS))
        self.assertEqual(st["request_bytes"], len(oa.raw))                      # the bound was computed over the exact bytes sent

    def test_every_precondition_refuses_before_any_provider_call_and_the_metadata_call_comes_last(self):
        big = b"x" * (rp.MAX_DIFF_BYTES + 1)
        cases = [("BAD_PR", dict(env={"REVIEW_PR": "x"})), ("BAD_SHA", dict(env={"REVIEW_SHA": "abc"})),
                 ("BAD_CAP", dict(env={"REVIEW_CAP_CENTS": "16"})), ("NOT_MAIN", dict(env={"GITHUB_REF": "refs/heads/x"})),
                 ("RERUN_REFUSED", dict(env={"GITHUB_RUN_ATTEMPT": "2"})),
                 ("OTHER_ROLE_CREDENTIAL_PRESENT", dict(env={"ANTHROPIC_API_KEY": "x"})),
                 ("HEAD_SHA_MISMATCH", dict(net=Net(heads=["c" * 40]))),
                 ("HEAD_MOVED_DURING_FETCH", dict(net=Net(heads=[SHA, "c" * 40]))),
                 ("PR_NOT_OPEN_SAME_REPO", dict(net=Net(state="closed"))),
                 ("PR_NOT_OPEN_SAME_REPO", dict(net=Net(head_repo="evil/fork"))),
                 ("DIFF_UNAVAILABLE_OR_TOO_LARGE", dict(net=Net(diff=big))), ("DIFF_UNAVAILABLE_OR_TOO_LARGE", dict(net=Net(diff=b""))),
                 ("DIFF_NOT_UTF8", dict(net=Net(diff=b"\xff\xfe"))),
                 ("SECRET_SHAPED_TEXT_IN_DIFF", dict(net=Net(diff=b"+k = 'ghp_" + b"a" * 20 + b"'\n"))),
                 ("ALREADY_CLAIMED_NO_RETRY", dict(net=Net(runs=[run_rec(1)]))),
                 ("REQUEST_TOO_LARGE", dict(net=Net(diff=b"x" * 20_000 + b"\n" * 40_000))),
                 ("WORST_CASE_COST_ABOVE_CAP", dict(net=Net(diff=b"x" * 30_000), env={"REVIEW_CAP_CENTS": "5"}))]
        for want, kw in cases:
            st, oa = go(**kw)
            self.assertEqual(st["refused"], want)
            self.assertEqual(oa.calls, [], want)                                # no provider call of any kind, metadata included

    def test_checks_step_never_sees_the_key_and_the_preflight_is_a_single_free_get(self):
        self.assertEqual(go(mode="checks", env={"OPENAI_API_KEY": "k" * 30})[0]["refused"], "KEY_PRESENCE_WRONG_FOR_STEP")
        self.assertEqual(go(mode="paid-review", env={"OPENAI_API_KEY": ""})[0]["refused"], "KEY_PRESENCE_WRONG_FOR_STEP")
        st, oa = go(mode="checks")
        self.assertNotIn("refused", st)
        self.assertEqual(oa.calls, [])
        st, oa = go(mode="provider-preflight")
        self.assertEqual((oa.calls, st["key_and_model_ok"], st["paid_call_made"]), ([("GET", "/v1/models/gpt-6.2-sol")], True, False))
        st, oa = go(mode="provider-preflight", oa=OA(key_ok=False))
        self.assertEqual(st["refused"], "KEY_OR_MODEL_REJECTED:401")

    def test_a_provider_timeout_after_the_call_is_recorded_as_possibly_billed_and_is_never_retried(self):
        st, oa = go(oa=OA(boom=TimeoutError("t")))
        self.assertEqual(st["refused"], "PAID_CALL_OUTCOME_UNKNOWN")
        self.assertTrue(st["paid_call_made"])                                   # visible to the caller although run() raised
        self.assertEqual(len(oa.posts), 1)

    def test_malformed_and_inconsistent_post_call_output_is_recorded_billed_and_failed(self):
        bad = [({"text": "not json"}, "UNEXPECTED"), ({"review": {**GOOD, "head_sha": "c" * 40}}, "REVIEW_NOT_BOUND_TO_SHA"),
               ({"review": {**GOOD, "blocking_findings": [{"file": "x", "line": 1, "issue": "y"}]}}, "INCONSISTENT_REVIEW"),
               ({"review": {**GOOD, "decision": "MERGE"}}, "MALFORMED_REVIEW"), ({"status": "incomplete"}, "RESPONSE_NOT_COMPLETED"),
               ({"http": 500}, "PAID_CALL_HTTP_500"), ({"usage": {"input_tokens": 5}}, "USAGE_UNREPORTED")]
        for kw, want in bad:
            try:
                st, oa = go(oa=OA(**kw))
                code = st["refused"]
            except Exception as e:  # noqa: BLE001  a non-Refused error surfaces as UNEXPECTED in main()
                code, st, oa = "UNEXPECTED", {"paid_call_made": True}, None
            self.assertEqual(code, want)
            self.assertTrue(st["paid_call_made"], want)
            self.assertNotIn("review", st)

    def test_a_failed_or_unknown_billed_run_beyond_the_first_page_still_blocks_the_same_pr_and_sha(self):
        others = [run_rec(1000 + i, name=f"acc-review pr=9 sha={'d' * 40}") for i in range(250)]
        net = Net(runs=others + [run_rec(5, conclusion="failure", paid="failure")])           # only on page 3
        self.assertEqual(go(net=net)[0]["refused"], "ALREADY_CLAIMED_NO_RETRY")
        for paid, concl in (("success", "success"), ("cancelled", "cancelled"), ("failure", "failure")):
            self.assertEqual(go(net=Net(runs=[run_rec(5, conclusion=concl, paid=paid)]))[0]["refused"], "ALREADY_CLAIMED_NO_RETRY")
        self.assertEqual(go(net=Net(runs=[run_rec(5, status="in_progress", conclusion=None)]))[0]["refused"], "ALREADY_CLAIMED_NO_RETRY")

    def test_runs_that_never_started_the_paid_step_other_shas_and_this_run_do_not_block(self):
        runs = [run_rec(1, paid="skipped"), run_rec(2, name=f"acc-review pr=7 sha={'c' * 40}", paid="success"),
                run_rec(9, paid="success")]                                                   # 9 is this run
        st, oa = go(net=Net(runs=runs))
        self.assertEqual(len(oa.posts), 1)
        self.assertEqual(go(net=Net(runs=[run_rec(i, paid="skipped") for i in range(1, 25)]))[0]["refused"], "RUN_HISTORY_TOO_LONG")
        self.assertEqual(go(net=Net(runs=[run_rec(1000 + i, name="o") for i in range(100 * (rp.MAX_RUN_PAGES + 1))]))[0]["refused"],
                         "RUN_HISTORY_TOO_LONG")

    def test_adversarial_token_heavy_input_is_refused_by_a_byte_level_bound(self):
        # 1 token per byte is the ceiling for any tokenizer: a diff that would cost >cap at that rate is refused up front,
        # and a provider that reports more input tokens than bytes sent is a failure, not a pass.
        heavy = ("+" + "\u2603{}[]<>|\\\\" * 3000 + "\n").encode()                                # multibyte punctuation
        st, oa = go(net=Net(diff=heavy[:rp.MAX_DIFF_BYTES]))
        self.assertIn(st["refused"], ("REQUEST_TOO_LARGE", "WORST_CASE_COST_ABOVE_CAP", "DIFF_UNAVAILABLE_OR_TOO_LARGE"))
        self.assertEqual(oa.calls, [])
        self.assertLessEqual(rp.worst_case_cents(rp.MAX_REQUEST_BYTES), rp.CAP_CENTS)
        st, oa = go(oa=OA(usage={"input_tokens": 10_000_000, "output_tokens": 10, "input_tokens_details": {"cached_tokens": 0}}))
        self.assertEqual((st["refused"], st["paid_call_made"]), ("USAGE_EXCEEDS_BOUND", True))

    def test_an_actual_cost_over_the_cap_fails_closed(self):
        oa = OA()
        real = oa.__call__

        def pricey(method, path, raw):
            rp.RATES = (2000.0, 0.10, 10.0)                                                   # the provider bills far above the bound
            return real(method, path, raw)
        saved = rp.RATES
        try:
            st, _ = go(oa=type("P", (), {"__call__": lambda s, m, p, r: pricey(m, p, r), "calls": oa.calls})())
        finally:
            rp.RATES = saved
        self.assertEqual(st["refused"], "ACTUAL_COST_OVER_CAP")
        self.assertNotIn("review", st)
        self.assertTrue(st["paid_call_made"])

    def test_installation_is_hash_free_because_nothing_is_installed(self):
        t = (HERE.parent / ".github/workflows/acc-review.yml").read_text()
        for bad in ("pip", "requirements", "npm", "uses: actions/cache", "curl", "wget"):
            self.assertNotIn(bad, t)
        tree = ast.parse((HERE / "review_pr.py").read_text())
        mods = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)} | \
               {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertTrue(mods <= set(sys.stdlib_module_names), mods)                           # standard library only

    def test_the_workflow_is_read_only_main_only_and_orders_the_steps_so_the_key_is_exposed_last(self):
        t = (HERE.parent / ".github/workflows/acc-review.yml").read_text()
        for needle in ("workflow_dispatch", "github.ref == 'refs/heads/main'", "environment: acc-trusted", "contents: read",
                       "pull-requests: read", "actions: read", "permissions: {}", "persist-credentials: false",
                       "name: paid-review", "python review_pr.py paid-review"):
            self.assertIn(needle, t)
        for bad in (": write", "pull_request:", "issue_comment", "ANTHROPIC", "ACC_APP", "pull_request_target"):
            self.assertNotIn(bad, t)
        self.assertEqual(t.count("secrets."), 2)
        self.assertLess(t.index("name: checks"), t.index("name: provider-preflight"))
        self.assertLess(t.index("name: provider-preflight"), t.index("name: paid-review"))
        self.assertLess(t.index("name: checks"), t.index("secrets.OPENAI_API_KEY"))          # no key before the checks step
        self.assertEqual(t.count("secrets.OPENAI_API_KEY"), 2)
        for line in t.splitlines():
            if line.strip().startswith("run:"):
                self.assertNotIn("${{", line)


if __name__ == "__main__":
    unittest.main()
