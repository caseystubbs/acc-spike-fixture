"""P1C offline acceptance: review schema, independent evidence, bounded revisions. No network, no model API."""
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from acc import agent, events, review
from acc.agent import AdapterDenied
from tests.helpers import NOW, POL
from tests.test_agent_adapter import JC, JOB, SECRET, SID, FakeAgents, artifacts, denied, patch_text, sha

REQ = iter(range(1, 10_000))


def rid():
    return f"{next(REQ):016x}"


def candidate(patch=None, test=None):
    api = FakeAgents()
    api.files = artifacts(patch, test=test)
    return agent.collect_artifacts(api, JC, POL, SID)


def state(budget=60):
    return review.new_state(JOB, budget)


class ScriptSandbox:
    """Honest by default (derives evidence from the request); overrides let tests make it lie, replay or fail."""

    def __init__(self, passing=True, **override):
        self.passing, self.override, self.calls = passing, override, []

    def evaluate(self, req):
        self.calls.append(req)
        files = agent.parse_patch(req["patch"], JC.allowed_paths, POL)["files"]
        ev = {"request_id": req["request_id"], "base_sha": req["base_sha"], "patch_sha256": sha(req["patch"].encode()),
              "tree_sha256": sha(b"tree" + req["patch"].encode()), "applied_files": files, "command": req["command"],
              "exit_code": 0 if self.passing else 1, "tests_passed": 3 if self.passing else 1,
              "tests_failed": 0 if self.passing else 2, "log_sha256": sha(b"log")}
        ev.update(self.override)
        return {k: v for k, v in ev.items() if v is not DEL}


DEL = object()


class Reviewer:
    def __init__(self, decision="APPROVE", blocking=(), nb=(), cost=2, text=None, **over):
        self.args, self.calls, self.cost, self.text, self.over = (decision, list(blocking), list(nb)), [], cost, text, over

    def __call__(self, req):
        self.calls.append(req)
        d, bf, nb = self.args
        if self.text is not None:
            return {"text": self.text, "cost_cents": self.cost}
        r = {"decision": d, "candidate_sha256": req["candidate_sha256"], "base_sha": req["base_sha"],
             "evidence_sha256": req["evidence_sha256"], "blocking_findings": bf, "non_blocking_findings": nb,
             "rationale": "ok"}
        r.update(self.over)
        return {"text": json.dumps({k: v for k, v in r.items() if v is not DEL}), "cost_cents": self.cost}


def finding(file="fixture/helper.py", line=1, category="correctness", issue="Wrong result for large input."):
    return {"file": file, "line": line, "category": category, "issue": issue}


def go(st, cand, sb=None, rv=None, reserve=10, request_id=None):
    return review.review_candidate(st, JC, POL, cand, sb or ScriptSandbox(), rv or Reviewer(),
                                   request_id=rid() if request_id is None else request_id, reserve_cents=reserve)


def expected(cand, sandbox, **rv_args):
    """Evidence and review hashes derived independently of the approval under test."""
    ev = review.gather_evidence(sandbox, JC, POL, cand, rid())
    req = {"candidate_sha256": cand["patch_sha256"], "base_sha": cand["base_sha"], "evidence_sha256": ev["evidence_sha256"]}
    text = Reviewer("APPROVE", **rv_args)(req)["text"]
    return ev["evidence_sha256"], review._h(review.parse_review(text, cand, ev))


# ---- real-git, real-unittest evidence sandbox (test-only; the adapter itself never executes anything) ------------

BASE = {"fixture/test_helper.py": ("import unittest\nfrom helper import clamp\n\n\nclass T(unittest.TestCase):\n"
                                   "    def test_in(self):\n        self.assertEqual(clamp(5, 0, 10), 5)\n\n"
                                   "    def test_above(self):\n        self.assertEqual(clamp(15, 0, 10), 10)\n\n"
                                   "    def test_below(self):\n        self.assertEqual(clamp(-3, 0, 10), 0)\n"),
        "acc/policy.json": "{}\n"}


def new_file_patch(path, content):
    body = content.rstrip("\n").split("\n")
    return (f"diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/{path}\n"
            f"@@ -0,0 +1,{len(body)} @@\n" + "".join(f"+{ln}\n" for ln in body))


class GitSandbox:
    def __init__(self):
        self.calls = 0

    @staticmethod
    def snap(root):
        return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}

    def evaluate(self, req):
        self.calls += 1
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as pd:
            root = pathlib.Path(d)
            for name, text in BASE.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text)
            before = self.snap(root)
            pf = pathlib.Path(pd) / "p.diff"
            pf.write_text(req["patch"])
            applied = subprocess.run(["git", "apply", str(pf)], cwd=d, capture_output=True, text=True)
            after = self.snap(root)
            changed = sorted(k for k in after if before.get(k) != after[k])
            r = subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "fixture"], cwd=d,
                               capture_output=True, text=True, timeout=60)
            # two runs of the same tree must give the same log: elapsed time and the throwaway folder name are not evidence
            log = re.sub(r" in [0-9]+\.[0-9]+s", " in Ns", r.stderr.replace(os.path.realpath(d), "<root>").replace(d, "<root>"))
            ran = int((re.search(r"Ran (\d+) test", log) or [0, 0])[1])
            bad = sum(int(x) for x in re.findall(r"(?:failures|errors)=(\d+)", log))
            tree = hashlib.sha256(json.dumps(sorted((k, hashlib.sha256(v).hexdigest()) for k, v in after.items())).encode()).hexdigest()
            return {"request_id": req["request_id"], "base_sha": req["base_sha"],
                    "patch_sha256": sha(req["patch"].encode()), "tree_sha256": tree, "applied_files": changed,
                    "command": req["command"], "exit_code": applied.returncode or r.returncode,
                    "tests_passed": max(ran - bad, 0), "tests_failed": bad, "log_sha256": sha(log.encode())}


BUGGY = "def clamp(x, lo, hi):\n    return max(lo, x)\n"
FIXED = "def clamp(x, lo, hi):\n    return max(lo, min(x, hi))\n"
HAVE_GIT = shutil.which("git") is not None


@unittest.skipUnless(HAVE_GIT, "git not installed")
class RevisionDemoTests(unittest.TestCase):
    def test_buggy_candidate_gets_revise_then_the_fixed_one_is_approved_and_bound(self):
        sb = GitSandbox()

        def smart(req):  # a mock reviewer that reads the independent evidence it was given
            if not req["evidence"]["tests_ok"]:
                return Reviewer("REVISE", [finding(issue="clamp ignores the upper bound.")])(req)
            return Reviewer("APPROVE", nb=["Consider a docstring."])(req)
        buggy = candidate(new_file_patch("fixture/helper.py", BUGGY))  # the agent's own claim says exit 0
        self.assertEqual(buggy["claimed_test"]["exit_code"], 0)
        st, out = go(state(), buggy, sb, smart)
        self.assertEqual((out["outcome"], st.revisions_used, st.status), ("REVISE", 1, "ACTIVE"))
        self.assertEqual([f["category"] for f in out["blocking_findings"]], ["test_failure", "correctness"])
        self.assertIsNone(out["approval"])
        fixed = candidate(new_file_patch("fixture/helper.py", FIXED))
        st, out = go(st, fixed, sb, smart)
        self.assertEqual((out["outcome"], st.status, st.reviews, st.revisions_used), ("APPROVED", "APPROVED", 2, 1))
        ap = out["approval"]
        ev, rh = expected(fixed, sb, nb=["Consider a docstring."])
        kw = {"job_id": JOB, "evidence_sha256": ev, "review_sha256": rh}
        self.assertTrue(review.approval_matches(ap, fixed, **kw))
        self.assertFalse(review.approval_matches(ap, buggy, **kw))  # a different candidate cannot use this approval
        self.assertFalse(review.approval_matches(ap, {**fixed, "base_sha": "c" * 40}, **kw))
        self.assertEqual(ap["files"], ["fixture/helper.py"])

    def test_header_mismatch_that_git_applies_to_a_protected_file_is_caught_by_the_tree_evidence(self):
        evil = ("diff --git a/fixture/helper.py b/fixture/helper.py\n--- a/acc/policy.json\n+++ b/acc/policy.json\n"
                "@@ -1 +1 @@\n-{}\n+{\"x\":1}\n")
        denied("HEADER_PATH_MISMATCH", agent.parse_patch, evil, JC.allowed_paths, POL)  # the adapter already refuses it
        forged = candidate(new_file_patch("fixture/helper.py", FIXED))  # bypass the parser: hand-build a lying candidate
        forged.update(patch=evil.encode(), patch_sha256=sha(evil.encode()), files=["fixture/helper.py"])
        denied("PATH_NOT_ALLOWED", review.gather_evidence, GitSandbox(), JC, POL, forged, rid())  # git changed acc/policy.json
        st, out = go(state(), forged, GitSandbox(), Reviewer())
        self.assertEqual((out["outcome"], out["code"]), ("BLOCKED", "HEADER_PATH_MISMATCH"))  # re-parsed, never trusted
        self.assertIsNone(out["approval"])


class EvidenceBlocksApprovalTests(unittest.TestCase):
    def test_every_evidence_defect_blocks_even_when_the_reviewer_approves(self):
        cand = candidate()
        other = sha(b"other")
        cases = [("STALE_EVIDENCE", {"request_id": "f" * 16}), ("BASE_MISMATCH", {"base_sha": "d" * 40}),
                 ("CANDIDATE_MISMATCH", {"patch_sha256": other}), ("PATH_NOT_ALLOWED", {"applied_files": ["acc/policy.json"]}),
                 ("PATH_NOT_ALLOWED", {"applied_files": ["fixture/helper.py", ".github/workflows/x.yml"]}),
                 ("SCOPE_MISMATCH", {"applied_files": ["fixture/helper.py", "fixture/extra.py"]}),
                 ("SCOPE_MISMATCH", {"applied_files": ["fixture/other.py"]}),
                 ("COMMAND_MISMATCH", {"command": "python -m pytest -q fixture"}),
                 ("BAD_EVIDENCE", {"exit_code": "0"}), ("BAD_EVIDENCE", {"tests_passed": True is None}),
                 ("BAD_EVIDENCE", {"tree_sha256": "xyz"}), ("BAD_EVIDENCE", {"extra": 1}),
                 ("BAD_EVIDENCE", {"log_sha256": DEL}), ("BAD_EVIDENCE", {"applied_files": []})]
        for code, over in cases:
            with self.subTest(code=code, over=sorted(over)):
                rv = Reviewer("APPROVE")
                st, out = go(state(), cand, ScriptSandbox(**over), rv)
                self.assertEqual((out["outcome"], out["code"], out["approval"]), ("BLOCKED", code, None))
                self.assertEqual((rv.calls, st.spent_cents, st.status, st.blocked), ([], 0, "ACTIVE", 1))

    def test_replayed_evidence_and_reused_request_ids_are_stale(self):
        cand = candidate()
        old = ScriptSandbox()
        st, out = go(state(), cand, old, Reviewer("REVISE", [finding()]), request_id="a" * 16)
        self.assertEqual(out["outcome"], "REVISE")
        replay = ScriptSandbox(request_id="a" * 16)  # sandbox replays the previous answer for a new request
        cand2 = candidate(patch_text(extra="+# v2\n"))
        st, out = go(st, cand2, replay, Reviewer(), request_id="b" * 16)
        self.assertEqual(out["code"], "STALE_EVIDENCE")
        st, out = go(st, cand2, ScriptSandbox(), Reviewer(), request_id="a" * 16)  # caller reuses an id
        self.assertEqual(out["code"], "STALE_EVIDENCE")
        denied("BAD_REQUEST_ID", review.gather_evidence, ScriptSandbox(), JC, POL, cand, "nope")

    def test_failed_tests_block_approval_even_if_the_reviewer_approves(self):
        cand = candidate()
        rv = Reviewer("APPROVE")
        st, out = go(state(), cand, ScriptSandbox(passing=False), rv)
        self.assertEqual((out["outcome"], out["code"], out["approval"]), ("REVISE", "TESTS_FAILED", None))
        self.assertEqual(out["blocking_findings"][0]["category"], "test_failure")
        self.assertEqual((st.status, st.revisions_used, len(rv.calls)), ("ACTIVE", 1, 1))
        zero = ScriptSandbox(tests_passed=0, tests_failed=0, exit_code=0)  # nothing ran: not a pass
        self.assertEqual(go(state(), cand, zero)[1]["code"], "TESTS_FAILED")
        self.assertEqual(go(state(), cand, ScriptSandbox(tests_failed=1))[1]["code"], "TESTS_FAILED")

    def test_an_unauthorized_command_or_a_hand_built_candidate_is_refused(self):
        cand = candidate()
        bad = dataclasses.replace(JC, allowed_commands=("python -m pytest -q fixture",))
        denied("COMMAND_NOT_ALLOWED", review.gather_evidence, ScriptSandbox(), bad, POL, cand, rid())
        for name, mut in (("hash", {"patch_sha256": sha(b"x")}), ("files", {"files": ["fixture/other.py"]}),
                          ("base", {"base_sha": "e" * 40}), ("extra key", {"approved": True})):
            with self.subTest(name=name):
                st, out = go(state(), {**cand, **mut})
                self.assertEqual((out["outcome"], out["code"]), ("BLOCKED", "CANDIDATE_INVALID"))


class ReviewSchemaTests(unittest.TestCase):
    def blocked(self, rv, code):
        cand = candidate()
        st, out = go(state(), cand, ScriptSandbox(), rv)
        self.assertEqual((out["outcome"], out["code"], out["approval"]), ("BLOCKED", code, None))
        self.assertEqual((st.reviews, st.seen, st.spent_cents), (0, frozenset(), rv.cost))  # paid for, not counted or sealed
        return st

    def test_malformed_reviews_block_approval(self):
        for text in ("not json", "[]", "{}", "NaN", json.dumps({"decision": "APPROVE"}), "x" * 20_001):
            with self.subTest(text=text[:20]):
                self.blocked(Reviewer(text=text), "MALFORMED_REVIEW")
        for over in ({"decision": "MAYBE"}, {"extra": 1}, {"rationale": 5}, {"blocking_findings": "none"},
                     {"decision": "APPROVE", "blocking_findings": [finding()]},  # approve with blockers
                     {"decision": "REVISE", "blocking_findings": []},              # revise with nothing to fix
                     {"decision": "REVISE", "blocking_findings": [finding(category="style")]},   # no cosmetic class exists
                     {"decision": "REVISE", "blocking_findings": [finding(file="acc/policy.json")]},  # outside the candidate
                     {"decision": "REVISE", "blocking_findings": [finding(line=0)]},
                     {"decision": "REVISE", "blocking_findings": [finding(line=True)]},
                     {"decision": "REVISE", "blocking_findings": [{**finding(), "extra": 1}]},
                     {"decision": "REVISE", "blocking_findings": [finding()] * 11},
                     {"non_blocking_findings": ["x"] * 11}, {"non_blocking_findings": [5]}):
            with self.subTest(over=str(over)[:60]):
                self.blocked(Reviewer(**over), "MALFORMED_REVIEW")
        self.blocked(Reviewer(candidate_sha256=DEL), "MALFORMED_REVIEW")

    def test_unhashable_or_wrongly_typed_fields_are_blocked_and_accounted_not_crashes(self):
        for over in ({"decision": []}, {"decision": {}}, {"decision": 5}, {"decision": None},
                     {"decision": "REVISE", "blocking_findings": [finding(category={})]},
                     {"decision": "REVISE", "blocking_findings": [finding(category=[])]},
                     {"decision": "REVISE", "blocking_findings": [finding(file={})]},
                     {"decision": "REVISE", "blocking_findings": [finding(file=[])]},
                     {"decision": "REVISE", "blocking_findings": [finding(issue={})]},
                     {"candidate_sha256": []}, {"base_sha": {}}, {"evidence_sha256": []},
                     {"non_blocking_findings": [[]]}, {"non_blocking_findings": [{}]}):
            with self.subTest(over=str(over)[:60]):
                st = self.blocked(Reviewer(**over), "MALFORMED_REVIEW" if "decision" in over or "non_blocking_findings" in over
                                  or "blocking_findings" in over else "REVIEW_BINDING_MISMATCH")
                self.assertEqual((st.blocked, st.status), (1, "ACTIVE"))

    def test_duplicate_json_keys_are_ambiguous_and_rejected(self):
        valid = Reviewer()({"candidate_sha256": "", "base_sha": "", "evidence_sha256": ""})["text"]
        for name, build in (("decision", lambda r: '{"decision": "REVISE", ' + json.dumps(r)[1:]),
                            ("rationale", lambda r: json.dumps(r)[:-1] + ', "rationale": "again"}'),
                            ("blocking", lambda r: json.dumps(r)[:-1] + ', "blocking_findings": []}')):
            with self.subTest(name=name):
                def text_for(req, build=build):
                    r = json.loads(Reviewer()(req)["text"])
                    return {"text": build(r), "cost_cents": 2}
                cand = candidate()
                st, out = go(state(), cand, ScriptSandbox(), text_for)
                self.assertEqual((out["outcome"], out["code"], out["approval"], st.spent_cents), ("BLOCKED", "MALFORMED_REVIEW", None, 2))

    def test_malformed_reviews_still_reach_the_stop_rule(self):
        st, codes = state(), []
        for i in range(3):
            st, out = go(st, candidate(patch_text(extra=f"+# m{i}\n")), ScriptSandbox(), Reviewer([]))
            codes.append((out["outcome"], out["code"]))
        self.assertEqual(codes, [("BLOCKED", "MALFORMED_REVIEW")] * 2 + [("PAUSED", "TOO_MANY_BLOCKED_REVIEWS")])
        self.assertEqual((st.status, st.spent_cents), ("PAUSED", 6))

    def test_request_id_and_claimed_command_shapes_are_validated_before_membership(self):
        rv, sb = Reviewer(), ScriptSandbox()
        for bad in ([], {}, 5, None, "xyz", ["a" * 16]):
            with self.subTest(request_id=repr(bad)):
                st, out = review.review_candidate(state(), JC, POL, candidate(), sb, rv, request_id=bad, reserve_cents=5)
                self.assertEqual((out["outcome"], out["code"], st.blocked), ("BLOCKED", "BAD_REQUEST_ID", 1))
        cand = candidate()
        for claimed in ({**cand["claimed_test"], "command": ["python"]}, {**cand["claimed_test"], "command": {}}, "x", None, {}):
            with self.subTest(claimed=str(claimed)[:30]):
                st, out = go(state(), {**cand, "claimed_test": claimed}, sb, rv)
                self.assertEqual((out["outcome"], out["code"]), ("BLOCKED", "CANDIDATE_INVALID"))
        self.assertEqual((rv.calls, sb.calls), ([], []))

    def test_review_must_be_bound_to_this_candidate_base_and_evidence(self):
        for k, v in (("candidate_sha256", sha(b"other")), ("base_sha", "9" * 40), ("evidence_sha256", sha(b"other"))):
            with self.subTest(k=k):
                self.blocked(Reviewer(**{k: v}), "REVIEW_BINDING_MISMATCH")

    def test_secret_content_never_passes_in_either_direction(self):
        self.blocked(Reviewer(rationale="use " + SECRET), "SECRET_IN_REVIEW")
        cand = candidate()
        bad = dataclasses.replace(JC, acceptance_criteria=("fine", "key " + SECRET))
        rv = Reviewer()
        st, out = review.review_candidate(state(), bad, POL, cand, ScriptSandbox(), rv, request_id=rid(), reserve_cents=5)
        self.assertEqual(out["code"], "SECRET_IN_REVIEW_REQUEST")
        self.assertEqual(rv.calls, [])

    def test_schema_constant_matches_the_parser_and_the_request_carries_no_log_or_claim(self):
        self.assertEqual(set(review.REVIEW_SCHEMA["required"]), review._REVIEW_KEYS)
        rv = Reviewer()
        go(state(), candidate(), ScriptSandbox(), rv)
        req = rv.calls[0]
        self.assertNotIn("log_sha256", json.dumps(req["evidence"]))
        self.assertNotIn("claimed_test", req)
        self.assertEqual(req["files"], ["fixture/helper.py"])


class FailClosedAccountingTests(unittest.TestCase):
    """Review blocker 1: cost and failure accounting cannot be hidden, clamped or approved around."""

    def test_actual_cost_above_the_reserve_is_recorded_in_full_and_never_approved(self):
        for decision in ("APPROVE", "REVISE"):
            with self.subTest(decision=decision):
                cand, sb = candidate(), ScriptSandbox()
                rv = Reviewer(decision, [finding()] if decision == "REVISE" else [], cost=99)
                st, out = go(state(12), cand, sb, rv, reserve=8)
                self.assertEqual((out["outcome"], out["code"], out["approval"]), ("PAUSED", "COST_OVER_RESERVE", None))
                self.assertEqual((st.spent_cents, st.status, st.approved_candidate, st.seen), (99, "PAUSED", None, frozenset()))
                rv2, sb2 = Reviewer(), ScriptSandbox()
                st2, out2 = go(st, candidate(patch_text(extra="+# next\n")), sb2, rv2, reserve=8)  # nothing after a pause
                self.assertEqual((out2["code"], rv2.calls, sb2.calls, st2.spent_cents), ("JOB_PAUSED", [], [], 99))

    def test_a_reviewer_exception_charges_the_reserve_stops_and_is_never_retried(self):
        class Boom:
            calls = 0

            def __call__(self, req):
                Boom.calls += 1
                raise TimeoutError("provider timed out")
        rid1 = rid()
        st, out = go(state(30), candidate(), ScriptSandbox(), Boom(), reserve=8, request_id=rid1)
        self.assertEqual((out["outcome"], out["code"], st.spent_cents, st.status), ("PAUSED", "REVIEWER_FAILED", 8, "PAUSED"))
        self.assertIn(rid1, st.requests)  # the request identity is kept
        self.assertNotIn("timed out", json.dumps(out))
        st2, out2 = go(st, candidate(), ScriptSandbox(), Boom(), reserve=8, request_id=rid1)  # blind retry, same id
        self.assertEqual((out2["code"], Boom.calls, st2.spent_cents), ("JOB_PAUSED", 1, 8))

    def test_missing_or_invalid_cost_charges_the_reserve_and_stops(self):
        class Raw:
            def __init__(self, ret):
                self.ret = ret

            def __call__(self, req):
                return self.ret(req) if callable(self.ret) else self.ret
        good = lambda req: json.loads(json.dumps(Reviewer()(req)))
        for name, ret in (("none", lambda r: {**good(r), "cost_cents": None}), ("string", lambda r: {**good(r), "cost_cents": "5"}),
                          ("negative", lambda r: {**good(r), "cost_cents": -1}), ("bool", lambda r: {**good(r), "cost_cents": True}),
                          ("float", lambda r: {**good(r), "cost_cents": 2.5}), ("absent", lambda r: {"text": good(r)["text"]}),
                          ("not a dict", "approve"), ("none return", None)):
            with self.subTest(name=name):
                st, out = go(state(30), candidate(), ScriptSandbox(), Raw(ret), reserve=8)
                self.assertEqual((out["outcome"], out["code"], out["approval"], st.spent_cents, st.status),
                                 ("PAUSED", "COST_UNREPORTED", None, 8, "PAUSED"))

    def test_an_unknown_evidence_service_failure_is_a_recorded_block_not_a_crash(self):
        class Down:
            def evaluate(self, req):
                raise TimeoutError("sandbox down")
        rv, rid2 = Reviewer(), rid()
        st, out = go(state(), candidate(), Down(), rv, request_id=rid2)
        self.assertEqual((out["outcome"], out["code"], rv.calls, st.spent_cents, st.blocked), ("BLOCKED", "EVIDENCE_UNAVAILABLE", [], 0, 1))
        self.assertIn(rid2, st.requests)

    def test_valid_happy_path_still_approves_and_charges_actual_cost(self):
        cand, sb = candidate(), ScriptSandbox()
        st, out = go(state(), cand, sb, Reviewer("APPROVE", nb=["n"], cost=3), reserve=8)
        self.assertEqual((out["outcome"], st.status, st.spent_cents, st.reviews), ("APPROVED", "APPROVED", 3, 1))
        ev, rh = expected(cand, sb, nb=["n"])
        self.assertTrue(review.approval_matches(out["approval"], cand, job_id=JOB, evidence_sha256=ev, review_sha256=rh))


class ApprovalBindingTests(unittest.TestCase):
    """Review blocker 2: the approval check recomputes the real bytes and demands complete, matching bindings."""

    def setUp(self):
        self.cand, self.sb = candidate(), ScriptSandbox()
        st, out = go(state(), self.cand, self.sb, Reviewer("APPROVE", nb=["n"]))
        self.ap = out["approval"]
        self.ev, self.rh = expected(self.cand, self.sb, nb=["n"])
        self.kw = {"job_id": JOB, "evidence_sha256": self.ev, "review_sha256": self.rh}

    def test_exact_result_matches(self):
        self.assertTrue(review.approval_matches(self.ap, self.cand, **self.kw))

    def test_tampered_patch_bytes_with_unchanged_metadata_do_not_match(self):
        tampered = {**self.cand, "patch": self.cand["patch"].replace(b"return 1", b"return 2")}
        self.assertEqual(tampered["patch_sha256"], self.cand["patch_sha256"])  # metadata still claims the old hash
        self.assertFalse(review.approval_matches(self.ap, tampered, **self.kw))
        self.assertFalse(review.approval_matches(self.ap, {k: v for k, v in self.cand.items() if k != "patch"}, **self.kw))
        self.assertFalse(review.approval_matches(self.ap, {**self.cand, "patch": "text"}, **self.kw))

    def test_incomplete_or_mismatched_bindings_do_not_match(self):
        for name, ap in (("no evidence or review", {k: v for k, v in self.ap.items() if k not in ("evidence_sha256", "review_sha256")}),
                         ("no evidence", {k: v for k, v in self.ap.items() if k != "evidence_sha256"}),
                         ("no review", {k: v for k, v in self.ap.items() if k != "review_sha256"}),
                         ("extra key", {**self.ap, "authorized": True}), ("wrong job", {**self.ap, "job_id": "job-99"}),
                         ("wrong evidence", {**self.ap, "evidence_sha256": sha(b"x")}),
                         ("wrong review", {**self.ap, "review_sha256": sha(b"x")}),
                         ("wrong base", {**self.ap, "base_sha": "c" * 40}), ("wrong files", {**self.ap, "files": ["fixture/x.py"]}),
                         ("wrong patch", {**self.ap, "patch_sha256": sha(b"x")}), ("not a dict", [self.ap]), ("none", None),
                         ("unhashable", {**self.ap, "files": {}})):
            with self.subTest(name=name):
                self.assertFalse(review.approval_matches(ap, self.cand, **self.kw))

    def test_expected_values_are_required_and_must_match(self):
        for kw in ({**self.kw, "job_id": "job-99"}, {**self.kw, "evidence_sha256": sha(b"x")},
                   {**self.kw, "review_sha256": sha(b"x")}, {**self.kw, "evidence_sha256": "zz"}, {**self.kw, "review_sha256": None},
                   {**self.kw, "job_id": ["job-7"]}):
            with self.subTest(kw=str(kw)[:50]):
                self.assertFalse(review.approval_matches(self.ap, self.cand, **kw))
        with self.assertRaises(TypeError):
            review.approval_matches(self.ap, self.cand)  # the expectations cannot be omitted


class StopRuleTests(unittest.TestCase):
    def test_at_most_three_unsuccessful_revisions_then_pause(self):
        st, outs = state(60), []
        for i in range(4):
            st, out = go(st, candidate(patch_text(extra=f"+# v{i}\n")), ScriptSandbox(), Reviewer("REVISE", [finding()]))
            outs.append((out["outcome"], out["code"]))
        self.assertEqual(outs, [("REVISE", None)] * 3 + [("PAUSED", "REVISIONS_EXHAUSTED")])
        self.assertEqual((st.status, st.revisions_used, st.reviews), ("PAUSED", 3, 4))
        rv, sb = Reviewer(), ScriptSandbox()
        st2, out = go(st, candidate(patch_text(extra="+# v9\n")), sb, rv)
        self.assertEqual((out["outcome"], out["code"], rv.calls, sb.calls), ("DENIED", "JOB_PAUSED", [], []))

    def test_no_repeat_review_of_the_same_candidate_and_evidence(self):
        cand = candidate()
        st, out = go(state(), cand, ScriptSandbox(), Reviewer("REVISE", [finding()]))
        self.assertEqual(out["outcome"], "REVISE")
        rv = Reviewer()
        st2, out = go(st, cand, ScriptSandbox(), rv)  # same patch, same independent evidence, fresh request id
        self.assertEqual((out["outcome"], out["code"], rv.calls), ("BLOCKED", "REPEAT_REVIEW", []))
        self.assertEqual((st2.spent_cents, st2.reviews), (st.spent_cents, st.reviews))
        st3, out = go(st2, cand, ScriptSandbox(tree_sha256=sha(b"changed environment")), Reviewer())  # evidence did change
        self.assertEqual(out["outcome"], "APPROVED")

    def test_non_blocking_findings_never_reopen_or_return_work(self):
        cand = candidate()
        st, out = go(state(), cand, ScriptSandbox(), Reviewer("APPROVE", nb=["rename x", "add docstring", "spacing"]))
        self.assertEqual((out["outcome"], out["nonblocking_count"], out["blocking_findings"]), ("APPROVED", 3, []))
        self.assertEqual(st.revisions_used, 0)
        rv, sb = Reviewer("REVISE", [finding()]), ScriptSandbox()
        st2, out = go(st, candidate(patch_text(extra="+# polish\n")), sb, rv)  # no cosmetic reopen after approval
        self.assertEqual((out["outcome"], out["code"], rv.calls, sb.calls), ("DENIED", "JOB_FINISHED", [], []))
        _, out = go(state(), cand, ScriptSandbox(), Reviewer("REVISE", [finding()], nb=["style note"]))
        self.assertNotIn("style note", json.dumps(out))  # only material blockers go back to the developer

    def test_reject_and_escalate_are_terminal(self):
        for decision, status in (("REJECT", "REJECTED"), ("ESCALATE", "NEEDS_HUMAN")):
            st, out = go(state(), candidate(), ScriptSandbox(), Reviewer(decision, [finding()]))
            self.assertEqual((out["outcome"], st.status, out["approval"]), (status, status, None))
            self.assertEqual(go(st, candidate(), ScriptSandbox())[1]["code"], "JOB_FINISHED")

    def test_budget_is_reserved_before_any_work(self):
        sb, rv = ScriptSandbox(), Reviewer(cost=4)
        st, out = go(state(10), candidate(), sb, rv, reserve=11)
        self.assertEqual((out["outcome"], out["code"], sb.calls, rv.calls), ("DENIED", "BAD_BUDGET", [], []))
        st = state(12)
        st, out = go(st, candidate(), sb, rv, reserve=8)
        self.assertEqual((out["outcome"], st.spent_cents), ("APPROVED", 4))
        st = state(12)
        st, out = go(st, candidate(), ScriptSandbox(), Reviewer("REVISE", [finding()], cost=9), reserve=8)
        self.assertEqual((out["outcome"], out["code"], st.spent_cents, st.status), ("PAUSED", "COST_OVER_RESERVE", 9, "PAUSED"))
        st = state(12)
        st, _ = go(st, candidate(), ScriptSandbox(), Reviewer("REVISE", [finding()], cost=8), reserve=8)  # exactly the reserve is fine
        self.assertEqual(st.spent_cents, 8)
        sb2, rv2 = ScriptSandbox(), Reviewer()
        st, out = go(st, candidate(patch_text(extra="+# v2\n")), sb2, rv2, reserve=8)  # 8 + 8 > 12
        self.assertEqual((out["outcome"], out["code"], st.status, sb2.calls, rv2.calls), ("PAUSED", "BUDGET_EXHAUSTED", "PAUSED", [], []))

    def test_cancellation_denies_all_future_work_even_after_approval(self):
        sb, rv = ScriptSandbox(), Reviewer()
        st = review.cancel(state())
        st, out = go(st, candidate(), sb, rv)
        self.assertEqual((out["outcome"], out["code"], sb.calls, rv.calls), ("DENIED", "JOB_CANCELLED", [], []))
        st, _ = go(state(), candidate(), ScriptSandbox(), Reviewer())
        st = review.cancel(st)
        self.assertEqual(go(st, candidate(patch_text(extra="+# n\n")))[1]["code"], "JOB_CANCELLED")

    def test_repeated_evidence_or_review_failures_pause_the_job(self):
        st = state()
        codes = []
        for i in range(3):
            st, out = go(st, candidate(patch_text(extra=f"+# b{i}\n")), ScriptSandbox(base_sha="d" * 40), Reviewer())
            codes.append((out["outcome"], out["code"]))
        self.assertEqual(codes, [("BLOCKED", "BASE_MISMATCH")] * 2 + [("PAUSED", "TOO_MANY_BLOCKED_REVIEWS")])
        self.assertEqual(st.status, "PAUSED")

    def test_review_decision_event_is_valid_and_carries_no_finding_text(self):
        cand = candidate()
        st, out = go(state(), cand, ScriptSandbox(), Reviewer("REVISE", [finding(issue="secret sauce wording")]))
        data = review.review_event_data(out, st, cand)
        e = events.build_event("REVIEW_DECISION", JOB, 6, NOW, POL.version, role="supervisor", data=data)
        self.assertNotIn("sauce", events.render(e))

    def test_module_has_no_io_environment_or_execution(self):
        import ast
        src = pathlib.Path(review.__file__).read_text()
        tree = ast.parse(src)
        names = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)}
        names |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertFalse(names & {"os", "sys", "subprocess", "socket", "urllib", "http", "requests", "openai", "anthropic"})
        self.assertNotRegex(src, r"os\.environ|getenv")


if __name__ == "__main__":
    unittest.main()
