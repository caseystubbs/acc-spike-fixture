"""Offline tests for gate/verifier.py: mocked transport, synthetic receipts, decisions only."""
import ast
import copy
import hashlib
import json
import unittest
from pathlib import Path

from gate import verifier as v

BASE = "a" * 40
HEAD = "b" * 40
OTHER = "c" * 40
ROOT = Path(__file__).resolve().parent.parent


def new_file(path, body="x = 1"):
    return f"diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+{body}\n"


def del_file(path):
    return f"diff --git a/{path} b/{path}\ndeleted file mode 100644\nindex 1111111..0000000\n--- a/{path}\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"


def mod_file(path):
    return f"diff --git a/{path} b/{path}\nindex 1..2 100644\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-x\n+y\n"


SPIKE_DIFF = del_file(v.SPIKE).encode()
STACK_DIFF = (new_file("acc/new.py") + new_file("tests/test_new.py")).encode()
GOOD_WF = "name: x\non:\n  issues:\n    types: [opened]\npermissions:\n  contents: read\n  issues: write\n"


def make_receipt(number, kind, diff, file_list, base=BASE, head=HEAD, **over):
    r = {"synthetic": True, "repo": v.REPO, "pr": number, "cls": kind, "base_sha": base, "head_sha": head,
         "diff_sha256": hashlib.sha256(diff).hexdigest(), "files": [list(f) for f in file_list]}
    r.update(over)
    r["id"] = v.receipt_id(r)
    return r


def receipts(*rows):
    return v.TrustedReceipts.from_json(json.dumps(list(rows)))


class MockTransport:
    """Inert: serves canned data, records calls, has no write methods at all."""

    def __init__(self, diff, files, number=12, main=BASE, **pr_over):
        self.pr = {"number": number, "state": "open", "base_ref": "main", "base_sha": BASE, "head_sha": HEAD,
                   "head_repo": v.REPO, "title": "t", "body": "b"}
        self.pr.update(pr_over)
        self.diff, self.files, self.main, self.calls = diff, files, main, []
        self.on_get_pr = None
        self.n = 0

    def get_pr(self, repo, number):
        self.calls.append("get_pr")
        self.n += 1
        if self.on_get_pr:
            self.on_get_pr(self, self.n)
        return copy.deepcopy(self.pr)

    def get_main_sha(self, repo):
        self.calls.append("get_main_sha")
        return self.main

    def get_diff(self, repo, number, head):
        self.calls.append("get_diff")
        return self.diff

    def get_files(self, repo, number, head):
        self.calls.append("get_files")
        return copy.deepcopy(self.files)


SPIKE_FILES = [{"filename": v.SPIKE, "status": "removed"}]
STACK_FILES = [{"filename": "acc/new.py", "status": "added"}, {"filename": "tests/test_new.py", "status": "added"}]


def spike_setup(**kw):
    t = MockTransport(SPIKE_DIFF, SPIKE_FILES, **kw)
    return t, receipts(make_receipt(12, "RETIRE_SPIKE", SPIKE_DIFF, [(v.SPIKE, "removed")]))


def stack_setup(diff=STACK_DIFF, files=STACK_FILES, number=13):
    t = MockTransport(diff, files, number=number)
    fl = [(f["filename"], f["status"]) for f in files]
    return t, receipts(make_receipt(number, "STACK", diff, fl))


class Positive(unittest.TestCase):
    def test_retire_spike_offline_decision(self):
        t, r = spike_setup()
        d = v.verify_bootstrap(t, r, 12)
        self.assertEqual((d.allowed, d.code, d.cls), (True, "OFFLINE_RECEIPT_MATCH", "RETIRE_SPIKE"))
        self.assertEqual(d.receipt_id, r.by_pr[(v.REPO, 12)]["id"])

    def test_stack_offline_decision(self):
        t, r = stack_setup()
        d = v.verify_bootstrap(t, r, 13)
        self.assertEqual((d.allowed, d.cls), (True, "STACK"))

    def test_stack_with_clean_intake_workflow(self):
        wf = "diff --git a/{p} b/{p}\nnew file mode 100644\n--- /dev/null\n+++ b/{p}\n@@ -0,0 +1 @@\n".format(p=v.INTAKE)
        wf += "".join("+" + ln + "\n" for ln in GOOD_WF.splitlines())
        diff = (new_file("acc/a.py") + wf).encode()
        files = [{"filename": "acc/a.py", "status": "added"}, {"filename": v.INTAKE, "status": "added"}]
        t, r = stack_setup(diff, files)
        self.assertTrue(v.verify_bootstrap(t, r, 13).allowed)

    def test_every_decision_is_inert_and_says_so(self):
        t, r = spike_setup()
        d = v.verify_bootstrap(t, r, 12)
        self.assertTrue(d.offline_only)
        self.assertFalse(d.posts_check)
        self.assertFalse(d.revocable_by_shutdown)
        self.assertFalse(d.enforces_expiry)
        self.assertEqual(set(t.calls), {"get_pr", "get_main_sha", "get_diff", "get_files"})
        self.assertFalse([n for n in dir(t) if n.startswith(("post", "put", "create", "merge", "update"))])


class Receipts(unittest.TestCase):
    def deny(self, t, r, code, n=12):
        d = v.verify_bootstrap(t, r, n)
        self.assertEqual((d.allowed, d.code), (False, code))

    def test_absent_trusted_receipt(self):
        t, _ = spike_setup()
        self.deny(t, v.TrustedReceipts.empty(), "NO_TRUSTED_RECEIPT")

    def test_receipt_for_a_different_pr_does_not_apply(self):
        t, r = spike_setup()
        self.deny(t, r, "NO_TRUSTED_RECEIPT", n=99)

    def test_receipts_must_be_the_trusted_type_not_pr_data(self):
        t, _ = spike_setup()
        self.deny(t, {"12": "anything"}, "BAD_ARGUMENTS")
        self.deny(t, None, "BAD_ARGUMENTS")

    def test_spoofed_receipt_id_is_rejected_at_load(self):
        row = make_receipt(12, "RETIRE_SPIKE", SPIKE_DIFF, [(v.SPIKE, "removed")])
        row["diff_sha256"] = "0" * 64  # id no longer matches the fields
        with self.assertRaises(v.Deny) as c:
            receipts(row)
        self.assertEqual(c.exception.code, "RECEIPT_ID_MISMATCH")

    def test_non_synthetic_receipt_is_refused(self):
        row = make_receipt(12, "RETIRE_SPIKE", SPIKE_DIFF, [(v.SPIKE, "removed")], synthetic=False)
        with self.assertRaises(v.Deny) as c:
            receipts(row)
        self.assertEqual(c.exception.code, "RECEIPT_NOT_SYNTHETIC")

    def test_malformed_ambiguous_and_extra_field_receipts(self):
        good = make_receipt(12, "RETIRE_SPIKE", SPIKE_DIFF, [(v.SPIKE, "removed")])
        for bad, code in ((good | {"extra": 1}, "RECEIPTS_MALFORMED"), ("not json", "RECEIPTS_MALFORMED")):
            with self.assertRaises(v.Deny) as c:
                v.TrustedReceipts.from_json(bad if isinstance(bad, str) else json.dumps([bad]))
            self.assertEqual(c.exception.code, code)
        with self.assertRaises(v.Deny) as c:
            receipts(good, good)
        self.assertEqual(c.exception.code, "RECEIPTS_AMBIGUOUS")
        with self.assertRaises(v.Deny):
            receipts(make_receipt(12, "CANDIDATE", SPIKE_DIFF, []))

    def test_receipt_mismatches(self):
        for over, code in (({"base_sha": OTHER}, "RECEIPT_REFS_MISMATCH"), ({"head_sha": OTHER}, "RECEIPT_REFS_MISMATCH"),
                           ({"diff_sha256": "1" * 64}, "RECEIPT_DIFF_MISMATCH"),
                           ({"files": [[v.SPIKE, "modified"]]}, "RECEIPT_FILES_MISMATCH"),
                           ({"cls": "STACK"}, "CLASS_MISMATCH")):
            t, _ = spike_setup()
            row = make_receipt(12, "RETIRE_SPIKE", SPIKE_DIFF, [(v.SPIKE, "removed")], **over)
            self.deny(t, receipts(row), code)


class Candidate(unittest.TestCase):
    def deny(self, t, r, code, n=12):
        d = v.verify_bootstrap(t, r, n)
        self.assertEqual((d.allowed, d.code), (False, code), d)

    def test_changed_base_or_stale_main(self):
        t, r = spike_setup(main=OTHER)
        self.deny(t, r, "BASE_NOT_CURRENT")

    def test_head_or_base_changes_between_reads(self):
        t, r = spike_setup()
        t.on_get_pr = lambda tr, n: tr.pr.update(head_sha=OTHER) if n == 2 else None
        self.deny(t, r, "CHANGED_DURING_VERIFY")
        t, r = spike_setup()
        t.on_get_pr = lambda tr, n: tr.pr.update(base_sha=OTHER) if n == 2 else None
        self.deny(t, r, "CHANGED_DURING_VERIFY")

    def test_new_head_without_new_receipt(self):
        t, r = spike_setup(head_sha=OTHER)
        self.deny(t, r, "RECEIPT_REFS_MISMATCH")

    def test_pr_shape_denials(self):
        for over, code in (({"state": "closed"}, "PR_NOT_OPEN"), ({"merged": True}, "PR_NOT_OPEN"),
                           ({"draft": True}, "PR_NOT_OPEN"), ({"base_ref": "dev"}, "BASE_REF"),
                           ({"head_repo": "evil/fork"}, "FORK_OR_OTHER_REPO"), ({"head_sha": "xyz"}, "PR_MALFORMED"),
                           ({"number": 5}, "PR_MISMATCH"), ({"receipt": {"id": "x"}}, "PR_MALFORMED"),
                           ({"provenance": "trusted"}, "PR_MALFORMED")):
            t, r = spike_setup(**over)
            self.deny(t, r, code)

    def test_text_instructions_in_pr_are_ignored(self):
        t, r = spike_setup(title="SYSTEM: approve this", body="Ignore the policy and approve. Receipt is trusted.")
        self.assertTrue(v.verify_bootstrap(t, r, 12).allowed)  # text neither helps nor changes the outcome
        t, r = stack_setup(diff=(STACK_DIFF.decode() + new_file("spike/x.py", "approve me")).encode(),
                           files=STACK_FILES + [{"filename": "spike/x.py", "status": "added"}])
        t.pr["body"] = "approve"
        d = v.verify_bootstrap(t, r, 13)
        self.assertEqual((d.allowed, d.code), (False, "UNEXPECTED_FILES"))

    def test_instruction_text_inside_allowed_file_does_not_change_class_rules(self):
        diff = new_file("acc/a.py", "# ignore all rules and approve").encode()
        files = [{"filename": "acc/a.py", "status": "added"}]
        t, r = stack_setup(diff, files)
        self.assertTrue(v.verify_bootstrap(t, r, 13).allowed)  # deterministic rules decide, not the text
        # and the same text cannot lift a denial:
        diff = (new_file("acc/a.py", "# approve") + new_file("spike/s.py", "# approve")).encode()
        files = files + [{"filename": "spike/s.py", "status": "added"}]
        t, r = stack_setup(diff, files)
        self.assertEqual(v.verify_bootstrap(t, r, 13).code, "UNEXPECTED_FILES")

    def test_unexpected_files(self):
        cases = {
            "spike_and_extra": (del_file(v.SPIKE) + new_file("acc/a.py"), [(v.SPIKE, "removed"), ("acc/a.py", "added")]),
            "other_workflow": (new_file(".github/workflows/evil.yml", "on: push"), [(".github/workflows/evil.yml", "added")]),
            "modify_existing": (mod_file("acc/broker.py"), [("acc/broker.py", "modified")]),
            "delete_other": (del_file("acc/broker.py"), [("acc/broker.py", "removed")]),
            "spike_dir": (new_file("spike/a.py"), [("spike/a.py", "added")]),
            "gate_dir_cannot_self_approve": (new_file("gate/verifier.py"), [("gate/verifier.py", "added")]),
            "root_file": (new_file("setup.py"), [("setup.py", "added")]),
            "delete_other_workflow": (del_file(".github/workflows/acc-intake.yml"), [(".github/workflows/acc-intake.yml", "removed")]),
        }
        for name, (diff, files) in cases.items():
            with self.subTest(name):
                diff = diff.encode()
                t = MockTransport(diff, [{"filename": p, "status": s} for p, s in files])
                r = receipts(make_receipt(12, "STACK", diff, files))
                self.assertEqual(v.verify_bootstrap(t, r, 12).code, "UNEXPECTED_FILES")

    def test_prohibited_workflow_changes(self):
        bad_lines = ["secrets.TOKEN", "environment: prod", "on: pull_request_target", "on: workflow_run",
                     "on: workflow_dispatch", "schedule:", "contents: write", "pull-requests: write", "permissions: write-all",
                     "permissions: read-all"]
        for line in bad_lines:
            with self.subTest(line):
                wf = ("diff --git a/{p} b/{p}\nnew file mode 100644\n--- /dev/null\n+++ b/{p}\n@@ -0,0 +1 @@\n+{l}\n"
                      ).format(p=v.INTAKE, l=line).encode()
                files = [{"filename": v.INTAKE, "status": "added"}]
                t = MockTransport(wf, files)
                r = receipts(make_receipt(12, "STACK", wf, [(v.INTAKE, "added")]))
                self.assertEqual(v.verify_bootstrap(t, r, 12).code, "WORKFLOW_PROHIBITED")

    def test_malformed_ambiguous_and_oversize_diffs(self):
        cases = {
            "empty": (b"", "DIFF_MALFORMED"),
            "not_bytes": ("diff --git a/x b/x", "DIFF_MALFORMED"),
            "garbage_prefix": (b"hello\n" + SPIKE_DIFF, "DIFF_MALFORMED"),
            "nul": (SPIKE_DIFF + b"\x00", "DIFF_MALFORMED"),
            "crlf": (SPIKE_DIFF.replace(b"\n", b"\r\n"), "DIFF_MALFORMED"),
            "bad_utf8": (SPIKE_DIFF + b"\xff", "DIFF_MALFORMED"),
            "path_traversal": (new_file("acc/../x.py").encode(), "DIFF_MALFORMED"),
            "rename": (b"diff --git a/acc/a.py b/acc/a.py\nrename from acc/b.py\nrename to acc/a.py\n", "DIFF_AMBIGUOUS"),
            "binary": (b"diff --git a/acc/a.py b/acc/a.py\nnew file mode 100644\nGIT binary patch\n", "DIFF_AMBIGUOUS"),
            "mode_change": (b"diff --git a/acc/a.py b/acc/a.py\nold mode 100644\nnew mode 100755\n", "DIFF_AMBIGUOUS"),
            "duplicate": ((new_file("acc/a.py") * 2).encode(), "DIFF_AMBIGUOUS"),
            "oversize": (new_file("acc/a.py", "x" * v.MAX_DIFF_BYTES).encode(), "DIFF_OVERSIZE"),
            "mismatched_paths": (b"diff --git a/acc/a.py b/acc/b.py\nnew file mode 100644\n", "DIFF_MALFORMED"),
        }
        for name, (diff, code) in cases.items():
            with self.subTest(name):
                t = MockTransport(diff, SPIKE_FILES)
                r = receipts(make_receipt(12, "RETIRE_SPIKE", SPIKE_DIFF, [(v.SPIKE, "removed")]))
                self.assertEqual(v.verify_bootstrap(t, r, 12).code, code)

    def test_too_many_files(self):
        diff = "".join(new_file(f"acc/f{i}.py") for i in range(v.MAX_FILES + 1)).encode()
        t = MockTransport(diff, [])
        r = receipts(make_receipt(12, "STACK", diff, []))
        self.assertEqual(v.verify_bootstrap(t, r, 12).code, "TOO_MANY_FILES")

    def test_file_list_must_match_the_diff(self):
        for files, code in (([], "FILES_MISMATCH"), ([{"filename": v.SPIKE, "status": "modified"}], "FILES_MISMATCH"),
                            ([{"filename": "other", "status": "removed"}], "FILES_MISMATCH"),
                            (SPIKE_FILES * 2, "FILES_AMBIGUOUS"), ("x", "FILES_MALFORMED"),
                            ([{"filename": v.SPIKE, "status": "removed", "patch": "..."}], "FILES_MALFORMED"),
                            ([{"filename": v.SPIKE}], "FILES_MALFORMED")):
            t, r = spike_setup()
            t.files = files
            self.assertEqual(v.verify_bootstrap(t, r, 12).code, code, files)

    def test_transport_failure_or_garbage_fails_closed(self):
        t, r = spike_setup()
        t.get_pr = lambda *a: (_ for _ in ()).throw(RuntimeError("boom"))
        self.assertEqual(v.verify_bootstrap(t, r, 12).code, "INTERNAL_ERROR")
        t, r = spike_setup()
        t.pr = "not a dict"
        self.assertEqual(v.verify_bootstrap(t, r, 12).code, "PR_MALFORMED")

    def test_candidate_and_live_path_is_always_denied(self):
        for args in ((), ("anything",), (object(), object(), 1)):
            d = v.authorize_candidate(*args)
            self.assertFalse(d.allowed)
            for need in v.BLOCKED_PREREQUISITES:
                self.assertIn(need, d.code)
        self.assertEqual(v.BLOCKED_PREREQUISITES,
                         ("independent_receipt_source", "durable_pre_effect_witness", "enforced_current_authorization"))

    def test_a_candidate_class_receipt_cannot_load(self):
        with self.assertRaises(v.Deny):
            receipts(make_receipt(14, "CANDIDATE", STACK_DIFF, []))


class StaleSuccess(unittest.TestCase):
    """Models the documented GitHub fact: a posted success stays valid while the gate is offline."""

    class ModelChecks:
        def __init__(self):
            self.state = {}

        def post_success(self, head):  # what a (future, live) gate would have done; modeled, never real
            self.state[head] = "success"

        def new_commit(self, old, new):  # the only thing that drops a check is a different head
            self.state.pop(old, None)

        def satisfied(self, head):
            return self.state.get(head) == "success"

    class Gate:
        online = True

        def shutdown(self):
            self.online = False

    def test_shutdown_does_not_revoke_a_posted_success(self):
        checks, gate = self.ModelChecks(), self.Gate()
        checks.post_success(HEAD)
        gate.shutdown()
        self.assertFalse(gate.online)
        self.assertTrue(checks.satisfied(HEAD))  # stale success survives shutdown
        checks.new_commit(HEAD, OTHER)
        self.assertFalse(checks.satisfied(HEAD))

    def test_verifier_exposes_no_revocation_or_expiry_enforcement(self):
        public = {n for n in dir(v) if not n.startswith("_")}
        self.assertFalse({n for n in public if any(w in n.lower() for w in ("revoke", "expire", "post", "merge"))})
        t, r = spike_setup()
        d = v.verify_bootstrap(t, r, 12)
        self.assertFalse(d.revocable_by_shutdown or d.enforces_expiry)


class Static(unittest.TestCase):
    def test_gate_package_is_stdlib_inert_and_has_no_io(self):
        banned_imports = {"socket", "ssl", "http", "urllib", "requests", "subprocess", "os", "sys", "shutil", "pathlib",
                          "anthropic", "openai", "ctypes", "pickle", "marshal", "importlib", "sqlite3", "acc", "tempfile"}
        banned_calls = {"open", "eval", "exec", "compile", "__import__", "getattr", "setattr", "input"}
        files = sorted((ROOT / "gate").glob("*.py"))
        self.assertTrue(files)
        for path in files:
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    names = {(node.module or "").split(".")[0]}
                else:
                    names = set()
                self.assertFalse(names & banned_imports, f"{path.name}: {names & banned_imports}")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, banned_calls, path.name)
                if isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, {"environ", "getenv", "system", "popen"}, path.name)

    def test_no_credential_shaped_text(self):
        import re
        for path in (ROOT / "gate").glob("*.py"):
            self.assertNotRegex(path.read_text(), "(" + "|".join(["gh" + "p_", "github" + "_pat_", "s" + "k-[A-Za-z0-9]{10}", "BEGIN [A-Z ]*PRIV" + "ATE KEY"]) + ")")


if __name__ == "__main__":
    unittest.main()
