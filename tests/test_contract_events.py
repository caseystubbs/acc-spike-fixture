import dataclasses
import json
import unittest

from acc import contract, events
from tests.helpers import NOW, POL, brief


def job(**over):
    j, errs = contract.validate(brief(**over), POL)
    assert not errs, errs
    return j


class ContractTests(unittest.TestCase):
    def test_contract_is_immutable(self):
        j = job()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            j.budget_cents = 999
        self.assertIsInstance(j.allowed_paths, tuple)
        self.assertIsInstance(j.acceptance_criteria, tuple)

    def test_hash_is_stable_across_formatting_and_key_order(self):
        a = json.dumps(brief(), indent=4)
        b = json.dumps(dict(reversed(list(brief().items()))), separators=(",", ":"))
        ha = contract.validate(contract.parse_block(a), POL)[0].sha256()
        hb = contract.validate(contract.parse_block(b), POL)[0].sha256()
        self.assertEqual(ha, hb)
        self.assertRegex(ha, r"^[0-9a-f]{64}$")

    def test_hash_changes_with_every_field(self):
        base = job().sha256()
        changes = {"goal": "A different but valid goal text.", "base_sha": "b" * 40, "budget_cents": 151,
                   "timeout_minutes": 46, "mode": "economical", "allowed_paths": ["fixture/a.py"],
                   "acceptance_criteria": ["something else entirely"], "allowed_commands": [],
                   "repository": "CaseyStubbs/acc-spike-fixture"}
        for k, v in changes.items():
            with self.subTest(k):
                self.assertNotEqual(job(**{k: v}).sha256(), base)

    def test_strict_parser_rejects_non_strict_json(self):
        for text in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}', "{'a':1}", ""):
            with self.subTest(text), self.assertRaises(ValueError):
                contract.parse_block(text)

    def test_extract_block_requires_exactly_one_well_formed_block(self):
        ok = "x\n```acc-job\n{}\n```\ny"
        self.assertEqual(contract.extract_block(ok), "{}")
        for body in (None, 5, "", "```acc-job\n{}", ok + ok, "```acc-job\n```json\n{}\n```\n```", "``` acc-job\n{}\n```",
                     "```ACC-JOB\n{}\n```"):
            with self.subTest(body=body):
                self.assertIsNone(contract.extract_block(body))

    def test_errors_never_echo_input_text(self):
        evil = "EVIL_MARKER_$(x)"
        b = brief(goal=evil)
        b[evil] = evil
        b["allowed_paths"] = [evil, "../x", "fixture//y"]
        _, errs = contract.validate(b, POL)
        self.assertTrue(errs)
        self.assertNotIn("EVIL", json.dumps(errs))

    def test_unhashable_list_items_are_invalid_not_a_crash(self):
        for field in ("allowed_paths", "allowed_commands", "acceptance_criteria"):
            for items in ([{}], [[]], [{"a": 1}], [[1]], ["fixture/a", {}], [None], [1], [True]):
                with self.subTest(field=field, items=items):
                    j, errs = contract.validate(brief(**{field: items}), POL)
                    self.assertIsNone(j)
                    self.assertTrue(errs)
                    self.assertTrue(all(c in ("type", "format", "range", "scope") for _, c in errs))

    def test_no_field_type_can_make_validation_raise(self):
        weird = [None, True, 0, -1, 1.5, "", "x", "\x00", [], {}, [{}], [[]], [None], [1], {"a": 1}, {"a": {}}, [["a"]]]
        for key in contract.KEYS:
            for w in weird:
                with self.subTest(key=key, value=w):
                    contract.validate(brief(**{key: w}), POL)  # must return, never raise
        for sub in ("developer", "reviewer"):
            for w in weird:
                with self.subTest(sub=sub, value=w):
                    m = {"developer": "claude-sonnet-5-5", "reviewer": "gpt-6.2-sol", sub: w}
                    contract.validate(brief(models=m), POL)
        for w in weird:  # the top-level value itself
            contract.validate(w, POL)

    def test_path_rules(self):
        ok = ["fixture/**", "fixture/a.py", "fixture/*.py", "docs"]
        bad = ["", "/abs", "a/../b", "a//b", "a/./b", ".github/workflows/x.yml", "ACC/x", "Spike/x", "tests/t.py", "*", "**",
               "*/x", "fixture/.git/config", "fixture/.GitHub/x", "fixture/agents.md", "fixture/AGENTS*", "fixture/.claude/x",
               "fix ture/x", "fixture/é.py", "a\\b"]
        for p in ok:
            with self.subTest(ok=p):
                self.assertIsNone(contract._path_error(p, POL))
        for p in bad:
            with self.subTest(bad=p):
                self.assertIsNotNone(contract._path_error(p, POL))


class EventTests(unittest.TestCase):
    def ev(self, etype="FINAL_REPORT", **data):
        return events.build_event(etype, "job-6", 3, NOW, "p1a-1", state="COMPLETED", trigger_comment_id=1, data=data)

    def test_every_spec_event_type_builds_and_renders(self):
        for t in sorted(events.TYPES):
            with self.subTest(t):
                text = events.render(self.ev(t, outcome="ok"))
                self.assertTrue(text.startswith("<!-- acc:event "))

    def test_final_report_is_a_readable_status_record(self):
        e = self.ev(outcome="READY_TO_MERGE", tests="passed 12 of 12", cost_cents=3, revisions=1, pr="pull/7")
        text = events.render(e)
        self.assertIn("**ACC · FINAL_REPORT** · `job-6` · state `COMPLETED` · seq 3", text)
        self.assertIn("- cost_cents: `3`", text)

    def test_unsafe_values_rejected(self):
        for bad in ("a`b", "<b>", "x\ny", "@user", "(x)", "$(x)", "a" * 301, "é", "[x](y)"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.ev(note=bad)
        for bad in ({"Key": 1}, {"k": {"n": 1}}, {"k": 1.5}, {"k": ["a", 1]}, {"k": ["a"] * 21}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                events.build_event("ASSIGNED", "job-6", 1, NOW, "p1a-1", data=bad)

    def test_invalid_envelope_rejected(self):
        good = self.ev()
        for k, v in (("type", "OTHER"), ("state", "RUNNING"), ("job_id", "job-x"), ("sequence", 0), ("sequence", True),
                     ("role", "root"), ("ts", "yesterday"), ("v", 2), ("event_id", "evt-1"), ("parent_event_id", "x")):
            with self.subTest(k):
                e = dict(good)
                e[k] = v
                with self.assertRaises(ValueError):
                    events.validate_event(e)
        with self.assertRaises(ValueError):
            events.validate_event({**good, "extra": 1})

    def test_only_bot_authored_markers_are_read(self):
        text = events.render(self.ev())
        bot = {"user": {"login": "github-actions[bot]", "type": "Bot"}, "body": text}
        self.assertEqual(len(events.extract_events([bot])), 1)
        for user in ({"login": "caseystubbs", "type": "User"}, {"login": "github-actions[bot]", "type": "User"},
                     {"login": "other[bot]", "type": "Bot"}, None):
            with self.subTest(user=user):
                self.assertEqual(events.extract_events([{"user": user, "body": text}]), [])
        for body in ("x " + text, text.replace('"v":1', '"v":2'), text.replace("FINAL_REPORT", "NOPE", 1), None, 5):
            with self.subTest(body=str(body)[:20]):
                self.assertEqual(events.extract_events([{**bot, "body": body}]), [])

    def test_marker_round_trips(self):
        e = self.ev(outcome="ok")
        got = events.extract_events([{"user": {"login": "github-actions[bot]", "type": "Bot"}, "body": events.render(e)}])
        self.assertEqual(got, [e])

    def test_event_ids_are_deterministic(self):
        self.assertEqual(self.ev()["event_id"], self.ev()["event_id"])


if __name__ == "__main__":
    unittest.main()
