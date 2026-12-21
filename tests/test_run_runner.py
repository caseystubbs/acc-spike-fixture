import io
import unittest

from acc import assembly, run_runner

A, O = "sk-an" + "t-" + "a" * 30, "sk-" + "o" * 30


class Metadata(unittest.TestCase):
    def run_main(self, env):
        buf = io.StringIO()
        return run_runner.main(env, buf), buf.getvalue()

    def test_ready_prints_no_value_and_starts_nothing(self):
        code, text = self.run_main({"ANTHROPIC_API_KEY": A, "OPENAI_API_KEY": O})
        self.assertEqual(code, 0)
        self.assertNotIn(A, text)
        self.assertNotIn(O, text)
        self.assertIn("NO_JOB_STARTED", text)

    def test_every_refusal_is_a_fixed_code_without_values(self):
        cases = {
            "MISSING_OR_MALFORMED_PROVIDER_KEY": {"ANTHROPIC_API_KEY": A},
            "MISSING_OR_MALFORMED_PROVIDER_KEY ": {"ANTHROPIC_API_KEY": "short", "OPENAI_API_KEY": O},
            "OTHER_ROLE_CREDENTIAL_PRESENT": {"ANTHROPIC_API_KEY": A, "OPENAI_API_KEY": O, "ACC_READONLY_TOKEN": "t" * 30},
        }
        for want, env in cases.items():
            code, text = self.run_main(env)
            self.assertEqual(code, 2, want)
            self.assertIn(want.strip(), text)
            for v in env.values():
                self.assertNotIn(v, text)

    def test_identical_keys_are_refused(self):
        same = "sk-an" + "t-" + "z" * 30
        m = assembly.credential_metadata({"ANTHROPIC_API_KEY": same, "OPENAI_API_KEY": same})
        self.assertFalse(m["distinct"])
        self.assertFalse(m["ok"])

    def test_metadata_is_booleans_and_names_only(self):
        m = assembly.credential_metadata({"ANTHROPIC_API_KEY": A, "OPENAI_API_KEY": O, "GATE_TOKEN": "x"})
        self.assertNotIn(A, repr(m))
        self.assertNotIn(O, repr(m))
        self.assertEqual(m["other_role_credentials_present"], ["GATE_TOKEN"])
        self.assertFalse(m["ok"])


if __name__ == "__main__":
    unittest.main()
