"""Static guarantees: no shell, no model SDK, no secrets, no comment text in the workflow's commands."""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = sorted((ROOT / "acc").glob("*.py"))
WORKFLOW = (ROOT / ".github/workflows/acc-intake.yml").read_text()
FORBIDDEN_IMPORTS = {"subprocess", "anthropic", "openai", "requests", "pty", "ctypes", "pickle", "marshal", "shlex"}
FORBIDDEN_BUILTINS = {"eval", "exec", "compile", "__import__"}  # bare calls only: re.compile is fine
FORBIDDEN_ATTRS = {"system", "popen", "Popen", "getoutput", "check_output", "run"}


class SourceTests(unittest.TestCase):
    def test_no_shell_exec_model_sdk_or_dynamic_code(self):
        self.assertGreaterEqual(len(SRC), 7)
        for path in SRC:
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    names = {(node.module or "").split(".")[0]}
                else:
                    names = set()
                self.assertFalse(names & FORBIDDEN_IMPORTS, f"{path.name} imports {names & FORBIDDEN_IMPORTS}")
                if isinstance(node, ast.Call):
                    f = node.func
                    if isinstance(f, ast.Name):
                        self.assertNotIn(f.id, FORBIDDEN_BUILTINS, f"{path.name} calls {f.id}")
                    elif isinstance(f, ast.Attribute):
                        self.assertNotIn(f.attr, FORBIDDEN_ATTRS, f"{path.name} calls .{f.attr}")

    def test_environment_is_read_only_by_the_entry_point(self):
        for path in SRC:
            text = path.read_text()
            if path.name not in ("run_intake.py", "run_runner.py"):
                self.assertNotRegex(text, r"os\.environ|getenv", path.name)
        used = set(re.findall(r'"(GITHUB_[A-Z_]+)"', (ROOT / "acc/run_intake.py").read_text()))
        self.assertEqual(used, {"GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_REPOSITORY", "GITHUB_TOKEN",
                                "GITHUB_API_URL", "GITHUB_STEP_SUMMARY"})

    def test_no_credential_shaped_strings(self):
        pattern = re.compile(r"ghp_[A-Za-z0-9]{20}|github_pa[t]_|sk-[A-Za-z0-9]{20}|sk-an[t]-|BEGIN [A-Z ]*PRIVATE KEY")
        for path in [*SRC, *(ROOT / "tests").glob("*.py"), ROOT / ".github/workflows/acc-intake.yml"]:
            self.assertIsNone(pattern.search(path.read_text()), path.name)


class WorkflowTests(unittest.TestCase):
    def test_no_expression_inside_any_run_block(self):
        lines = WORKFLOW.splitlines()
        for i, ln in enumerate(lines):
            m = re.match(r"^(\s*)(?:- )?run:", ln)
            if not m:
                continue
            indent, block = len(m.group(1)), [ln]
            for nxt in lines[i + 1:]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent + 2 and not nxt.lstrip().startswith("#"):
                    break
                block.append(nxt)
            self.assertNotIn("${{", "\n".join(block))

    def test_only_two_expressions_and_neither_is_comment_text(self):
        self.assertEqual(sorted(re.findall(r"\$\{\{\s*([^}]*?)\s*\}\}", WORKFLOW)),
                         ["github.event.issue.number", "github.token"])

    def test_no_secrets_environment_or_unsafe_triggers(self):
        for needle in ("secrets.", "environment:", "ANTHROPIC", "OPENAI", "PRIVATE_KEY"):
            self.assertNotIn(needle, WORKFLOW, needle)
        triggers = WORKFLOW.split("\non:\n")[1].split("\npermissions:")[0]
        self.assertEqual(triggers, "  issue_comment:\n    types: [created]")  # nothing else can start this workflow

    def test_least_privilege_and_pinned_actions(self):
        self.assertRegex(WORKFLOW, r"(?m)^permissions: \{\}$")
        self.assertRegex(WORKFLOW, r"(?m)^    permissions:\n      contents: read\n      issues: write\n    steps:")
        uses = re.findall(r"uses: (\S+)", WORKFLOW)
        self.assertEqual(len(uses), 2)
        for u in uses:
            self.assertRegex(u, r"^actions/[a-z-]+@[0-9a-f]{40}$")
        self.assertIn("persist-credentials: false", WORKFLOW)
        self.assertIn("github.ref == 'refs/heads/main'", WORKFLOW)  # defence in depth; issue_comment already uses main
        self.assertNotIn("startsWith(github.event.comment.body, 'ACC START ')", WORKFLOW)

    def test_only_the_token_is_passed_to_the_run_step(self):
        step = WORKFLOW.split("- name: intake")[1]
        self.assertEqual(re.findall(r"(?m)^          (\w+):", step), ["GITHUB_TOKEN"])
        self.assertIn("run: python -m acc.run_intake", step)


if __name__ == "__main__":
    unittest.main()
