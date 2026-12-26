"""Static rules for integration/: read-only transports, except the one reviewed provider module, which may only POST."""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BANNED = {"subprocess", "socket", "requests", "anthropic", "openai", "ctypes", "pickle"}
PROVIDERS = "providers.py"          # the reviewed provider transport; it is not part of every increment


class Static(unittest.TestCase):
    def test_integration_has_no_write_method_subprocess_or_extra_environment_reads(self):
        files = sorted((ROOT / "integration").glob("*.py"))
        self.assertGreaterEqual(len(files), 4)
        for path in files:
            text = path.read_text()
            for node in ast.walk(ast.parse(text)):
                names = set()
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    names = {(node.module or "").split(".")[0]}
                self.assertFalse(names & BANNED, path.name)
                if "urllib" in names:
                    self.assertIn(path.name, ("http.py", PROVIDERS))
                if isinstance(node, ast.Attribute) and node.attr in ("environ", "getenv"):
                    self.assertEqual(path.name, "cli.py")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"eval", "exec", "compile", "__import__"})
            forbidden = ["PUT", "PATCH", "DELETE"] + ([] if path.name == PROVIDERS else ["POST"])
            for verb in forbidden:
                for quote in "\"'":
                    self.assertNotIn(quote + verb + quote, text, path.name)


if __name__ == "__main__":
    unittest.main()
