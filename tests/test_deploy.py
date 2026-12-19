"""Packaging/config only: pinned verified ids, pinned runtime, separate roles, read-only entry. No network, no secrets."""
import io
import json
import re
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from deploy import entry
from integration import config, live

ROOT = Path(__file__).resolve().parent.parent
J = lambda p: json.loads((ROOT / p).read_text())  # noqa: E731


class PinnedConfigTests(unittest.TestCase):
    def test_verified_ids_and_unverified_stay_unset(self):
        c = config.Config.from_json((ROOT / "deploy/config.json").read_text())
        self.assertEqual((c.app_b_id, c.app_b_installation_id, c.app_c_id, c.app_c_installation_id),
                         (6302518, 194973443, 6302535, 194973690))
        self.assertEqual((c.witness_branch, c.witness_sole_writer_ruleset_id, c.witness_no_bypass_ruleset_id),
                         ("acc-state", 30000468, 30000415))
        self.assertEqual(sorted(c.unset()), sorted(["app_c_login", "gate_commit_sha", "railway_workspace_id", "railway_deployment_id"]))
        self.assertEqual((c.witness_head_sha, c.witness_genesis_sha), ("0c943003ed8711a9c5f53a0b1af365a21743722a",) * 2)  # live-verified
        self.assertNotEqual(c.app_b_id, c.app_c_id)

    def test_targets_and_nothing_applied(self):
        t = J("deploy/targets.json")
        self.assertEqual(t["railway_project_id"], "1348ccee-ff9d-4712-b696-f2660dcfb0c7")
        self.assertEqual(t["railway_environment_id"], "e13ceacc-bcc6-4611-9808-bfb76c7a6178")
        s = t["services"]
        self.assertEqual(s["approval-gate"]["service_id"], "1fef3dfb-8ba4-4cdf-97fc-e3ca50e1acbf")
        self.assertEqual(s["witness"]["service_id"], "32de8c5f-2f57-4979-a8aa-b2536a2b756f")
        self.assertNotEqual(s["approval-gate"]["service_id"], s["witness"]["service_id"])
        self.assertEqual((s["approval-gate"]["app"], s["witness"]["app"]), ("B", "C"))
        self.assertIs(t["applied"], False)
        self.assertTrue(t["resource_limits"].startswith("UNVERIFIED"))

    def test_no_secret_shaped_text_in_deploy_files(self):
        pat = re.compile(r"ghp_[A-Za-z0-9]{20}|github_pa[t]_|sk-[A-Za-z0-9]{20}|BEGIN [A-Z ]*PRIVATE" + r" KEY|ey[JA][A-Za-z0-9_-]{20,}")
        for p in [*(ROOT / "deploy").iterdir(), ROOT / "Dockerfile", ROOT / ".dockerignore"]:
            if p.is_file():
                self.assertIsNone(pat.search(p.read_text()), p.name)


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.df = (ROOT / "Dockerfile").read_text()

    def test_runtime_and_dependencies_are_pinned(self):
        self.assertRegex(self.df, r"(?m)^FROM --platform=linux/amd64 python:3\.13\.18-slim@sha256:[0-9a-f]{64}$")
        self.assertNotIn("latest", self.df)
        self.assertIn("pip install --require-hashes --only-binary=:all: -r requirements-signing.txt", self.df)
        self.assertEqual(len(re.findall(r"(?m)^\w+==[\d.]+ \\$", (ROOT / "requirements-signing.txt").read_text())), 3)

    def test_no_secrets_baked_in_and_unprivileged(self):
        self.assertNotRegex(self.df, r"(?mi)^(ENV|ARG)\s.*(TOKEN|KEY|SECRET|PASSWORD)")
        self.assertRegex(self.df, r"(?m)^USER 10001$")
        self.assertNotRegex(self.df, r"(?m)^(EXPOSE|COPY \. )")
        self.assertFalse(re.search(r"COPY (tests|acc|spike|\.github)", self.df))

    def test_each_role_has_its_own_run_once_service_config(self):
        starts = set()
        for role in ("approval-gate", "witness"):
            c = J(f"deploy/railway.{role}.json")
            self.assertEqual(c["build"], {"builder": "DOCKERFILE", "dockerfilePath": "Dockerfile"})
            self.assertEqual(c["deploy"]["restartPolicyType"], "NEVER")
            self.assertEqual(c["deploy"]["numReplicas"], 1)
            self.assertNotIn("cronSchedule", c["deploy"])
            self.assertEqual(c["deploy"]["startCommand"], f"python -B -m deploy.entry {role}")
            self.assertEqual(J("deploy/targets.json")["services"][role]["config_file"], f"deploy/railway.{role}.json")
            starts.add(c["deploy"]["startCommand"])
        self.assertEqual(len(starts), 2)


class EntryTests(unittest.TestCase):
    def run_entry(self, argv, env):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = entry.main(argv, env)
        return rc, out.getvalue()

    def test_refuses_unknown_role_missing_token_and_any_private_key(self):
        for argv, env, code in ((["e", "root"], {"ACC_READONLY_TOKEN": "t"}, "UNKNOWN_ROLE"),
                                (["e"], {"ACC_READONLY_TOKEN": "t"}, "UNKNOWN_ROLE"),
                                (["e", "witness"], {}, "NO_READONLY_TOKEN"),
                                (["e", "witness"], {"ACC_READONLY_TOKEN": "t", "ACC_APP_B_PRIVATE_KEY": "x"}, "SIGNING_MATERIAL_PRESENT"),
                                (["e", "approval-gate"], {"ACC_READONLY_TOKEN": "t", "ACC_APP_C_PRIVATE_KEY": "x"}, "SIGNING_MATERIAL_PRESENT")):
            rc, out = self.run_entry(argv, env)
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out), {"error": code, "live_enabled": False})

    def test_valid_start_runs_only_the_bounded_read_only_preflight(self):
        seen = {}

        def fake_main(argv, env):
            seen["argv"] = argv
            return 1
        real, entry.cli.main = entry.cli.main, fake_main
        try:
            rc, _ = self.run_entry(["e", "witness"], {"ACC_READONLY_TOKEN": "t"})
        finally:
            entry.cli.main = real
        self.assertEqual(rc, 1)
        self.assertEqual(Path(seen["argv"][1]), ROOT / "deploy/config.json")

    def test_live_stays_disabled(self):
        self.assertIs(live.LIVE_ENABLED, False)
        self.assertFalse(live.authorize_live()["allowed"])


if __name__ == "__main__":
    unittest.main()
