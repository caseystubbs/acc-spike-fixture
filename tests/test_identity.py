"""Offline tests for role-separated installation identity verification. Ephemeral test keys, mocked transports; no network."""
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

try:
    from tests import test_signing as ts
except unittest.SkipTest:
    raise
from deploy import entry, identity, verify_identity
from integration import config, http
from signing import tokens as st

ROOT = Path(__file__).resolve().parent.parent
FAKE_TOKEN = "ghs_FAKE_TEST_TOKEN_VALUE"
READ = {"metadata": "read"}
GOOD_REPOS = {"total_count": 1, "repositories": [{"full_name": config.REPO}]}
CFG = config.Config(app_b_id=ts.B_ID, app_b_installation_id=ts.B_INST, app_c_id=ts.C_ID, app_c_installation_id=ts.C_INST)


class ReadFake:
    def __init__(self, status=200, body=GOOD_REPOS):
        self.calls, self.tokens, self.status, self.body = [], [], status, body

    def factory(self, token):
        self.tokens.append(token)
        return self

    def get(self, path, accept="application/vnd.github+json"):
        self.calls.append(path)
        return self.status, (b"" if self.status == 404 else json.dumps(self.body).encode())


def run(role="witness", tok=None, inst=None, repos=None, read_status=200, tok_status=201, cfg=CFG, key=None):
    letter = "B" if role == "approval-gate" else "C"
    app, k, ins, perms, kp = ((ts.B_ID, ts.KEY_B, ts.B_INST, ts.PERM_B, ts.PB) if letter == "B"
                              else (ts.C_ID, ts.KEY_C, ts.C_INST, ts.PERM_C, ts.PC))
    over = {"tok": dict({"permissions": dict(READ)}, **(tok or {})), "inst": inst or {}, "tok_status": tok_status}
    t, rf = ts.Fake(app, k, ins, perms, **over), ReadFake(read_status, repos if repos is not None else GOOD_REPOS)
    return identity.verify(role, cfg, key or kp, t, rf.factory, lambda: ts.NOW), t, rf


class HappyPath(unittest.TestCase):
    def test_both_roles_verify_identity_and_token_scope_but_never_membership(self):
        fps = set()
        for role, name in (("approval-gate", "installation_b_approval"), ("witness", "installation_c_witness")):
            r, t, rf = run(role)
            self.assertEqual((r["name"], r["status"], r["detail"]), (name, "UNSET", "INSTALLATION_MEMBERSHIP_NEEDS_OWNER_EVIDENCE"))
            self.assertEqual((r["identity"], r["token_scope"], r["membership"]), ("OK", "OK", "UNSET"))
            self.assertEqual([(m, p.rsplit("/", 1)[-1]) for m, p, _ in t.calls], [("GET", str(t.inst_id)), ("POST", "access_tokens")])
            self.assertEqual(t.calls[-1][2], {"repositories": [config.REPO.split("/")[1]], "permissions": READ})
            self.assertEqual(rf.calls, ["/installation/repositories"])
            self.assertEqual(rf.tokens, [FAKE_TOKEN])
            self.assertNotIn(FAKE_TOKEN, json.dumps(r))
            fps.add(r["fingerprint"])
        self.assertEqual(len(fps), 2)

    def test_unset_ids_are_unset_and_make_no_request(self):
        for cfg in (config.Config(), config.Config(app_b_id=ts.B_ID), config.Config(app_c_id=1, app_c_installation_id=None)):
            for role in ("approval-gate", "witness"):
                r, t, rf = run(role, cfg=cfg)
                if r["status"] == "UNSET":
                    self.assertEqual((t.calls, rf.calls), ([], []))
        self.assertEqual(run("witness", cfg=config.Config())[0]["status"], "UNSET")


class HiddenRepository(unittest.TestCase):
    def test_extra_selected_repository_hidden_by_the_narrowed_token_is_never_reported_complete(self):
        # API semantics: the installation also has caseystubbs/other selected, but the token was narrowed to the fixture, so
        # both the token response and the repository listing show only the fixture. Nothing the token can see reveals it.
        hidden = {"installation_extra_selected": ["caseystubbs/other"]}
        for role in ("approval-gate", "witness"):
            r, t, rf = run(role, inst=hidden)
            self.assertNotEqual(r["status"], "OK")
            self.assertEqual((r["status"], r["identity"], r["token_scope"], r["membership"]), ("UNSET", "OK", "OK", "UNSET"))
            self.assertEqual(rf.calls, ["/installation/repositories"])     # the token cannot see more than it was narrowed to
            self.assertEqual(t.calls[-1][2]["repositories"], [config.REPO.split("/")[1]])

    def test_no_code_path_can_report_ok_and_the_cli_never_exits_zero(self):
        self.assertNotIn('status="OK"', (ROOT / "deploy/identity.py").read_text())
        shipped = config.Config.from_json((ROOT / "deploy/config.json").read_text())
        for role, env_key, key in (("witness", "ACC_APP_C_PRIVATE_KEY", ts.PC), ("approval-gate", "ACC_APP_B_PRIVATE_KEY", ts.PB)):
            app = ((shipped.app_c_id, ts.KEY_C, shipped.app_c_installation_id, ts.PERM_C) if role == "witness"
                   else (shipped.app_b_id, ts.KEY_B, shipped.app_b_installation_id, ts.PERM_B))
            t = ts.Fake(*app, tok={"permissions": dict(READ)})
            out = io.StringIO()
            with redirect_stdout(out):
                rc = verify_identity.main(["x", role, verify_identity.CONFIRM], {env_key: key.decode()}, t, ReadFake().factory, lambda: ts.NOW)
            d = json.loads(out.getvalue())
            self.assertEqual((rc, d["status"], d["membership"]), (1, "UNSET", "UNSET"))


class FailClosed(unittest.TestCase):
    def assertFails(self, **kw):
        role = kw.pop("role", "witness")
        r, t, rf = run(role, **kw)
        self.assertEqual(r["status"], "FAIL", kw)
        self.assertNotIn(FAKE_TOKEN, json.dumps(r))
        return r, t, rf

    def test_installation_mismatches(self):
        for role, perms in (("witness", ts.PERM_C), ("approval-gate", ts.PERM_B)):
            for inst in ({"app_id": 999}, {"id": 5}, {"repository_selection": "all"}, {"suspended_at": "2027-01-01T00:00:00Z"},
                         {"permissions": dict(perms, administration="write")}, {"permissions": {"metadata": "read"}}):
                _, t, rf = self.assertFails(role=role, inst=inst)
                self.assertEqual((rf.calls, [m for m, *_ in t.calls]), ([], ["GET"]))   # stops before any token request

    def test_token_scope_mismatches(self):
        for tok in ({"permissions": ts.PERM_C}, {"permissions": dict(READ, checks="write")}, {"permissions": {}},
                    {"repository_selection": "all"}, {"repositories": []},
                    {"repositories": [{"full_name": config.REPO}, {"full_name": "caseystubbs/other"}]},
                    {"repositories": [{"full_name": "caseystubbs/other"}]}, {"expires_at": "2027-01-15T10:00:00Z"},
                    {"token": ""}):
            _, _, rf = self.assertFails(tok=tok)
            self.assertEqual(rf.calls, [], tok)
        self.assertFails(tok_status=403)

    def test_membership_must_be_exactly_the_fixture_repository(self):
        other = {"full_name": "caseystubbs/other"}
        for body, status in ((None, 404), ({"total_count": 0, "repositories": []}, 200), ({"total_count": 1, "repositories": [other]}, 200),
                             ({"total_count": 2, "repositories": [{"full_name": config.REPO}, other]}, 200),
                             ({"total_count": 2, "repositories": [{"full_name": config.REPO}]}, 200),
                             ({"total_count": 1, "repositories": "x"}, 200), ({"repositories": [{"full_name": config.REPO}]}, 200),
                             ([GOOD_REPOS], 200), ({"total_count": 1, "repositories": [None]}, 200), (None, 500)):
            r, _, rf = run(repos=body if body is not None else {}, read_status=status)
            self.assertEqual(r["status"], "FAIL", (body, status))

    def test_wrong_key_wrong_role_and_garbage_key(self):
        self.assertFails(key=ts.pem(ts.KEY_X))
        self.assertFails(role="witness", key=ts.PB)
        r, _, _ = self.assertFails(key=b"not a key")
        self.assertNotIn("not a key", json.dumps(r))

    def test_unexpected_exception_reports_class_only(self):
        class Boom:
            def request(self, *a, **k):
                raise RuntimeError("Bearer SECRETVALUE")
        r = identity.verify("witness", CFG, ts.PC, Boom(), ReadFake().factory, lambda: ts.NOW)
        self.assertEqual((r["status"], r["detail"]), ("FAIL", "RuntimeError"))
        self.assertNotIn("SECRETVALUE", json.dumps(r))

    def test_only_two_token_scopes_exist(self):
        c, _ = ts.client("C")
        for bad in (dict(READ), {"contents": "write"}, {}, ts.PERM_C):
            with self.assertRaises(st.sjwt.SigningError) as cm:
                c.mint_token(bad)
            self.assertEqual(cm.exception.code, "PERMISSIONS_NOT_ALLOWED")
        self.assertEqual(dict(c.mint_token().permissions), ts.PERM_C)   # default behaviour unchanged


class Invocation(unittest.TestCase):
    def call(self, argv, env, t=None, rf=None):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = verify_identity.main(argv, env, t, rf.factory if rf else None, lambda: ts.NOW)
        return rc, out.getvalue()

    def test_refusals(self):
        ok = ["x", "witness", verify_identity.CONFIRM]
        key = ts.PC.decode()
        for argv, env, code in ((["x", "witness"], {"ACC_APP_C_PRIVATE_KEY": key}, "USAGE"),
                                (["x", "root", verify_identity.CONFIRM], {"ACC_APP_C_PRIVATE_KEY": key}, "USAGE"),
                                (ok + ["extra"], {"ACC_APP_C_PRIVATE_KEY": key}, "USAGE"),
                                (ok, {}, "NO_ROLE_KEY"),
                                (ok, {"ACC_APP_B_PRIVATE_KEY": ts.PB.decode()}, "OTHER_ROLE_KEY_PRESENT"),
                                (ok, {"ACC_APP_C_PRIVATE_KEY": key, "ACC_APP_B_PRIVATE_KEY": ts.PB.decode()}, "OTHER_ROLE_KEY_PRESENT")):
            rc, out = self.call(argv, env)
            self.assertEqual((rc, json.loads(out)), (2, {"error": code, "live_enabled": False}))
            self.assertNotIn("PRIVATE", out)

    def test_matching_key_with_confirmation_runs_and_prints_no_secret_and_is_not_ready(self):
        # the shipped config leaves nothing unset for ids, so identities are checked against mocks built for those exact ids
        cfg = config.Config.from_json((ROOT / "deploy/config.json").read_text())
        t = ts.Fake(cfg.app_c_id, ts.KEY_C, cfg.app_c_installation_id, ts.PERM_C, tok={"permissions": dict(READ)})
        rf = ReadFake()
        rc, out = self.call(["x", "witness", verify_identity.CONFIRM], {"ACC_APP_C_PRIVATE_KEY": ts.PC.decode()}, t, rf)
        d = json.loads(out)
        self.assertEqual((rc, d["status"], d["name"], d["live_enabled"]), (1, "UNSET", "installation_c_witness", False))
        for secret in (FAKE_TOKEN, "PRIVATE", ts.PC.decode()[40:80]):
            self.assertNotIn(secret, out)

    def test_default_start_still_refuses_any_private_key_and_is_not_this_module(self):
        self.assertEqual(entry.refusal("witness", {"ACC_READONLY_TOKEN": "t", "ACC_APP_C_PRIVATE_KEY": "x"}), "SIGNING_MATERIAL_PRESENT")
        for role in ("approval-gate", "witness"):
            start = json.loads((ROOT / f"deploy/railway.{role}.json").read_text())["deploy"]["startCommand"]
            self.assertEqual(start, f"python -B -m deploy.entry {role}")
        self.assertNotIn("verify_identity", (ROOT / "Dockerfile").read_text())

    def test_no_new_endpoint_or_env_surface(self):
        text = (ROOT / "deploy/identity.py").read_text()
        self.assertNotIn("environ", text)
        self.assertNotIn("os.", text)
        self.assertEqual(sorted(p.pattern for p in st.PATHS), sorted([r"^/app/installations/[1-9][0-9]{0,15}$",
                                                                         r"^/app/installations/[1-9][0-9]{0,15}/access_tokens$"]))
        self.assertNotIn("/installation/repositories", (ROOT / "signing/tokens.py").read_text())


if __name__ == "__main__":
    unittest.main()
