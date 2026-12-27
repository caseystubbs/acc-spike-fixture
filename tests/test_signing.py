"""Offline acceptance tests for signing/: ephemeral test keys and mocked HTTP only. No real key, token or network.

Ported from the package these files came from (they are byte-identical); the old `live` path is not on this branch, so its
check is replaced by the effect gate's, and key rotation is added."""
import ast
import base64
import copy
import json
import os
import pickle
import re
import traceback
import unittest
import urllib.error
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
except ImportError:  # the dependency is optional for the rest of the suite; it is required for this package
    raise unittest.SkipTest("cryptography not installed")

from integration import activation, config
from signing import jwt as sj
from signing import tokens as st

ROOT = Path(__file__).resolve().parent.parent
NOW = 1_800_000_000
EXP_OK = "2027-01-15T09:20:00Z"     # NOW is 2027-01-15T08:00:00Z; one hour and twenty minutes is too long
GOOD_EXP = "2027-01-15T08:59:00Z"


def pem(key, encrypted=False):
    enc = serialization.BestAvailableEncryption(b"pw") if encrypted else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def pub(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


KEY_B = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KEY_C = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KEY_X = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PB, PC = pem(KEY_B), pem(KEY_C)
B_ID, C_ID, B_INST, C_INST = 111, 222, 1001, 2002
PERM_B, PERM_C = dict(config.APP_B_PERMISSIONS), dict(config.APP_C_PERMISSIONS)


class Fake:
    """Scripted mocked HTTP. Verifies every bearer is a valid JWT for the expected app, and records requests."""

    def __init__(self, app_id, key, inst_id, perms, **over):
        self.app_id, self.key, self.inst_id, self.perms = app_id, key, inst_id, perms
        self.over, self.calls = over, []

    def request(self, method, path, bearer, body=None):
        self.calls.append((method, path, body))
        sj.verify_app_jwt(bearer, pub(self.key), self.app_id, NOW)
        if method == "GET":
            d = {"id": self.inst_id, "app_id": self.app_id, "permissions": dict(self.perms),
                 "repository_selection": "selected", "suspended_at": None}
            d.update(self.over.get("inst", {}))
            return self.over.get("inst_status", 200), d
        d = {"token": "ghs_FAKE_TEST_TOKEN_VALUE", "expires_at": GOOD_EXP, "permissions": dict(self.perms),
             "repository_selection": "selected", "repositories": [{"full_name": config.REPO}]}
        d.update(self.over.get("tok", {}))
        return self.over.get("tok_status", 201), d


def client(role="B", clk=None, **over):
    app, key, inst, perms, kp = (B_ID, KEY_B, B_INST, PERM_B, PB) if role == "B" else (C_ID, KEY_C, C_INST, PERM_C, PC)
    t = Fake(app, key, inst, perms, **over)
    clk = clk if clk is not None else [NOW]
    return st.InstallationClient(role, app, inst, kp, t, lambda: clk[0]), t


class Jwt(unittest.TestCase):
    def test_mint_and_verify(self):
        tok = sj.mint_app_jwt(PB, B_ID, NOW)
        c = sj.verify_app_jwt(tok, pub(KEY_B), B_ID, NOW)
        self.assertEqual(c, {"iat": NOW - 60, "exp": NOW + 540, "iss": str(B_ID)})
        self.assertEqual(json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "==")), {"alg": "RS256", "typ": "JWT"})
        self.assertLessEqual(c["exp"] - c["iat"], 600)

    def test_signature_is_standard_rs256_verifiable_with_the_library(self):
        tok = sj.mint_app_jwt(PB, B_ID, NOW)
        h, b, s = tok.split(".")
        KEY_B.public_key().verify(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), f"{h}.{b}".encode(),
                                  padding.PKCS1v15(), hashes.SHA256())

    def test_verification_failures(self):
        tok = sj.mint_app_jwt(PB, B_ID, NOW)
        h, b, s = tok.split(".")
        forged_body = base64.urlsafe_b64encode(json.dumps({"iat": NOW, "exp": NOW + 99999, "iss": str(B_ID)}).encode()).rstrip(b"=").decode()
        for why, args, code in (
                ("tamper", (f"{h}.{forged_body}.{s}", pub(KEY_B), B_ID, NOW), "JWT_SIGNATURE"),
                ("wrong_key", (tok, pub(KEY_X), B_ID, NOW), "JWT_SIGNATURE"),
                ("wrong_identity", (tok, pub(KEY_B), C_ID, NOW), "JWT_WRONG_IDENTITY"),
                ("expired", (tok, pub(KEY_B), B_ID, NOW + 541), "JWT_EXPIRED"),
                ("junk", ("a.b", pub(KEY_B), B_ID, NOW), "JWT_MALFORMED"),
                ("not_str", (None, pub(KEY_B), B_ID, NOW), "JWT_MALFORMED")):
            with self.subTest(why):
                with self.assertRaises(sj.SigningError) as cm:
                    sj.verify_app_jwt(*args)
                self.assertEqual(cm.exception.code, code)

    def test_alg_none_hs256_and_overlong_lifetime_are_refused(self):
        def b64(d):
            return base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()
        for alg in ("none", "HS256"):
            tok = f"{b64({'alg': alg, 'typ': 'JWT'})}.{b64({'iat': NOW, 'exp': NOW + 10, 'iss': str(B_ID)})}."
            with self.assertRaises(sj.SigningError) as cm:
                sj.verify_app_jwt(tok, pub(KEY_B), B_ID, NOW)
            self.assertEqual(cm.exception.code, "JWT_ALG")
        h, body = b64({"alg": "RS256", "typ": "JWT"}), b64({"iat": NOW - 60, "exp": NOW + 3000, "iss": str(B_ID)})
        sig = KEY_B.sign(f"{h}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
        long = f"{h}.{body}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode()}"
        with self.assertRaises(sj.SigningError) as cm:
            sj.verify_app_jwt(long, pub(KEY_B), B_ID, NOW)
        self.assertEqual(cm.exception.code, "JWT_LIFETIME")

    def test_mint_bounds(self):
        for kw in ({"ttl": 0}, {"ttl": 541}, {"ttl": True}, {"ttl": "9"}, {"ttl": 1.5}):
            with self.assertRaises(sj.SigningError):
                sj.mint_app_jwt(PB, B_ID, NOW, **kw)
        for app_id in (0, -1, True, "1", None):
            with self.assertRaises(sj.SigningError):
                sj.mint_app_jwt(PB, app_id, NOW)
        for now in (0, -5, True, 1.5, None):
            with self.assertRaises(sj.SigningError):
                sj.mint_app_jwt(PB, B_ID, now)
        self.assertTrue(sj.mint_app_jwt(PB, B_ID, NOW, ttl=1))

    def test_bad_keys_fail_closed_without_echoing_material(self):
        short = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        cases = {"empty": b"", "none": None, "junk": (b"-----BEGIN PRIV" + b"ATE KEY-----\nAAAA\n-----END PRIV" + b"ATE KEY-----\n"),
                 "ec": pem(ec.generate_private_key(ec.SECP256R1())), "short": pem(short),
                 "encrypted": pem(KEY_B, encrypted=True), "public_only": pub(KEY_B), "text": b"hello"}
        for name, k in cases.items():
            with self.subTest(name):
                with self.assertRaises(sj.SigningError) as cm:
                    sj.mint_app_jwt(k, B_ID, NOW)
                self.assertNotIn("BEGIN", str(cm.exception))
                self.assertRegex(cm.exception.code, r"^[A-Z_]+$")


class Tokens(unittest.TestCase):
    def test_b_and_c_tokens_are_narrowed_to_this_repository_and_role(self):
        for role, perms in (("B", PERM_B), ("C", PERM_C)):
            c, t = client(role)
            tok = c.mint_token()
            self.assertEqual((tok.role, dict(tok.permissions), tok.expires_at), (role, perms, 1800003540))
            self.assertEqual([m for m, _, _ in t.calls], ["GET", "POST"])  # installation verified before any token is requested
            self.assertEqual(t.calls[1][1], f"/app/installations/{c.installation_id}/access_tokens")
            self.assertEqual(t.calls[1][2], {"repositories": [config.REPO.split("/")[1]], "permissions": perms})
            self.assertEqual(tok.authorization_header(), {"Authorization": "Bearer ghs_FAKE_TEST_TOKEN_VALUE"})

    def test_role_permissions_are_exactly_as_designed(self):
        self.assertEqual(PERM_B, {"checks": "write", "metadata": "read", "pull_requests": "read", "contents": "read"})
        self.assertEqual(PERM_C, {"contents": "write", "metadata": "read"})
        self.assertNotEqual(PERM_B.get("contents"), "write")
        self.assertNotIn("checks", PERM_C)

    def test_installation_verification_failures_request_no_token(self):
        for name, over in {"wrong_app": {"inst": {"app_id": 999}}, "wrong_installation": {"inst": {"id": 5}},
                           "extra_permission": {"inst": {"permissions": dict(PERM_B, contents="write")}},
                           "missing_permission": {"inst": {"permissions": {"checks": "write"}}},
                           "all_repositories": {"inst": {"repository_selection": "all"}},
                           "suspended": {"inst": {"suspended_at": "2026-12-01T00:00:00Z"}},
                           "status": {"inst_status": 403}}.items():
            with self.subTest(name):
                c, t = client("B", **over)
                with self.assertRaises(sj.SigningError):
                    c.mint_token()
                self.assertEqual([m for m, _, _ in t.calls], ["GET"])

    def test_token_response_failures(self):
        cases = {
            "wrong_permissions_b": ("B", {"permissions": dict(PERM_B, contents="write")}),
            "b_gets_c_permissions": ("B", {"permissions": dict(PERM_C)}),
            "c_gets_checks": ("C", {"permissions": dict(PERM_C, checks="write")}),
            "no_token": ("B", {"token": None}), "empty_token": ("B", {"token": ""}), "int_token": ("B", {"token": 5}),
            "huge_token": ("B", {"token": "x" * 1001}),
            "other_repo": ("B", {"repositories": [{"full_name": "caseystubbs/other"}]}),
            "two_repos": ("B", {"repositories": [{"full_name": config.REPO}, {"full_name": "caseystubbs/other"}]}),
            "no_repos": ("B", {"repositories": []}), "repos_missing": ("B", {"repositories": None}),
            "junk_repos": ("B", {"repositories": ["x"]}), "selection_all": ("B", {"repository_selection": "all"}),
            "expired": ("B", {"expires_at": "2027-01-15T07:00:00Z"}),
            "about_to_expire": ("B", {"expires_at": "2027-01-15T08:00:30Z"}),
            "too_long": ("B", {"expires_at": EXP_OK}), "bad_expiry": ("B", {"expires_at": "tomorrow"}),
            "no_expiry": ("B", {"expires_at": None}), "bad_date": ("B", {"expires_at": "2027-13-45T99:00:00Z"}),
            "status_200": ("B", {}), "extra_perm_key": ("C", {"permissions": dict(PERM_C, issues="write")}),
        }
        for name, (role, tok) in cases.items():
            with self.subTest(name):
                over = {"tok": tok}
                if name == "status_200":
                    over["tok_status"] = 200
                c, t = client(role, **over)
                with self.assertRaises(sj.SigningError) as cm:
                    c.mint_token()
                self.assertNotIn("ghs_", str(cm.exception))

    def test_token_is_redacted_never_pickled_copied_or_reused_after_expiry(self):
        tok = client("B")[0].mint_token()
        for text in (repr(tok), str(tok), f"{tok}", f"{[tok]}"):
            self.assertNotIn("ghs_FAKE", text)
        for fn in (pickle.dumps, copy.copy, copy.deepcopy):
            with self.assertRaises(TypeError):
                fn(tok)
        with self.assertRaises(AttributeError):
            tok.expires_at = 0

    def test_expiry_is_bound_to_the_trusted_clock_not_a_caller_value(self):
        clk = [NOW]
        tok = client("B", clk)[0].mint_token()
        self.assertTrue(tok.authorization_header())
        with self.assertRaises(TypeError):
            tok.authorization_header(NOW)  # no caller-supplied time is accepted
        clk[0] = tok.expires_at - 61
        self.assertTrue(tok.authorization_header())
        clk[0] = tok.expires_at - 60
        with self.assertRaises(sj.SigningError) as cm:
            tok.authorization_header()
        self.assertEqual(cm.exception.code, "TOKEN_EXPIRED")
        clk[0] = tok.expires_at + 10
        with self.assertRaises(sj.SigningError):
            tok.authorization_header()
        clk[0] = NOW  # time going backwards is refused even though the token would now look valid
        with self.assertRaises(sj.SigningError) as cm:
            tok.authorization_header()
        self.assertEqual(cm.exception.code, "CLOCK_BACKWARD")

    def test_trusted_clock_rejects_invalid_and_backward_readings(self):
        for bad in (True, False, 0, -5, 1.5, None, "1800000000", [1]):
            with self.assertRaises(sj.SigningError) as cm:
                st.TrustedClock(lambda bad=bad: bad)()
            self.assertEqual(cm.exception.code, "CLOCK_INVALID", bad)
        def boom():
            raise RuntimeError("SECRETCLOCK")
        with self.assertRaises(sj.SigningError) as cm:
            st.TrustedClock(boom)()
        self.assertIsNone(cm.exception.__cause__)
        self.assertNotIn("SECRETCLOCK", "".join(traceback.format_exception(cm.exception)))
        with self.assertRaises(sj.SigningError):
            st.TrustedClock("not callable")
        clk = [NOW]
        tc = st.TrustedClock(lambda: clk[0])
        tc()
        clk[0] = NOW - 1
        with self.assertRaises(sj.SigningError) as cm:
            tc()
        self.assertEqual(cm.exception.code, "CLOCK_BACKWARD")
        for bad_clock in (lambda: True, lambda: 0, lambda: -1):
            c, _ = client("B")
            c._clock = st.TrustedClock(bad_clock)
            with self.assertRaises(sj.SigningError):
                c.mint_token()
        with self.assertRaises(sj.SigningError):
            st.ScopedToken("t", "B", NOW + 3000, PERM_B, lambda: NOW)  # a raw callable is not a trusted clock

    def test_permission_metadata_is_immutable(self):
        tok = client("B")[0].mint_token()
        for mutate in (lambda: tok.permissions.__setitem__("contents", "write"), lambda: tok.permissions.pop("checks"),
                       lambda: tok.permissions.update(issues="write"), lambda: tok.permissions.clear()):
            with self.assertRaises((TypeError, AttributeError)):
                mutate()
        with self.assertRaises(AttributeError):
            tok.permissions = {}
        with self.assertRaises(AttributeError):
            del tok.permissions
        with self.assertRaises(AttributeError):
            del tok.expires_at
        for role in ("B", "C"):
            with self.assertRaises(TypeError):
                st.PERMS[role]["contents"] = "write"
        before = dict(st.PERMS["B"])
        config.APP_B_PERMISSIONS["contents"] = "write"  # a later change to the source dict cannot widen the pinned role
        try:
            self.assertEqual(dict(st.PERMS["B"]), before)
        finally:
            config.APP_B_PERMISSIONS["contents"] = "read"
        self.assertEqual(dict(tok.permissions), PERM_B)

    def test_identities_must_be_separate(self):
        b, _ = client("B")
        c, _ = client("C")
        self.assertTrue(st.ensure_separate(b, c))
        same_app = st.InstallationClient("C", B_ID, C_INST, PC, Fake(B_ID, KEY_C, C_INST, PERM_C), lambda: NOW)
        same_inst = st.InstallationClient("C", C_ID, B_INST, PC, Fake(C_ID, KEY_C, B_INST, PERM_C), lambda: NOW)
        same_key = st.InstallationClient("C", C_ID, C_INST, PB, Fake(C_ID, KEY_B, C_INST, PERM_C), lambda: NOW)
        for other in (same_app, same_inst, same_key):
            with self.assertRaises(sj.SigningError) as cm:
                st.ensure_separate(b, other)
            self.assertEqual(cm.exception.code, "IDENTITIES_NOT_SEPARATE")
        with self.assertRaises(sj.SigningError):
            st.ensure_separate(c, b)
        with self.assertRaises(sj.SigningError):
            st.InstallationClient("A", B_ID, B_INST, PB, None, lambda: NOW)
        for bad in (0, -1, True, "1"):
            with self.assertRaises(sj.SigningError):
                st.InstallationClient("B", B_ID, bad, PB, None, lambda: NOW)
        with self.assertRaises(sj.SigningError):
            st.InstallationClient("B", B_ID, B_INST, b"junk", None, lambda: NOW)
        self.assertNotIn("BEGIN", repr(b))


class Resp:
    def __init__(self, status=200, body=b"{}"):
        self.status, self.b = status, body

    def read(self, n=-1):
        return self.b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Transport(unittest.TestCase):
    def test_only_two_exact_requests_are_possible(self):
        calls = []
        t = st.BoundedTransport(lambda req, timeout: calls.append(req) or Resp())
        for m, p, body in (("PATCH", "/app/installations/1", None), ("PUT", "/app/installations/1/access_tokens", {}),
                           ("DELETE", "/app/installations/1/access_tokens", {}), ("POST", "/app/installations/1", {}),
                           ("GET", "/app/installations/1/access_tokens", None), ("GET", "/app/installations/1", {"a": 1}),
                           ("POST", "/app/installations/1/access_tokens", None), ("GET", f"/repos/{config.REPO}/check-runs", None),
                           ("POST", f"/repos/{config.REPO}/check-runs", {}), ("GET", "/app/installations/0", None),
                           ("GET", "/app/installations/1/../2", None), ("GET", "/app/installations/01", None),
                           ("GET", "/app/installations/1?x=1", None), ("GET", None, None), ("GET", "/user", None)):
            with self.assertRaises(sj.SigningError) as cm:
                t.request(m, p, "jwt", body)
            self.assertEqual(cm.exception.code, "REQUEST_NOT_ALLOWED", (m, p))
        with self.assertRaises(sj.SigningError):
            t.request("GET", "/app/installations/1", "")
        self.assertEqual(calls, [])

    def test_trailing_newline_controls_and_non_strings_never_reach_the_opener(self):
        calls = []
        t = st.BoundedTransport(lambda req, timeout: calls.append(req) or Resp())
        get, post = "/app/installations/7", "/app/installations/7/access_tokens"
        for suffix in ("\n", "\r", "\r\n", "\t", " ", "\x00", "\x7f", "\x0b", "\u2028", "\u0660"):
            with self.assertRaises(sj.SigningError) as cm:
                t.request("GET", get + suffix, "jwt")
            self.assertEqual(cm.exception.code, "REQUEST_NOT_ALLOWED", repr(suffix))
            with self.assertRaises(sj.SigningError):
                t.request("POST", post + suffix, "jwt", {"a": 1})
        for bad in (b"/app/installations/7", 7, None, ["/app/installations/7"], "\n/app/installations/7", "/app/installations/\n7"):
            with self.assertRaises(sj.SigningError):
                t.request("GET", bad, "jwt")
        for bearer in ("jwt\n", "j\x00wt", "j\r\nX: y", "jw\u2028t", b"jwt", None, ""):
            with self.assertRaises(sj.SigningError):
                t.request("GET", get, bearer)
        self.assertEqual(calls, [])
        t.request("GET", get, "jwt")
        self.assertEqual(len(calls), 1)

    def test_errors_never_chain_or_print_credential_bearing_causes(self):
        marker = "SECRETJWT"

        def http_err(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 401, f"Bearer {marker}", {"Authorization": f"Bearer {marker}"}, None)

        def url_err(req, timeout):
            raise urllib.error.URLError(f"Bearer {marker}")

        def os_err(req, timeout):
            raise OSError(f"Bearer {marker}")
        triggers = [lambda: st.BoundedTransport(http_err).request("GET", "/app/installations/7", marker),
                    lambda: st.BoundedTransport(url_err).request("GET", "/app/installations/7", marker),
                    lambda: st.BoundedTransport(os_err).request("GET", "/app/installations/7", marker),
                    lambda: st.BoundedTransport(lambda r, timeout: Resp(200, ("{" + marker).encode())).request(
                        "GET", "/app/installations/7", marker),
                    lambda: sj.load_private_key(b"-----BEGIN PRIV" + b"ATE KEY-----\n" + marker.encode() + b"\n"),
                    lambda: sj.verify_app_jwt(marker + "." + marker + "." + marker, pub(KEY_B), B_ID, NOW),
                    lambda: sj.verify_app_jwt("a.b.c", pub(KEY_B), B_ID, NOW),
                    lambda: sj.mint_app_jwt(marker.encode(), B_ID, NOW),
                    lambda: st._epoch("2027-13-45T99:00:00Z")]
        for i, trig in enumerate(triggers):
            with self.assertRaises(sj.SigningError) as cm:
                trig()
            e = cm.exception
            self.assertIsNone(e.__cause__, i)
            self.assertTrue(e.__suppress_context__, i)
            self.assertNotIn(marker, "".join(traceback.format_exception(e)), i)

    def test_real_request_shape_and_bounds(self):
        seen = []
        t = st.BoundedTransport(lambda req, timeout: seen.append((req, timeout)) or Resp(201, b'{"ok": true}'))
        status, d = t.request("POST", "/app/installations/7/access_tokens", "JWTVALUE", {"repositories": ["r"]})
        req, timeout = seen[0]
        self.assertEqual((status, d, req.get_method(), timeout), (201, {"ok": True}, "POST", st.TIMEOUT))
        self.assertTrue(req.full_url.startswith("https://api.github.com/app/installations/7/"))
        self.assertEqual(json.loads(req.data), {"repositories": ["r"]})
        t.request("GET", "/app/installations/7", "JWTVALUE")
        self.assertIsNone(seen[1][0].data)

    def test_redirect_oversize_malformed_and_network_failures_fail_closed_without_leaking(self):
        def redirect(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 302, "moved SECRETJWT", {"Location": "https://evil.example"}, None)
        self.assertIsNone(st._NoRedirect().redirect_request(None, None, 302, "", {}, "https://evil.example"))
        for opener, code in ((redirect, "HTTP_302"), (lambda r, timeout: Resp(200, b"x" * (st.MAX_RESPONSE + 1)), "RESPONSE_OVERSIZE"),
                             (lambda r, timeout: Resp(200, b"{not json"), "RESPONSE_MALFORMED"),
                             (lambda r, timeout: (_ for _ in ()).throw(urllib.error.URLError("SECRETJWT")), "NETWORK")):
            with self.assertRaises(sj.SigningError) as cm:
                st.BoundedTransport(opener).request("GET", "/app/installations/7", "SECRETJWT")
            self.assertEqual(cm.exception.code, code)
            self.assertNotIn("SECRETJWT", str(cm.exception))

    def test_no_retries(self):
        n = []

        def op(req, timeout):
            n.append(1)
            raise urllib.error.URLError("x")
        with self.assertRaises(sj.SigningError):
            st.BoundedTransport(op).request("GET", "/app/installations/7", "j")
        self.assertEqual(len(n), 1)


class Rotation(unittest.TestCase):
    """GitHub knows the installation's current key and permissions; the client may be holding old ones."""

    @staticmethod
    def github(current, seen, **tok):
        def opener(req, timeout):
            bearer = req.get_header("Authorization").split(" ", 1)[1]
            seen.append(req.get_method())
            try:
                sj.verify_app_jwt(bearer, pub(current), C_ID, NOW)
            except sj.SigningError:
                raise urllib.error.HTTPError(req.full_url, 401, "Bad credentials", {}, None) from None
            d = {"id": C_INST, "app_id": C_ID, "permissions": PERM_C, "repository_selection": "selected", "suspended_at": None}
            if req.get_method() == "POST":
                d = {"token": "ghs_FAKE_TEST_TOKEN_VALUE", "expires_at": GOOD_EXP, "permissions": PERM_C,
                     "repository_selection": "selected", "repositories": [{"full_name": config.REPO}], **tok}
            return Resp(201 if req.get_method() == "POST" else 200, json.dumps(d).encode())
        return st.BoundedTransport(opener)

    def test_a_retired_key_is_refused_before_any_token_is_asked_for_and_the_new_one_works(self):
        seen = []
        old = st.InstallationClient("C", C_ID, C_INST, PC, self.github(KEY_X, seen), lambda: NOW)
        with self.assertRaises(sj.SigningError) as cm:
            old.mint_token()
        self.assertEqual((cm.exception.code, seen), ("HTTP_401", ["GET"]))
        new = st.InstallationClient("C", C_ID, C_INST, pem(KEY_X), self.github(KEY_X, seen), lambda: NOW)
        self.assertTrue(new.mint_token().authorization_header())
        self.assertNotEqual(new.fingerprint, old.fingerprint)

    def test_nothing_is_cached_across_tokens_so_a_change_takes_effect_at_once(self):
        seen, current = [], [KEY_C]
        c = st.InstallationClient("C", C_ID, C_INST, PC, st.BoundedTransport(
            lambda req, timeout: self.github(current[0], seen)._opener(req, timeout)), lambda: NOW)
        c.mint_token()
        c.mint_token()
        self.assertEqual(seen, ["GET", "POST", "GET", "POST"])
        current[0] = KEY_X                                                # rotated on the server
        with self.assertRaises(sj.SigningError):
            c.mint_token()
        self.assertEqual(seen[4:], ["GET"])

    def test_a_token_wider_than_the_verified_installation_is_refused(self):
        c = st.InstallationClient("C", C_ID, C_INST, PC, self.github(
            KEY_C, [], permissions={**PERM_C, "administration": "write"}), lambda: NOW)
        with self.assertRaises(sj.SigningError) as cm:
            c.mint_token()
        self.assertEqual(cm.exception.code, "TOKEN_PERMISSIONS")
        self.assertNotIn("ghs_", "".join(traceback.format_exception(cm.exception)))


class Acceptance(unittest.TestCase):
    def test_a_valid_token_does_not_enable_any_effect(self):
        token, ran = client("B")[0].mint_token(), []
        with self.assertRaises(activation.EffectDenied) as cm:
            activation.new_gate().call("comment_post", ran.append, token)
        self.assertEqual((cm.exception.code, ran), ("LIVE_DISABLED", []))

    def test_signing_package_cannot_post_checks_or_write_and_never_logs_or_persists(self):
        banned_imports = {"subprocess", "socket", "logging", "pickle", "marshal", "shelve", "tempfile", "shutil", "pathlib", "anthropic",
                          "openai", "requests", "gate", "witness", "ctypes"}
        for path in sorted((ROOT / "signing").glob("*.py")):
            text = path.read_text()
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    names = {(node.module or "").split(".")[0]}
                else:
                    names = set()
                self.assertFalse(names & banned_imports, f"{path.name}: {names & banned_imports}")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"print", "open", "eval", "exec", "compile", "__import__", "input"}, path.name)
                if isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, {"environ", "getenv", "system", "popen", "write_text", "write_bytes"}, path.name)
            for word in ("check-runs", "check_runs", "/statuses", "/git/", "/contents", "/pulls", "/issues", "merge", "rulesets",
                         '"PUT"', '"PATCH"', '"DELETE"'):
                self.assertNotIn(word, text.replace("merge_", ""), (path.name, word))
        self.assertEqual(len(re.findall(r'"POST"', (ROOT / "signing/tokens.py").read_text())), 2)  # allow-list and the one request

    def test_no_credential_shaped_text_in_the_package_or_lock(self):
        pat = "(" + "|".join(["gh" + "p_", "ghs" + "_[A-Za-z0-9]{20}", "github" + "_pat_", "BEGIN [A-Z ]*PRIV" + "ATE KEY"]) + ")"
        for path in list((ROOT / "signing").glob("*.py")) + [ROOT / "requirements-signing.txt"]:
            self.assertNotRegex(path.read_text(), pat)

    def test_dependency_lock_is_exact_and_hashed(self):
        lines = [ln for ln in (ROOT / "requirements-signing.txt").read_text().splitlines() if ln and not ln.startswith("#")]
        reqs = [ln for ln in lines if not ln.strip().startswith("--hash")]
        self.assertEqual(sorted(r.split("==")[0] for r in reqs), ["cffi", "cryptography", "pycparser"])
        self.assertTrue(all(re.fullmatch(r"[a-z]+==\d+(\.\d+)+ \\", r) for r in reqs), reqs)
        hashes_ = [ln for ln in lines if ln.strip().startswith("--hash")]
        self.assertEqual(len(hashes_), 3)
        self.assertTrue(all(re.fullmatch(r"\s+--hash=sha256:[0-9a-f]{64}", h) for h in hashes_))
        self.assertIn(f"cryptography=={sj.PINNED_CRYPTOGRAPHY} ", "\n".join(lines))

    @unittest.skipUnless(os.environ.get("ACC_PINNED_ENV") == "1", "run inside the hash-pinned environment to assert the exact version")
    def test_pinned_environment_has_exactly_the_locked_version(self):
        self.assertTrue(sj.environment_ok())


if __name__ == "__main__":
    unittest.main()
