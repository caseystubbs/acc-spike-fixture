"""The real client, HTTP server, service and GitHub chain code, against a fake GitHub (no network beyond 127.0.0.1) and, for the
end-to-end cases, a real disposable PostgreSQL (ACC_PG_DRIVER=psycopg, else UNRUN). Keys are throwaway values."""
import ast
import contextlib
import io
import json
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from deploy import coordinator
from integration import http
from tests import chain_mock
from tests import test_dispatch as td
from witness import protocol as wp
from witness import wire
from witnesslink import github_chain as gc
from witnesslink import service
from witnesslink.client import WitnessClient

KEY = bytes(range(32, 64))
H1, H2 = "1" * 64, "2" * 64


class Response:
    def __init__(self, status, obj):
        self.status, self._b = status, json.dumps(obj).encode()

    def read(self, n=-1):
        return self._b if n < 0 else self._b[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeGitHub:
    """acc-state as GitHub serves it: commits, one ref that only fast-forwards, and the two rulesets."""

    def __init__(self):
        who = dict(gc.AUTHOR)
        self.commits = {gc.GENESIS_SHA: self.commit(gc.GENESIS_SHA, gc.GENESIS_MESSAGE, [], who)}
        self.head = gc.GENESIS_SHA
        self.stale_head = None
        self.before_patch = self.after_patch = None
        self.writes = []
        ref = {"include": [gc.REF], "exclude": []}
        self.rulesets = {n: {"target": "branch", "enforcement": "active", "conditions": {"ref_name": dict(ref)},
                             "rules": [{"type": t} for t in rules],
                             "bypass_actors": [{"actor_id": a, "actor_type": t, "bypass_mode": m} for a, t, m in bypass]}
                         for n, rules, bypass in gc.RULESETS}

    @staticmethod
    def commit(sha, message, parents, who):
        return {"sha": sha, "parents": [{"sha": p} for p in parents],
                "commit": {"message": message, "tree": {"sha": gc.TREE_SHA}, "author": who, "committer": who}}

    def get(self, req, timeout):
        url = req.full_url.split("api.github.com", 1)[1]
        if "/rulesets/" in url:
            return Response(200, self.rulesets[int(url.rsplit("/", 1)[1])])
        if url.endswith("/git/ref/heads/acc-state"):
            return Response(200, {"ref": gc.REF, "object": {"sha": self.stale_head or self.head}})
        sha, page = url.split("sha=")[1].split("&")[0], int(url.rsplit("page=", 1)[1])
        out = []
        while sha:
            out.append(self.commits[sha])
            sha = self.commits[sha]["parents"][0]["sha"] if self.commits[sha]["parents"] else None
        return Response(200, out[(page - 1) * 100:page * 100])

    def write(self, req, timeout):
        body = json.loads(req.data)
        self.writes.append((req.get_method(), req.get_header("Authorization")))
        if req.get_method() == "POST":
            who = body["author"]
            when = gc.timegm(gc.strptime(who["date"], "%Y-%m-%dT%H:%M:%SZ"))
            line = f"{who['name']} <{who['email']}> {when} +0000"
            sha = gc._git_sha("commit", (f"tree {body['tree']}\nparent {body['parents'][0]}\nauthor {line}\ncommitter {line}\n\n"
                                         + body["message"]).encode())
            self.commits[sha] = self.commit(sha, body["message"], body["parents"], who)
            return Response(201, {"sha": sha})
        if self.before_patch:
            self.before_patch()
        if self.commits[body["sha"]]["parents"][0]["sha"] != self.head:
            raise urllib.error.HTTPError(req.full_url, 422, "not a fast forward", {}, None)
        self.head = body["sha"]
        if self.after_patch:
            self.after_patch()
        return Response(200, {"ref": gc.REF, "object": {"sha": self.head}})


class World:
    """Service over the fake GitHub, listening on 127.0.0.1."""

    def __init__(self, test, key=KEY):
        self.gh, self.identity_ok = FakeGitHub(), True

        def identity():
            if not self.identity_ok:
                raise ValueError("INSTALLATION_WRONG_IDENTITY")
        self.chain = gc.GitHubChain(http.GitHubRead(http.HttpGetTransport("read-only-test", self.gh.get)),
                                    gc.WriteTransport(self.gh.write), identity, lambda: "app-c-test-token",
                                    lambda: int(time.time()))
        self.service = service.Service(self.chain, key, chain_mock.RECOVERY_KEY)
        self.server = service.server(self.service, "127.0.0.1", 0)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]

    def client(self, key=KEY, **kw):
        return WitnessClient(self.url, key, **kw)

    def raw(self, body, headers, path="/v1", method="POST"):
        req = urllib.request.Request(self.url + path, data=body, headers=headers, method=method)
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()


def signed(body, key=KEY, when=None, nonce="ab" * 16):
    when = str(int(time.time()) if when is None else when)
    return {"X-ACC-Time": when, "X-ACC-Nonce": nonce, "X-ACC-MAC": wire.mac(key, "acc-req", "1", when, nonce, body=body)}


APPEND = json.dumps({"op": "append", "gen": 1, "digest": H1}).encode()


class Static(unittest.TestCase):
    def test_no_process_or_provider_code_one_environment_reader_and_fixed_hosts(self):
        banned = {"subprocess", "requests", "anthropic", "openai", "ctypes", "pickle", "marshal", "acc", "gate", "psycopg"}
        files = sorted((Path(__file__).resolve().parent.parent / "witnesslink").glob("*.py"))
        self.assertEqual([f.name for f in files], ["__init__.py", "client.py", "github_chain.py", "service.py"])
        for path in files:
            text = path.read_text()
            for node in ast.walk(ast.parse(text)):
                names = set()
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    names = {(node.module or "").split(".")[0]}
                self.assertFalse(names & banned, path.name)
                if isinstance(node, ast.Attribute) and node.attr in ("environ", "getenv"):
                    self.assertEqual(path.name, "service.py")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"eval", "exec", "compile", "__import__"})
            self.assertNotIn('"DELETE"', text)
            self.assertEqual("https://" in text, path.name == "github_chain.py", path.name)
        self.assertNotIn("ACC_APP_C_PRIVATE_KEY", (files[1]).read_text())


class Images(unittest.TestCase):
    def test_each_image_starts_a_module_it_actually_copies(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("coordinator", "witness"):
            text = (root / "deploy" / f"Dockerfile.{name}").read_text()
            copied = [line.split()[1].rstrip("/") for line in text.splitlines() if line.startswith("COPY ") and line.endswith("/")]
            module = json.loads(text.split("CMD ")[1])[3]
            self.assertIn(module.split(".")[0], copied, name)
            self.assertTrue((root / (module.replace(".", "/") + ".py")).is_file(), module)
            self.assertIn("witnesslink", copied, name)


class Pins(unittest.TestCase):
    def test_the_computed_genesis_is_the_live_pinned_one(self):
        self.assertEqual(gc.GENESIS_SHA, "0c943003ed8711a9c5f53a0b1af365a21743722a")
        self.assertEqual(gc.PIN, coordinator.PIN)


class Authentication(unittest.TestCase):
    def setUp(self):
        self.w = World(self)

    def test_an_authenticated_client_attests_reads_and_appends(self):
        c = self.w.client()
        self.assertEqual(c.attest(), coordinator.PIN)
        self.assertEqual(c.read_all(), [])
        c.append(1, H1)
        c.append(2, H2)
        self.assertEqual(c.read_all(), [(1, H1), (2, H2)])
        self.assertEqual({a for _, a in self.w.gh.writes}, {"Bearer app-c-test-token"})

    def test_missing_wrong_altered_stale_and_replayed_credentials_get_nothing(self):
        for headers in ({}, signed(APPEND, key=bytes(32)), signed(APPEND, when=time.time() - 120),
                        signed(APPEND, when=time.time() + 120), signed(APPEND + b" "),
                        {**signed(APPEND), "X-ACC-MAC": "0" * 64}, {"Authorization": "Bearer read-only-test"}):
            status, got, body = self.w.raw(APPEND, headers)
            self.assertEqual((status, body, got.get("X-ACC-MAC")), (401, b"", None), headers)
        with self.assertRaises(wp.WitnessUnavailable):
            self.w.client(key=bytes(32)).append(1, H1)
        self.assertEqual(self.w.gh.writes, [])
        good = signed(APPEND)
        self.assertEqual(self.w.raw(APPEND, good)[0], 200)
        self.assertEqual(self.w.raw(APPEND, good)[0], 401)                            # replay
        self.assertEqual(self.w.client().read_all(), [(1, H1)])

    def test_there_are_no_other_operations_paths_or_fields(self):
        for i, obj in enumerate(({"op": "sign", "data": "x"}, {"op": "append", "gen": 1, "digest": H1, "ref": "refs/heads/main"},
                                 {"op": "read", "ref": "main"}, ["append"])):
            body = json.dumps(obj).encode()
            status = self.w.raw(body, signed(body, nonce="%032d" % i))[0]
            self.assertIn(status, (400, 503), obj)
        self.assertEqual(self.w.raw(APPEND, signed(APPEND), path="/sign")[0], 400)
        self.assertEqual(self.w.raw(b"x" * 3000, signed(b"x" * 3000))[0], 400)
        self.assertEqual(self.w.raw(None, {}, method="GET")[0], 501)
        self.assertEqual(self.w.gh.writes, [])

    def test_the_client_refuses_an_impostor_and_a_recorded_answer(self):
        impostor = World(self, key=bytes(32))                                          # accepts nothing signed with KEY
        with self.assertRaises(wp.WitnessUnavailable):
            impostor.client().read_all()
        recorded = {}
        c = self.w.client()
        real = c._open

        def record(req, timeout):
            with real(req, timeout=timeout) as r:
                recorded["r"] = (r.status, r.headers, r.read())
            return self.replayed(recorded["r"])
        c._open = record
        self.assertEqual(c.read_all(), [])
        c._open = lambda req, timeout: self.replayed(recorded["r"])                    # an old answer to a new question
        with self.assertRaises(wp.WitnessUnavailable):
            c.read_all()

    @staticmethod
    def replayed(r):
        status, headers, raw = r
        out = Response(status, None)
        out.headers, out._b = headers, raw
        return out

    def test_the_client_accepts_only_the_private_network(self):
        for url in ("https://example.com:443", "http://example.com:80", "http://10.0.0.1:80", "http://x.railway.internal",
                    "http://u:p@x.railway.internal:80", "http://x.railway.internal.evil.com:80"):
            with self.assertRaises(ValueError):
                WitnessClient(url, KEY)
        WitnessClient("http://acc-state-witness.railway.internal:8080", KEY)

    def test_the_service_and_coordinator_refuse_shared_or_misplaced_keys(self):
        with self.assertRaises(ValueError):
            service.Service(None, KEY, KEY)
        base = {"ACC_WITNESS_URL": "http://127.0.0.1:1", "ACC_WITNESS_KEY": KEY.hex()}
        self.assertIsNotNone(coordinator.independent_witness(base))
        self.assertIsNone(coordinator.independent_witness({}))
        for extra in ({"ACC_APP_C_PRIVATE_KEY": "x"}, {"ACC_RECOVERY_KEY": "x"}, {"ACC_WITNESS_KEY": "short"}):
            with self.assertRaises(coordinator.AdapterDenied):
                coordinator.independent_witness({**base, **extra})

    @unittest.skipUnless(__import__("importlib").util.find_spec("cryptography"), "UNRUN: needs cryptography")
    def test_no_setting_turns_recovery_grants_on(self):
        key = chain_mock.RECOVERY_KEY
        w = World(self)
        env = {"ACC_APP_C_PRIVATE_KEY": "unused until a token is minted", "ACC_READONLY_TOKEN": "t",
               "ACC_WITNESS_KEY": KEY.hex(), "ACC_RECOVERY_KEY": key.hex()}
        real, service.github_chain = service.github_chain, lambda e: w.chain
        self.addCleanup(setattr, service, "github_chain", real)
        svc = service.github_service(env)
        w.chain.append(1, H1)
        grant = wire.sign_grant(key, 1, H1, int(time.time()) + 60)
        status, _ = svc.answer(json.dumps({"op": "recover", "grant": grant}).encode())
        self.assertEqual((status, len(w.chain.read_all())), (409, 1))
        self.assertIsNotNone(service.github_service({k: v for k, v in env.items() if k != "ACC_RECOVERY_KEY"}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(service.main(["s", "grant", "4", H1, "10"], env), 2)
        self.assertEqual(out.getvalue(), "usage: python -m witnesslink.service serve | hold\n")


class Hold(unittest.TestCase):
    def test_the_hold_command_writes_one_recognised_entry_that_no_grant_passes(self):
        w = World(self)
        c = w.client()
        c.append(1, H1)
        real, service.github_chain = service.github_chain, lambda env: w.chain
        self.addCleanup(setattr, service, "github_chain", real)
        for _ in range(2):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(service.main(["s", "hold"], {}), 0)
            self.assertEqual(out.getvalue(), "acc-witness: hold recorded\n")
        entries = c.read_all()
        self.assertEqual(len(entries), 2)
        self.assertTrue(wire.held(entries))
        with self.assertRaises(wp.WitnessRejected):
            c.recover(wire.sign_grant(chain_mock.RECOVERY_KEY, *entries[-1], int(time.time()) + 60))
        self.assertEqual(len(c.read_all()), 2)

    def test_the_hold_command_never_claims_what_it_could_not_read_back(self):
        w = World(self)
        real, service.github_chain = service.github_chain, lambda env: w.chain
        self.addCleanup(setattr, service, "github_chain", real)
        w.identity_ok = False
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(service.main(["s", "hold"], {}), 1)
        self.assertEqual(out.getvalue(), "acc-witness: hold UNKNOWN, not read back: treat the stop as unrecorded\n")
        self.assertEqual(w.gh.writes, [])


class GitHubSide(unittest.TestCase):
    def setUp(self):
        self.w = World(self)
        self.c = self.w.client()

    def unavailable(self, fn, *a):
        with self.assertRaises(wp.WitnessUnavailable):
            fn(*a)

    def test_identity_and_both_rulesets_are_checked_live(self):
        self.w.identity_ok = False
        self.unavailable(self.c.attest)
        self.w.identity_ok = True
        sole, keep = (self.w.gh.rulesets[n] for n, _, _ in gc.RULESETS)
        for rs, field, value in ((sole, "enforcement", "disabled"), (keep, "rules", [{"type": "deletion"}]),
                                 (sole, "bypass_actors", None), (keep, "bypass_actors", [{"actor_id": 5}]),
                                 (sole, "conditions", {"ref_name": {"include": ["~ALL"], "exclude": []}})):
            old, rs[field] = rs[field], value
            self.unavailable(self.c.attest)
            self.unavailable(self.c.append, 1, H1)
            rs[field] = old
        del sole["bypass_actors"]                                                        # not visible is not empty
        self.unavailable(self.c.attest)
        self.assertEqual(self.w.gh.writes, [])

    def test_a_forged_chain_is_unavailable(self):
        self.c.append(1, H1)
        head = self.w.gh.commits[self.w.gh.head]
        for change in (lambda c: c["author"].update(name="x"), lambda c: c.update(message="ACCW1 2 " + H1),
                       lambda c: c.update(tree={"sha": "0" * 40})):
            old = json.dumps(head["commit"])
            head["commit"] = json.loads(old)
            change(head["commit"])
            self.unavailable(self.c.read_all)
            head["commit"] = json.loads(old)
        head["parents"] = []                                                             # not rooted in the pinned genesis
        self.unavailable(self.c.read_all)

    def test_a_stale_head_or_a_lost_race_is_rejected_and_an_unknown_outcome_is_unavailable(self):
        self.c.append(1, H1)
        first = self.w.gh.head
        self.c.append(2, H2)
        self.w.gh.stale_head = first
        with self.assertRaises(wp.WitnessRejected):
            self.c.append(2, H1)                                                         # loses the fast-forward
        self.w.gh.stale_head = None
        self.assertEqual(self.c.read_all(), [(1, H1), (2, H2)])

        def lost():
            raise OSError("connection reset")
        self.w.gh.after_patch = lost
        self.unavailable(self.c.append, 3, H1)
        self.w.gh.after_patch = None
        self.assertEqual(len(self.c.read_all()), 3)                                      # it had been applied

    def test_two_appends_for_one_generation_have_one_winner(self):
        got = []

        def go(digest):
            try:
                self.w.client().append(1, digest)
                got.append("ok")
            except wp.WitnessRejected:
                got.append("rejected")
        ts = [threading.Thread(target=go, args=(d,)) for d in (H1, H2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(sorted(got), ["ok", "rejected"])
        self.assertEqual(len(self.c.read_all()), 1)

    def test_the_client_key_cannot_write_a_recovery_entry_and_a_grant_works_once(self):
        self.c.append(1, H1)
        with self.assertRaises(wp.WitnessRejected):
            self.c.append(2, wire.recover_digest(1, H1))
        for bad in (wire.sign_grant(KEY, 1, H1, int(time.time()) + 60), "x"):
            with self.assertRaises(wp.WitnessRejected):
                self.c.recover(bad)
        grant = wire.sign_grant(chain_mock.RECOVERY_KEY, 1, H1, int(time.time()) + 60)
        self.c.recover(grant)
        with self.assertRaises(wp.WitnessRejected):
            self.c.recover(grant)
        self.assertEqual(self.c.read_all(), [(1, H1), (2, wire.recover_digest(1, H1))])


@unittest.skipUnless(td.REAL and td.pl.shared(), "UNRUN: needs ACC_PG_DRIVER=psycopg and a local PostgreSQL")
class EndToEnd(td.Harness):
    """Coordinator -> authenticated HTTP -> witness service -> GitHub chain, with the real database and anchor."""

    def setUp(self):
        super().setUp()
        self.w = World(self)
        self.sql("delete from coord.wlog")                                               # start again on the real wire
        with open(self.anchor, "w") as f:
            f.write("acc-anchor %s\n" % self.digest)
        env = {"ACC_WITNESS_URL": self.w.url, "ACC_WITNESS_KEY": KEY.hex(), "ACC_DATABASE_URL": "",
               "ACC_ANCHOR_PATH": self.anchor, "ACC_PROVENANCE_SHA256": self.digest}
        real, coordinator._connector = coordinator._connector, lambda url: self.connect("acc_runtime")
        self.addCleanup(setattr, coordinator, "_connector", real)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(coordinator.main(["c", "adopt"], env), 0)

    def real_open(self, **kw):
        s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest, self.w.client(**kw))
        self.addCleanup(s.close)
        return s, halt

    def test_dispatch_seal_restart_then_a_paired_restore_is_refused(self):
        self.sql("select pg_terminate_backend(pid) from pg_stat_activity where datname='%s'" % self.db, db="postgres")
        self.sql("create database %s_e template %s" % (self.db, self.db), db="postgres")
        self.addCleanup(self.sql, "drop database if exists %s_e with (force)" % self.db, db="postgres")
        with open(self.anchor, "rb") as f:
            anchor_then = f.read()
        s, halt = self.real_open()
        r = coordinator.build_runner(s, td.POL)
        out = td.dispatch.dispatch(r, td.dispatch.queued(self.read, td.POL, td.REPO, (5,)))
        self.assertEqual((halt, out), (None, [("job-5", "PAUSED", "LIVE_DISABLED")]))
        self.stop(s)
        s, halt = self.real_open()
        self.assertIsNone(halt)
        self.stop(s)
        self.sql("drop database %s with (force)" % self.db, db="postgres")
        self.sql("create database %s template %s_e" % (self.db, self.db), db="postgres")
        with open(self.anchor, "wb") as f:
            f.write(anchor_then)
        s, halt = self.real_open()
        self.assertEqual(halt, "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")

    def test_a_timeout_after_the_write_is_ambiguous_latched_and_not_resumed(self):
        s, halt = self.real_open(timeout=0.4)
        self.assertIsNone(halt)
        self.w.gh.after_patch = lambda: time.sleep(1.0)
        with self.assertRaises(coordinator.AdapterDenied) as cm:
            s.claim("job-1", "k", "w", 1_800_000_000, contract_sha256="c" * 64, timeout_seconds=60, budget_cents=10)
        self.assertEqual(cm.exception.code, "WITNESS_UNAVAILABLE")
        self.w.gh.after_patch = None
        s.close()
        time.sleep(1.0)
        s, halt = self.real_open()
        self.assertEqual(halt, "WITNESS_UNAVAILABLE")

    def test_concurrent_reservations_over_the_wire_cannot_exceed_the_limit(self):
        s, _ = self.real_open()
        lease = s.claim("job-1", "k", "w", 1_800_000_000, contract_sha256="c" * 64, timeout_seconds=60, budget_cents=100)
        s.attempt(lease, 1_800_000_000, "develop", "1", provider="anthropic", cents=60)
        with self.assertRaises(coordinator.AdapterDenied):
            s.attempt(lease, 1_800_000_000, "review", "1", provider="openai", cents=60)
        self.assertEqual(s.spend()["total_cents"], 60)


@unittest.skipUnless(__import__("importlib").util.find_spec("cryptography"), "UNRUN: needs cryptography")
class AppIdentity(unittest.TestCase):
    """The service's own wiring: App C installation verified and a token narrowed to contents:write on this repository only."""

    def test_the_real_wiring_needs_the_exact_installation(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        from signing import jwt as sjwt
        from signing import tokens as st
        pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        env = {"ACC_APP_C_PRIVATE_KEY": pem, "ACC_READONLY_TOKEN": "t", "ACC_WITNESS_KEY": KEY.hex()}
        svc = service.github_service(env)
        installation = {"app_id": gc.APP_C_ID, "id": 194973690, "permissions": {"contents": "write", "metadata": "read"},
                        "repository_selection": "selected", "suspended_at": None}
        client = svc.chain.identity.__self__
        client._t = st.BoundedTransport(lambda req, timeout: Response(200, installation))
        self.assertTrue(svc.chain.identity())
        for field, value in (("app_id", 6302518), ("repository_selection", "all"),
                             ("permissions", {"contents": "write", "metadata": "read", "administration": "write"})):
            old, installation[field] = installation[field], value
            with self.assertRaises(sjwt.SigningError):
                svc.chain.identity()
            installation[field] = old


@unittest.skipUnless(__import__("importlib").util.find_spec("cryptography"), "UNRUN: needs cryptography")
class TokenFailures(unittest.TestCase):
    """The real signing wiring in front of the fake GitHub: a bad token answer writes nothing and says nothing."""

    def test_each_write_needs_a_fresh_exact_token(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        from signing import tokens as st
        pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        w, asked, answer = World(self), [], {}
        real = service.github_chain({"ACC_APP_C_PRIVATE_KEY": pem, "ACC_READONLY_TOKEN": "t"})
        client = real.identity.__self__

        def opener(req, timeout):
            asked.append(req.get_method())
            d = {"app_id": gc.APP_C_ID, "id": 194973690, "permissions": {"contents": "write", "metadata": "read"},
                 "repository_selection": "selected", "suspended_at": None}
            if req.get_method() == "POST":
                d = {"token": "ghs_FAKE_MARKER", "expires_at": gc._iso(int(time.time()) + 3000),
                     "permissions": d["permissions"], "repository_selection": "selected",
                     "repositories": [{"full_name": "caseystubbs/acc-spike-fixture"}], **answer}
            return Response(201 if req.get_method() == "POST" else 200, d)
        client._t = st.BoundedTransport(opener)
        w.chain.identity, w.chain.bearer = real.identity, real.bearer
        c = w.client()
        c.append(1, H1)
        c.append(2, H2)
        self.assertEqual(asked.count("POST"), 2)                                       # never reused
        self.assertEqual({a for _, a in w.gh.writes}, {"Bearer ghs_FAKE_MARKER"})
        written = len(w.gh.writes)
        for bad in ({"permissions": {"contents": "write", "metadata": "read", "workflows": "write"}},
                    {"repository_selection": "all"}, {"expires_at": gc._iso(int(time.time()) + 30)},
                    {"expires_at": gc._iso(int(time.time()) + 90_000)}, {"token": ""}):
            answer.clear()
            answer.update(bad)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                with self.assertRaises(wp.WitnessUnavailable):
                    c.append(3, H1)
            self.assertNotIn("MARKER", out.getvalue())
        self.assertEqual(len(w.gh.writes), written)


if __name__ == "__main__":
    unittest.main()
