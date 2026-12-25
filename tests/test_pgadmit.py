"""Real psycopg driver only (ACC_PG_DRIVER=psycopg) against a disposable local server; otherwise skipped, which means UNRUN."""
import multiprocessing as mp
import os
import shutil
import subprocess
import tempfile
import unittest

from acc import pgadmit, pgstore, store
from acc.agent import AdapterDenied
from tests import pg_local as pl

LIMITS = store.Limits(15, 24, 0, (("openai", 24),))          # 15c per run; 25c ceiling minus 1c already spent
REAL = os.environ.get("ACC_PG_DRIVER") == "psycopg"


def admit(s, job="job-19", key="review:19:head:base", now=1000, **over):
    kw = dict(contract_sha256="a" * 64, not_after=2000, timeout_seconds=600, kind="review", key="head", provider="openai", cents=15)
    kw.update(over)
    return s.admit(job, key, "run-1", now, **kw)


class Fault:
    """A psycopg connection whose COMMIT fails after (applied) or instead of (not applied) reaching the server."""
    autocommit = True

    def __init__(self, inner, mode):
        self.i, self.mode = inner, mode

    def cursor(self):
        cur, mode, inner = self.i.cursor(), self.mode, self.i

        class C:
            def execute(c, sql, args=()):
                if sql.strip().lower() == "commit" and mode[0]:
                    if mode[0] == "applied":
                        cur.execute(sql, args)
                    elif mode[0] == "exit_after":
                        cur.execute(sql, args)
                        os._exit(7)
                    elif mode[0] == "exit_before":
                        os._exit(7)
                    elif mode[0] == "killed":
                        inner.kill_me()
                        cur.execute(sql, args)
                    raise OSError("connection reset during commit")
                cur.execute(sql, args)
                return c

            fetchall = lambda c: cur.fetchall()
            description = property(lambda c: cur.description)
            rowcount = property(lambda c: cur.rowcount)
        return C()

    def close(self):
        self.i.close()


def _worker(sock, db, digest, job, key, ready, go, out, fault=None):
    mode = [None]

    def connect():
        return Fault(pl.Connection(sock, db, "rv"), mode)
    s = pgadmit.AdmissionStore(connect, LIMITS, provenance_digest=digest)
    mode[0] = fault
    ready.put(1)
    go.wait(30)
    try:
        admit(s, job, key)
        out.put("ADMITTED")
    except AdapterDenied as d:
        out.put(d.code)


@unittest.skipUnless(REAL and pl.shared(), "UNRUN: needs ACC_PG_DRIVER=psycopg and a local PostgreSQL")
class Admission(unittest.TestCase):
    N = 0

    def setUp(self):
        self.sock = pl.shared()
        Admission.N += 1
        self.db = "adm%d_%d" % (os.getpid(), Admission.N)
        self.admin = pl.Connection(self.sock)
        self.addCleanup(self.admin.close)
        self.admin.run("do $$ begin create role rv login; exception when duplicate_object then null; end $$")
        self.admin.run("create database " + self.db)
        self.addCleanup(self.admin.run, "drop database if exists %s with (force)" % self.db)
        self.digest = self.migrate(self.db)

    def migrate(self, db):
        owner = pl.Connection(self.sock, db)
        owner.run("create schema coord")
        owner.run("set search_path = coord")
        pgstore.PgStore(lambda: owner, LIMITS).close()               # the accepted initialiser, run by the migration role only
        owner = pl.Connection(self.sock, db)
        for sql in pgadmit.runtime_grants("coord", "rv"):
            owner.run(sql)
        owner.close()
        return pgstore.read_provenance(lambda: pl.Connection(self.sock, db, "rv"))["digest"]

    def open(self, mode=None, db=None):
        s = pgadmit.AdmissionStore(lambda: Fault(pl.Connection(self.sock, db or self.db, "rv"), mode or [None]), LIMITS,
                                   provenance_digest=self.digest)
        self.addCleanup(s.close)
        return s

    def sql(self, text, user="postgres"):
        c = pl.Connection(self.sock, self.db, user)
        try:
            return c.run(text.replace("{s}", "coord."))
        finally:
            c.close()

    def state(self):
        return self.sql("select (select count(*) from {s}jobs)||'/'||(select count(*) from {s}attempts)||'/'||"
                        "(select coalesce(sum(counted),0) from {s}attempts)")

    def code(self, fn, *a, **k):
        with self.assertRaises(AdapterDenied) as cm:
            fn(*a, **k)
        return cm.exception.code

    def test_one_admission_and_no_second_for_the_same_job(self):
        admit(self.open())
        self.assertEqual(self.state(), "1/1/15")
        self.assertEqual(self.code(admit, self.open()), "DUPLICATE_START")
        self.assertEqual(self.code(admit, self.open(), job="job-20"), "DUPLICATE_START")      # same exact candidate
        self.assertEqual(self.state(), "1/1/15")

    def test_over_budget_leaves_no_claim_behind(self):
        admit(self.open())
        self.assertEqual(self.code(admit, self.open(), job="job-20", key="review:20:h:b"), "BUDGET_EXHAUSTED")
        self.assertEqual(self.state(), "1/1/15")

    def test_expired_authorization_and_wrong_database_or_limits_record_nothing(self):
        self.assertEqual(self.code(admit, self.open(), now=2001), "AUTHORIZATION_EXPIRED")
        self.assertEqual(self.code(pgadmit.AdmissionStore, lambda: pl.Connection(self.sock, self.db, "rv"), LIMITS,
                                   provenance_digest="0" * 64), "WRONG_DATABASE")
        looser = store.Limits(15, 2400, 0, (("openai", 2400),))
        self.assertEqual(self.code(pgadmit.AdmissionStore, lambda: pl.Connection(self.sock, self.db, "rv"), looser,
                                   provenance_digest=self.digest), "LIMITS_CHANGED")
        self.assertEqual(self.state(), "0/0/0")

    def test_the_verified_connection_is_the_writing_one_even_if_the_factory_would_switch_databases(self):
        other = self.db + "_other"
        self.admin.run("create database " + other)
        self.addCleanup(self.admin.run, "drop database if exists %s with (force)" % other)
        self.migrate(other)                                                                     # a second, different coordinator
        made = []

        def switching():
            made.append(1)
            return pl.Connection(self.sock, self.db if len(made) == 1 else other, "rv")
        s = pgadmit.AdmissionStore(switching, LIMITS, provenance_digest=self.digest)
        self.addCleanup(s.close)
        admit(s)
        self.assertEqual((len(made), self.state()), (1, "1/1/15"))
        self.assertEqual(self.code(pgadmit.AdmissionStore, lambda: pl.Connection(self.sock, other, "rv"), LIMITS,
                                   provenance_digest=self.digest), "WRONG_DATABASE")

    def race(self, jobs, fault=None):
        ctx = mp.get_context("fork")
        ready, go, out = ctx.Queue(), ctx.Event(), ctx.Queue()
        ps = [ctx.Process(target=_worker, args=(self.sock, self.db, self.digest, j, k, ready, go, out, fault)) for j, k in jobs]
        for p in ps:
            p.start()
        for _ in ps:
            ready.get(timeout=30)
        go.set()
        for p in ps:
            p.join(60)
        got = []
        while len(got) < len(ps) and not fault:
            got.append(out.get(timeout=10))
        return sorted(got), [p.exitcode for p in ps]

    def test_concurrent_processes_admit_exactly_one(self):
        self.assertEqual(self.race([("job-19", "review:19:h:b")] * 4)[0], ["ADMITTED"] + ["DUPLICATE_START"] * 3)
        self.assertEqual(self.state(), "1/1/15")

    def test_concurrent_different_jobs_cannot_both_take_the_last_budget(self):
        got = self.race([("job-%d" % n, "review:%d:h:b" % n) for n in (19, 20, 21, 22)])[0]
        self.assertEqual(got, ["ADMITTED"] + ["BUDGET_EXHAUSTED"] * 3)
        self.assertEqual(self.state(), "1/1/15")

    def test_process_death_before_commit_records_nothing_and_after_commit_stays_consumed(self):
        self.assertEqual(self.race([("job-19", "review:19:h:b")], "exit_before")[1], [7])
        self.assertEqual(self.state(), "0/0/0")
        self.assertEqual(self.race([("job-19", "review:19:h:b")], "exit_after")[1], [7])
        self.assertEqual(self.state(), "1/1/15")
        self.assertEqual(self.code(admit, self.open(), key="review:19:h:b"), "DUPLICATE_START")

    def test_uncertain_commit_never_returns_a_lease(self):
        for applied, expected in (("instead", "0/0/0"), ("applied", "1/1/15")):
            mode = [None]
            s = self.open(mode)
            mode[0] = applied
            self.assertEqual(self.code(admit, s), "COMMIT_UNCERTAIN")
            self.assertEqual(self.code(admit, s), pgstore.LOST)                               # the connection is never reused
            self.assertEqual(self.state(), expected)
        self.assertEqual(self.code(admit, self.open()), "DUPLICATE_START")

    def test_backend_killed_at_commit_records_nothing(self):
        raw = pl.Connection(self.sock, self.db, "rv")
        mode, admin = [None], self.admin
        pid = raw.cursor().execute("select pg_backend_pid()").fetchall()[0][0]
        killed = []
        raw.kill_me = lambda: killed.append(admin.run("select pg_terminate_backend(%d, 5000)" % pid))
        s = pgadmit.AdmissionStore(lambda: Fault(raw, mode), LIMITS, provenance_digest=self.digest)
        self.addCleanup(s.close)
        mode[0] = "killed"
        self.assertEqual(self.code(admit, s), "COMMIT_UNCERTAIN")
        self.assertEqual(killed, ["t"])                                                         # the writing backend really was terminated
        self.assertEqual(self.state(), "0/0/0")

    def test_runtime_role_cannot_free_budget_change_limits_or_alter_the_schema(self):
        admit(self.open())
        for sql in ("delete from {s}attempts", "delete from {s}jobs", "update {s}attempts set counted = 0",
                    "update {s}jobs set budget = 100", "truncate {s}attempts", "drop table {s}attempts",
                    "create table {s}x(a int)", "create table public.x(a int)",
                    "insert into {s}attempts(job_id,kind,akey,state,provider,reserved,counted,epoch) "
                    "values('job-19','x','y','STARTED','openai',-15,-15,1)",
                    "insert into {s}meta values('limits2','[]')", "alter table {s}meta disable row level security"):
            with self.assertRaises(pl.PgError, msg=sql):
                self.sql(sql, "rv")
        limits = self.sql("select value from {s}meta where key='limits'")
        self.sql("update {s}meta set value='[999]' where key <> 'clock'", "rv")                 # filtered out by row security
        self.assertEqual(self.sql("select value from {s}meta where key='limits'"), limits)
        self.assertEqual(self.state(), "1/1/15")

    def test_known_gap_a_restored_database_admits_again(self):
        """Documents what this module does NOT do. Activation stays blocked until an independent anchor closes it."""
        snap = self.db + "_snap"
        self.admin.run("create database %s template %s" % (snap, self.db))
        self.addCleanup(self.admin.run, "drop database if exists %s with (force)" % snap)
        admit(self.open())
        self.admin.run("drop database %s with (force)" % self.db)
        self.admin.run("create database %s template %s" % (self.db, snap))
        admit(self.open())                                                                      # same digest, reservation gone
        self.assertEqual(self.state(), "1/1/15")


@unittest.skipUnless(REAL and os.path.exists(pl.BIN + "/initdb") and shutil.which("openssl"), "UNRUN: needs psycopg, PostgreSQL, openssl")
class ServerIdentity(unittest.TestCase):
    def test_verify_full_accepts_only_the_right_authority_and_host_name(self):
        import psycopg
        d = tempfile.mkdtemp(prefix="acctls.")
        os.chmod(d, 0o755)
        self.addCleanup(shutil.rmtree, d, True)
        ssl = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)
        for ca in ("ca", "other"):
            ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=" + ca, "-keyout", ca + ".key", "-out", ca + ".crt")
        ssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
        with open(d + "/ext", "w") as f:
            f.write("subjectAltName=DNS:localhost")
        ssl("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "1", "-extfile", "ext", "-out", "server.crt")
        if os.geteuid() == 0:
            shutil.chown(d, "postgres")
            shutil.chown(d + "/server.key", "postgres")
        os.chmod(d + "/server.key", 0o600)
        run = lambda *a: subprocess.run(pl._as_pg(list(a)), check=True, capture_output=True)
        run(pl.BIN + "/initdb", "-D", d + "/data", "-A", "trust", "-U", "postgres")
        with open(d + "/data/pg_hba.conf", "w") as f:
            f.write("hostssl all all 127.0.0.1/32 trust\n")
        port = "55439"
        run(pl.BIN + "/pg_ctl", "-D", d + "/data", "-w", "-l", d + "/log", "-o",
            "-c listen_addresses=127.0.0.1 -p %s -c unix_socket_directories=%s -c ssl=on -c ssl_cert_file=%s/server.crt "
            "-c ssl_key_file=%s/server.key" % (port, d, d, d), "start")
        self.addCleanup(run, pl.BIN + "/pg_ctl", "-D", d + "/data", "-m", "immediate", "stop")

        def connect(host, ca, mode="verify-full"):
            psycopg.connect(host=host, hostaddr="127.0.0.1", port=port, user="postgres", dbname="postgres",
                            sslmode=mode, sslrootcert=d + "/" + ca, connect_timeout=10).close()
        connect("localhost", "ca.crt")
        for host, ca in (("localhost", "other.crt"), ("db.example.invalid", "ca.crt")):
            with self.assertRaises(psycopg.OperationalError):
                connect(host, ca)
        with self.assertRaises(psycopg.OperationalError):
            connect("localhost", "ca.crt", "disable")
