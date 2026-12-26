"""Dispatcher, anchor and coordinator entry point. The database tests need ACC_PG_DRIVER=psycopg, otherwise UNRUN."""
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timezone

from acc import anchor, contract, dispatch, events, intake, pgstore, pgwitness
from acc.agent import AdapterDenied
from deploy import coordinator
from integration import config, http
from tests import chain_mock, helpers
from tests import pg_local as pl
from witness import protocol as wp
from witness import recovery

REPO, POL = helpers.REPO, helpers.POL
REAL = os.environ.get("ACC_PG_DRIVER") == "psycopg"


def assigned(number, job, key=None, login=events.BOT_LOGIN):
    e = events.build_event("ASSIGNED", f"job-{number}", 1, datetime(2026, 12, 26, tzinfo=timezone.utc), POL.version,
                           state="QUEUED", trigger_comment_id=1,
                           data={"brief_sha256": job.sha256(), "idem_key": key or intake.idem_key(REPO, number, job.sha256())})
    return {"user": {"login": login, "type": "Bot"}, "body": events.render(e)}


def issue(number, **over):
    return {"number": number, "state": "open", "body": helpers.issue_body(), "user": {"login": "caseystubbs", "type": "User"}, **over}


class Read:
    def __init__(self, issues, comments):
        self.issues, self.comments = issues, comments

    def json(self, path):
        number = int(path.split("/issues/")[1].split("/")[0].split("?")[0])
        if "/comments?" in path:
            return self.comments.get(number, [])
        return next((i for i in self.issues if i["number"] == number), None)


def the_job():
    job, errors = contract.validate(contract.parse_block(contract.extract_block(helpers.issue_body())), POL)
    assert not errors
    return job


class Queue(unittest.TestCase):
    def test_only_a_bot_recorded_unchanged_owner_brief_is_queued(self):
        job = the_job()
        read = Read([issue(5), issue(6, user={"login": "x", "type": "User"}), issue(7), issue(8), issue(9, pull_request={}),
                     issue(10)],
                    {5: [assigned(5, job)], 6: [assigned(6, job)], 7: [assigned(7, job, login="someone")],
                     8: [assigned(8, job, key="0" * 64)], 9: [assigned(9, job)], 10: [assigned(5, job)]})
        everything = (5, 6, 7, 8, 9, 10, 11)
        self.assertEqual([j for j, _, _ in dispatch.queued(read, POL, REPO, everything)], ["job-5"])
        self.assertEqual(dispatch.queued(read, POL, REPO, (6, 7)), [])
        changed = Read([issue(5, body=helpers.issue_body().replace("pure helper", "other helper"))], {5: [assigned(5, job)]})
        self.assertEqual(dispatch.queued(changed, POL, REPO, (5,)), [])
        closed = Read([issue(5, state="closed")], {5: [assigned(5, job)]})
        self.assertEqual(dispatch.queued(closed, POL, REPO, (5,)), [])


class Transport(unittest.TestCase):
    def test_the_dispatcher_paths_pass_the_read_only_transport(self):
        import io, json
        job, seen = the_job(), []

        def opener(req, timeout):
            seen.append((req.get_method(), req.full_url))
            body = [assigned(5, job)] if "/comments?" in req.full_url else issue(5)
            r = io.BytesIO(json.dumps(body).encode())
            r.status = 200
            return r
        read = http.GitHubRead(http.HttpGetTransport("t", opener))
        self.assertEqual([j for j, _, _ in dispatch.queued(read, POL, config.REPO, (5,))], ["job-5"])
        self.assertEqual([m for m, _ in seen], ["GET", "GET"])


class Anchor(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.path = os.path.join(d, "anchor")

    def test_it_is_never_created_on_open_replaced_or_shared(self):
        a = anchor.VolumeAnchor(self.path, "a" * 64)
        with self.assertRaises(wp.WitnessUnavailable):
            a.read_all()
        self.assertFalse(os.path.exists(self.path))
        anchor.VolumeAnchor.initialise(self.path, "a" * 64)
        a.append(1, "h1")
        self.assertEqual(a.read_all(), [(1, "h1")])
        with self.assertRaises(FileExistsError):
            anchor.VolumeAnchor.initialise(self.path, "a" * 64)
        with self.assertRaises(wp.WitnessRejected):
            a.append(1, "h1")
        with self.assertRaises(wp.WitnessUnavailable):
            anchor.VolumeAnchor(self.path, "b" * 64).read_all()
        with open(self.path, "ab") as f:
            f.write(b"2 torn")
        with self.assertRaises(wp.WitnessUnavailable):
            a.read_all()


@unittest.skipUnless(REAL and pl.shared(), "UNRUN: needs ACC_PG_DRIVER=psycopg and a local PostgreSQL")
class Harness(unittest.TestCase):
    """A disposable database bound to a mock independent witness, plus the real local anchor."""
    N = 0

    def setUp(self):
        import psycopg
        self.pg, self.sock = psycopg, pl.shared()
        Harness.N += 1
        self.db = "coord%s_%d" % (os.urandom(6).hex(), Harness.N)
        self.sql("drop role if exists acc_runtime", db="postgres")
        self.sql("create database " + self.db, db="postgres")
        self.addCleanup(self.sql, "drop database if exists %s with (force)" % self.db, db="postgres")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.anchor = os.path.join(d, "anchor")
        self.digest = coordinator.init(None, "not-a-real-password", self.anchor, connect=self.connect("postgres"))
        self.read = Read([issue(5)], {5: [assigned(5, the_job())]})
        self.chain = chain_mock.Chain(coordinator.PIN)
        first = self.store(self.connect("acc_runtime"))
        first.adopt()
        first.close()

    def store(self, connect):
        w = recovery.RecoveryWitness(self.chain, coordinator.PIN, anchor.VolumeAnchor(self.anchor, self.digest))
        s = pgwitness.WitnessedPgStore(connect, coordinator.LIMITS, w, provenance_digest=self.digest)
        self.addCleanup(s.close)
        return s

    def stop(self, s):
        """A clean process exit."""
        s.seal()
        s.close()

    def connect(self, user, db=None):
        return lambda: self.pg.connect(host=self.sock, user=user, dbname=db or self.db, autocommit=True)

    def sql(self, text, user="postgres", db=None):
        with self.connect(user, db)() as c:
            cur = c.execute(text)
            return cur.fetchall() if cur.description else []

    def open(self):
        s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest, self.chain)
        self.addCleanup(s.close)
        return s, halt

    def dispatch(self, read=None, issues=(5, 6)):
        s, halt = self.open()
        r = coordinator.build_runner(s, POL)
        return s, halt, dispatch.dispatch(r, dispatch.queued(read or self.read, POL, REPO, issues))


class Coordinator(Harness):
    def test_a_queued_job_runs_to_the_denied_effect_once_and_survives_restarts(self):
        s, halt, out = self.dispatch()
        self.assertEqual((halt, out), (None, [("job-5", "PAUSED", "LIVE_DISABLED")]))
        self.assertEqual(s.spend(), {"total_cents": 0, "by_provider": {"anthropic": 0}})
        self.assertIsNone(s.job("job-5")["halt"])
        for _ in range(2):                                                                   # a restart neither halts nor repeats
            self.stop(s)
            s, halt, out = self.dispatch()
            self.assertEqual((halt, out), (None, []))
        both = Read([issue(5), issue(6)], {5: self.read.comments[5], 6: [assigned(6, the_job())]})
        self.stop(s)
        _, _, out = self.dispatch(both)                                                      # the next job is not blocked
        self.assertEqual(out, [("job-6", "PAUSED", "LIVE_DISABLED")])

    def test_the_record_the_real_intake_writes_is_what_gets_dispatched(self):
        posted = []
        brief = helpers.issue_body()
        now = datetime(2026, 12, 26, tzinfo=timezone.utc)

        def run_command(text, cid):
            event = helpers.payload(text, n=5, cid=cid, ibody=brief)

            class Client:
                list_comments = staticmethod(lambda n: [{"user": {"login": events.BOT_LOGIN, "type": "Bot"}, "body": b} for b in posted])
                get_issue = staticmethod(lambda n: event["issue"])
                get_comment = staticmethod(lambda i: {**event["comment"], "issue_url": "https://api.github.com/repos/%s/issues/5" % REPO})
                post_comment = staticmethod(lambda n, body: posted.append(body))
            return intake.process(event, POL, REPO, Client(), now)
        run_command("ACC START job-5 " + the_job().sha256(), 1001)
        bot = [{"user": {"login": events.BOT_LOGIN, "type": "Bot"}, "body": b} for b in posted]
        _, _, out = self.dispatch(Read([issue(5)], {5: bot}))
        self.assertEqual(out, [("job-5", "PAUSED", "LIVE_DISABLED")])

    def test_a_job_left_after_its_claim_resumes_after_a_clean_stop(self):
        job = the_job()
        s, _ = self.open()
        s.claim("job-5", intake.idem_key(REPO, 5, job.sha256()), "coordinator", coordinator.Clock().now() - 600,
                contract_sha256=job.sha256(), timeout_seconds=2700, budget_cents=150)
        self.stop(s)
        _, halt, out = self.dispatch()
        self.assertEqual((halt, out), (None, [("job-5", "PAUSED", "LIVE_DISABLED")]))

    def test_a_death_between_a_reservation_and_its_outcome_halts_everything(self):
        job = the_job()
        s, _ = self.open()
        now = coordinator.Clock().now()
        lease = s.claim("job-5", "k", "coordinator", now, contract_sha256=job.sha256(), timeout_seconds=2700, budget_cents=150)
        s.attempt(lease, now, "develop", "1", provider="anthropic", cents=60)
        s.close()
        s, halt, out = self.dispatch()
        self.assertEqual(halt, "UNRESOLVED_AT_RESTART")
        self.assertEqual(out, [("job-5", "DENIED", "NOT_STARTED")])
        self.assertEqual(s.spend()["total_cents"], 60)                                       # never released

    def test_only_the_listed_issue_is_dispatched_and_other_queued_work_stays_untouched(self):
        both = Read([issue(5), issue(6)], {5: self.read.comments[5], 6: [assigned(6, the_job())]})
        s, _, out = self.dispatch(both, issues=(6,))
        self.assertEqual(out, [("job-6", "PAUSED", "LIVE_DISABLED")])
        self.assertIsNone(s.job("job-5"))
        for bad in ("", "*", "0", "5,", "5 6", "all"):
            with self.assertRaises(AdapterDenied):
                coordinator.issue_list(bad)
        self.assertEqual(coordinator.issue_list("6,5,6"), (5, 6))

    def test_a_restored_database_halts_and_admits_nothing(self):
        self.sql("create database %s_snap template %s" % (self.db, self.db), db="postgres")
        self.addCleanup(self.sql, "drop database if exists %s_snap with (force)" % self.db, db="postgres")
        s, _, _ = self.dispatch()
        self.stop(s)
        self.sql("drop database %s with (force)" % self.db, db="postgres")
        self.sql("create database %s template %s_snap" % (self.db, self.db), db="postgres")
        s, halt, out = self.dispatch()
        self.assertEqual(halt, "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")
        self.assertEqual(out, [("job-5", "DENIED", "NOT_STARTED")])
        self.assertIsNone(s.job("job-5"))

    def test_a_lost_anchor_fails_closed_and_is_not_recreated(self):
        s, _, _ = self.dispatch()
        self.stop(s)
        os.unlink(self.anchor)
        s, halt = self.open()
        self.assertEqual(halt, "ANCHOR_DISAGREES")
        self.assertFalse(os.path.exists(self.anchor))
        with self.assertRaises(AdapterDenied):
            coordinator.init(None, "x", self.anchor, connect=self.connect("postgres"))        # schema and role already exist

    def test_wrong_provenance_is_refused_and_the_runtime_role_cannot_tamper(self):
        with self.assertRaises(AdapterDenied) as cm:
            coordinator.open_store(self.connect("acc_runtime"), self.anchor, "0" * 64)
        self.assertEqual(cm.exception.code, "WRONG_DATABASE")
        self.dispatch()
        for text in ("delete from coord.jobs", "delete from coord.attempts", "delete from coord.wlog", "delete from coord.whalt",
                     "truncate coord.wlog", "update coord.attempts set reserved = 0", "update coord.wlog set hash = 'x'",
                     "update coord.jobs set budget = 999999", "create table coord.x(a int)", "drop table coord.wlog",
                     "insert into coord.meta values('limits2','x')"):
            with self.assertRaises(self.pg.Error, msg=text):
                self.sql(text, "acc_runtime")
        before = self.sql("select value from coord.meta where key='limits'")
        self.sql("update coord.meta set value='[999]' where key <> 'clock'", "acc_runtime")
        self.assertEqual(self.sql("select value from coord.meta where key='limits'"), before)

    def test_the_verified_connection_is_the_writing_one_even_if_the_factory_would_switch_databases(self):
        other = self.db + "_other"
        self.sql("create database %s template %s" % (other, self.db), db="postgres")
        self.addCleanup(self.sql, "drop database if exists %s with (force)" % other, db="postgres")
        self.sql("update coord.meta set value = 'other' where key = 'provenance_id'", db=other)
        made = []

        def switching():
            made.append(1)
            return self.connect("acc_runtime", self.db if len(made) == 1 else other)()
        s, halt = coordinator.open_store(switching, self.anchor, self.digest, self.chain)
        self.addCleanup(s.close)
        self.assertEqual((len(made), halt), (1, None))
        with self.assertRaises(AdapterDenied) as cm:
            coordinator.open_store(self.connect("acc_runtime", other), self.anchor, self.digest)
        self.assertEqual(cm.exception.code, "WRONG_DATABASE")

    def test_the_entry_point_prints_no_connection_string(self):
        import contextlib, io
        out = io.StringIO()
        env = {"ACC_DATABASE_URL": "postgresql://u:hunter2@127.0.0.1:1/x", "ACC_ANCHOR_PATH": self.anchor,
               "ACC_PROVENANCE_SHA256": self.digest, "ACC_READONLY_TOKEN": "t", "ACC_DISPATCH_ISSUES": "5"}
        with contextlib.redirect_stdout(out):
            self.assertEqual(coordinator.main(["c", "serve"], env), 1)
            self.assertEqual(coordinator.main(["c", "serve"], {}), 2)
        self.assertNotIn("hunter2", out.getvalue())


if __name__ == "__main__":
    unittest.main()
