"""First-job conformance, offline: real intake, dispatch, contract validation, claim, reservation and runner; a fake GitHub, worker
and reviewer. The effect gate is the production one. Every case runs on the SQLite store and, with ACC_PG_DRIVER=psycopg, on the
coordinator's own witnessed PostgreSQL store (otherwise those are UNRUN, not passed)."""
import ast
import hashlib
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from acc import contract, dispatch, events, intake, pilot, review, store
from acc import permit as pm
from acc.agent import AdapterDenied
from deploy import coordinator
from integration import activation, config
from tests import helpers
from tests import pg_local as pl

ROOT = Path(__file__).resolve().parents[1]
REPO, POL = helpers.REPO, helpers.POL
REAL = os.environ.get("ACC_PG_DRIVER") == "psycopg"
T0, ISSUE, CONTROL, JOB = 1_800_000_000, 5, 1, "job-5"

# the fixture job: add exactly one line to one new file
LINE = "ACC first job: fixture line."
FIXTURE = {"goal": f"Add fixture/README.md containing exactly one line: {LINE}",
           "acceptance_criteria": ["fixture/README.md contains exactly the requested line", "no other file changes"],
           "allowed_paths": ["fixture/README.md"]}
PATCH = ("diff --git a/fixture/README.md b/fixture/README.md\nnew file mode 100644\nindex 0000000..1111111\n"
         f"--- /dev/null\n+++ b/fixture/README.md\n@@ -0,0 +1,1 @@\n+{LINE}\n")
PATCH_SHA256 = "2b434735406bb03f03b37d85341d1c8436f6d75b19b7364752ccf7ad6a096d12"


def stamp(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Crash(BaseException):
    pass


class GitHub:
    """One fake for intake (client), dispatcher and permit (read). Every comment is a complete record, as REST returns it."""

    def __init__(self, brief):
        owner = {"login": "caseystubbs", "type": "User"}
        self.issues = {n: {"number": n, "state": "open", "body": helpers.issue_body(brief), "user": owner} for n in (ISSUE, CONTROL, 9)}
        self.comments = {n: [] for n in self.issues}
        self.next, self.reads, self.down, self.hook = 100, 0, False, None

    def add(self, number, body, login="caseystubbs", kind="User", app=None, at=T0, edited=None):
        self.next += 1
        c = {"id": self.next, "body": body, "user": {"login": login, "type": kind}, "performed_via_github_app": app,
             "created_at": stamp(at), "updated_at": stamp(edited or at),
             "issue_url": f"https://api.github.com/repos/{REPO}/issues/{number}"}
        self.comments[number].append(c)
        return c

    # dispatcher and permit
    def json(self, path):
        self.reads += 1
        if self.hook:
            self.hook(path)
        if self.down:
            raise OSError("down")
        number = int(path.split("/issues/")[1].split("/")[0].split("?")[0])
        if "/comments?" in path:
            return [dict(c) for c in self.comments[number]]
        return dict(self.issues[number])

    # intake
    def get_issue(self, n):
        return dict(self.issues[n])

    def get_comment(self, cid):
        return next(dict(c) for rows in self.comments.values() for c in rows if c["id"] == cid)

    def list_comments(self, n):
        return [dict(c) for c in self.comments[n]]

    def post_comment(self, n, body):
        return self.add(n, body, login=events.BOT_LOGIN, kind="Bot", app={"slug": "github-actions"})

    def command(self, text, number=ISSUE, login="caseystubbs", comment=None):
        c = comment or self.add(number, text, login=login)
        event = {"action": "created", "comment": c, "issue": self.issues[number],
                 "repository": {"full_name": REPO, "owner": {"login": "caseystubbs"}}}
        return intake.process(event, POL, REPO, self, datetime.fromtimestamp(T0, timezone.utc))


class Calls(list):
    def port(self, name):
        calls = self

        class Port:
            def __getattr__(_, op):
                return lambda *a, **k: calls.append(f"{name}.{op}")

            def __call__(_, *a, **k):
                calls.append(name)
        return Port()


class Worker:
    """The fake provider. Nothing here may ever be called."""

    def __init__(self, calls):
        self.calls = calls

    def start(self, job_id, job):
        self.calls.append("worker.start")

    def revise(self, sid, findings):
        self.calls.append("worker.revise")

    def interrupt(self, sid):
        self.calls.append("worker.interrupt")

    def cumulative_cents(self, sid):
        self.calls.append("worker.cumulative_cents")


class Time:
    def __init__(self):
        self.t = T0

    def now(self):
        return self.t


class Fixture(unittest.TestCase):
    def setUp(self):
        self.job, errors = contract.validate(helpers.brief(**FIXTURE), POL)
        self.assertEqual(errors, [])

    def candidate(self, patch, files=("fixture/README.md",)):
        data = patch.encode()
        return {"session_id": "s", "base_sha": self.job.base_sha, "patch": data, "files": list(files), "additions": 1,
                "deletions": 0, "patch_sha256": hashlib.sha256(data).hexdigest(), "evidence": {},
                "claimed_test": {"command": "python -m unittest discover -s fixture"}}

    def test_the_expected_artifact_is_deterministic_and_passes_the_real_candidate_check(self):
        review._valid_candidate(self.job, POL, self.candidate(PATCH))
        self.assertEqual(hashlib.sha256(PATCH.encode()).hexdigest(), PATCH_SHA256)

    def test_any_other_path_is_refused_by_the_real_candidate_check(self):
        for other in ("fixture/other.md", "acc/pilot.py", "README.md", ".github/workflows/x.yml"):
            with self.assertRaises(AdapterDenied) as cm:
                review._valid_candidate(self.job, POL, self.candidate(PATCH.replace("fixture/README.md", other), (other,)))
            self.assertEqual(cm.exception.code, "PATH_NOT_ALLOWED", other)

    def test_a_brief_reaching_outside_the_scope_is_refused(self):
        for bad in (["acc/pilot.py"], ["**"], [".github/**"]):
            job, errors = contract.validate(helpers.brief(**{**FIXTURE, "allowed_paths": bad}), POL)
            self.assertTrue(job is None and errors, bad)


class Path_:
    """The whole path. Subclasses provide `open()`: a (store, halt) on durable state that survives a reopen."""

    def setUp(self):
        pm._HELD, pm._IN_FLIGHT, pm._BOUNDARY = False, False, None      # what a new interpreter starts with
        self.brief = helpers.brief(**FIXTURE)
        self.job, _ = contract.validate(self.brief, POL)
        self.gh, self.clock, self.calls = GitHub(self.brief), Time(), Calls()

    def assign(self):
        out = self.gh.command(f"ACC START {JOB} {self.job.sha256()}")
        self.assertEqual(out.event["type"], "ASSIGNED")
        return out

    def process(self, s=None):
        """A new coordinator process: new in-memory stop state, new nonce, same durable store."""
        pm._HELD, pm._IN_FLIGHT, pm._BOUNDARY = False, False, None
        if s is None:
            s, self.halted = self.open()
        self.s = s
        calls = self.calls
        self.r = pilot.PilotRunner(
            s, self.ledger(s), self.clock, POL, job=self.job, issue=ISSUE, read=self.gh, repo=REPO, control_issue=CONTROL,
            dev=Worker(calls), permit_clock=self.clock.now, permit_monotonic=self.clock.now, owner="coordinator",
            api=calls.port("api"), sandbox=calls.port("sandbox"), reviewer=calls.port("reviewer"), remote=calls.port("remote"),
            checks=calls.port("checks"), gate_app=config.WORKER_APP_ID, poster=calls.port("poster"))
        return self.r

    def grant(self, line=None, **kw):
        return self.gh.add(ISSUE, line or self.r.request_line(600), **kw)

    def dispatch(self, issues=(ISSUE,)):
        return dispatch.dispatch(self.r, dispatch.queued(self.gh, POL, REPO, issues))

    def nothing_happened(self, attempts=True):
        self.assertEqual(self.calls, [])                                # worker, reviewer, sandbox, poster, remote, checks, api
        self.assertEqual(self.s.spend()["total_cents"], 0 if attempts else self.r.max_cents)

    def ends(self, code, state="PAUSED"):
        self.assertEqual(self.dispatch(), [(JOB, state, code)])
        job = self.s.job(JOB)
        self.assertEqual((job["state"], job["halt"], job["report"]["delivery"]), (state, None, "DISABLED"))
        self.nothing_happened()
        for kind, key in (("develop", "1"), ("settle", "0")):
            a = self.s.get_attempt(JOB, kind, key)
            self.assertEqual((a["state"], a["counted"], a["result"]), ("DONE", 0, {"not_started": True}), kind)

    # -- the permit is consulted, and even a valid one reaches nothing ------------------------------------------------

    def test_a_valid_permit_still_ends_live_disabled(self):
        self.assign()
        self.process()
        self.assertEqual(self.r.max_cents, 80)
        line = self.r.request_line(600)
        self.grant(line)
        self.ends("LIVE_DISABLED")
        self.assertNotEqual(self.r.request_line(600), line)            # spent although the gate denied

    def test_a_missing_or_invalid_permit_denies(self):
        def edit(line):
            return line.replace(" 1 80 600", " 1 79 600")
        cases = {
            "PERMIT_ABSENT": lambda: None,
            "PERMIT_ABSENT ": lambda: self.grant(login="someone-else"),
            "PERMIT_INVALID": lambda: self.grant(app={"slug": "an-app"}),
            "PERMIT_INVALID ": lambda: self.grant(edited=T0 + 1),
            "PERMIT_INVALID  ": lambda: self.grant(self.r.request_line(600).replace(self.job.sha256(), "0" * 64)),
            "COST_OVER_PERMIT": lambda: self.grant(edit(self.r.request_line(600))),
            "PERMIT_EXPIRED": lambda: self.grant(at=T0 - 601),
            "PERMIT_AMBIGUOUS": lambda: (self.grant(), self.grant()),
            "OWNER_HOLD": lambda: (self.grant(), self.gh.add(CONTROL, "HOLD-V1")),
            "GLOBAL_STOP": lambda: (self.grant(), self.gh.issues[CONTROL].update(state="closed")),
            "STOP_STATE_UNKNOWN": lambda: (self.grant(), setattr(self.gh, "hook", self.break_control)),
        }
        for name, arrange in cases.items():
            with self.subTest(name):
                self.doCleanups()
                self.setUp()
                self.assign()
                self.process()
                arrange()
                self.ends(name.strip())

    def break_control(self, path):
        if f"/issues/{CONTROL}" in path:
            raise OSError("unreadable")

    # -- intake rejection, retry and replay ----------------------------------------------------------------------------

    def test_rejected_commands_queue_nothing(self):
        self.assertEqual(self.gh.command(f"ACC START {JOB} {'0' * 64}").event["data"]["reason"], "BRIEF_HASH_MISMATCH")
        self.assertEqual(self.gh.command(f"ACC START {JOB} {self.job.sha256()}", login="someone-else").reason, "NOT_OWNER")
        self.process()
        self.assertEqual(self.dispatch(), [])
        self.assertIsNone(self.s.job(JOB))
        self.assertEqual(self.calls, [])

    def test_the_job_id_is_the_issue_and_redelivery_or_retry_never_runs_it_again(self):
        out = self.assign()
        self.assertEqual((out.event["job_id"], out.event["data"]["idem_key"]), (JOB, intake.idem_key(REPO, ISSUE, self.job.sha256())))
        command = self.gh.comments[ISSUE][0]
        self.assertEqual(self.gh.command(command["body"], comment=command).reason, "ALREADY_HANDLED")
        self.assertEqual(self.gh.command(command["body"]).event["data"]["reason"], "DUPLICATE_START")
        self.process()
        self.grant()
        self.ends("LIVE_DISABLED")
        first = self.s.spend()
        self.grant()                                                    # a fresh permit does not revive a finished job
        self.assertEqual(self.dispatch(), [])
        key = intake.idem_key(REPO, ISSUE, self.job.sha256())
        self.assertEqual(self.r.start(self.job, JOB, key), {"outcome": "DENIED", "code": "DUPLICATE_START"})
        self.s.close()
        self.process()                                                  # restart
        self.assertEqual((self.halted, self.dispatch()), (None, []))
        self.assertEqual((self.s.spend(), self.calls), (first, []))

    def test_another_job_or_a_changed_contract_is_refused_before_any_claim(self):
        self.process()
        other, _ = contract.validate(helpers.brief(), POL)
        for job, job_id in ((self.job, "job-9"), (other, JOB)):
            for call in (lambda: self.r.start(job, job_id, "k"), lambda: self.r.resume(job, job_id)):
                self.assertEqual(call(), {"outcome": "DENIED", "code": "PERMIT_OTHER_JOB"})
            self.assertIsNone(self.s.job(job_id))
        self.assertEqual((self.gh.reads, self.calls), (0, []))

    def test_one_process_has_one_pilot_boundary(self):
        self.process()
        args = dict(job=self.job, issue=9, read=self.gh, repo=REPO, control_issue=CONTROL, dev=Worker(self.calls),
                    permit_clock=self.clock.now, permit_monotonic=self.clock.now, owner="x", api=None, sandbox=None,
                    reviewer=self.calls.port("reviewer"), remote=None, checks=None, gate_app=config.WORKER_APP_ID, poster=None)
        with self.assertRaises(AdapterDenied) as cm:
            pilot.PilotRunner(self.s, self.ledger(self.s), self.clock, POL, **args)
        self.assertEqual(cm.exception.code, "ONE_JOB_PER_PROCESS")

    # -- cancel, stop, crash -------------------------------------------------------------------------------------------

    def test_a_cancelled_job_is_never_claimed_and_no_permit_is_read(self):
        self.assign()
        self.process()
        self.grant()
        jobs = dispatch.queued(self.gh, POL, REPO, (ISSUE,))
        self.r.cancel(JOB)
        reads = self.gh.reads
        self.assertEqual(dispatch.dispatch(self.r, jobs), [(JOB, "DENIED", "JOB_CANCELLED")])
        self.assertEqual((self.gh.reads, self.r.health()), (reads, "NOT_CLAIMED"))
        self.assertIsNone(self.s.job(JOB))
        self.nothing_happened()

    def test_a_cancel_during_admission_reaches_nothing_and_health_reports_it(self):
        self.assign()
        self.process()
        self.grant()
        seen = []

        def cancel(path):
            if f"/issues/{CONTROL}" in path and not seen:
                seen.append(self.r.health())
                self.r.cancel(JOB)
                seen.append(self.r.health())
        jobs = dispatch.queued(self.gh, POL, REPO, (ISSUE,))
        self.gh.hook = cancel
        # the denying gate answers before the send-time health check can: the recorded outcome is the gate's
        self.assertEqual(dispatch.dispatch(self.r, jobs), [(JOB, "PAUSED", "LIVE_DISABLED")])
        self.assertEqual(seen, [None, "JOB_CANCELLED"])
        self.assertTrue(self.s.is_cancelled(JOB))
        self.nothing_happened()

    def test_a_death_after_the_reservation_is_never_replayed(self):
        self.assign()
        self.process()
        self.grant()

        def die(path):
            if f"/issues/{CONTROL}" in path:
                raise Crash()
        jobs = dispatch.queued(self.gh, POL, REPO, (ISSUE,))
        self.gh.hook = die
        with self.assertRaises(Crash):
            dispatch.dispatch(self.r, jobs)
        self.gh.hook = None
        self.assertEqual(self.s.get_attempt(JOB, "develop", "1")["state"], "STARTED")
        self.s.close()
        self.clock.t += 3600
        self.process()
        self.grant()                                                    # even a fresh permit cannot replay it
        self.after_death()
        self.nothing_happened(attempts=False)                           # the reservation stays counted


class OnSqlite(Path_, unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.db = os.path.join(d, "s")
        super().setUp()

    def open(self):
        s = store.Store(self.db, coordinator.LIMITS)
        self.addCleanup(s.close)
        return s, None

    def ledger(self, s):
        return store.DurableLedger(s)

    def after_death(self):
        out = self.dispatch()
        self.assertEqual([(j, o) for j, o, _ in out], [(JOB, "NEEDS_HUMAN")])
        self.assertEqual(out[0][2], "AMBIGUOUS_ATTEMPT")


@unittest.skipUnless(REAL and pl.shared(), "UNRUN: needs ACC_PG_DRIVER=psycopg and a local PostgreSQL")
class OnCoordinatorPostgres(Path_, unittest.TestCase):
    """The deployed store: restricted runtime role, witnessed ledger, volume anchor."""
    N = 0

    def setUp(self):
        import psycopg
        self.pg, self.sock = psycopg, pl.shared()
        OnCoordinatorPostgres.N += 1
        self.db = "pilot%d_%d" % (os.getpid(), OnCoordinatorPostgres.N)
        self.sql("drop role if exists acc_runtime", db="postgres")
        self.sql("create database " + self.db, db="postgres")
        self.addCleanup(self.sql, "drop database if exists %s with (force)" % self.db, db="postgres")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.anchor = os.path.join(d, "anchor")
        self.digest = coordinator.init(None, "not-a-real-password", self.anchor, connect=self.connect("postgres"))
        super().setUp()

    def connect(self, user, db=None):
        return lambda: self.pg.connect(host=self.sock, user=user, dbname=db or self.db, autocommit=True)

    def sql(self, text, db=None):
        with self.connect("postgres", db)() as c:
            c.execute(text)

    def open(self):
        s, halt = coordinator.open_store(self.connect("acc_runtime"), self.anchor, self.digest)
        self.addCleanup(s.close)
        return s, halt

    def ledger(self, s):
        return coordinator.pgwitness.WitnessedLedger(s)

    def after_death(self):
        self.assertEqual(self.halted, "UNRESOLVED_AT_RESTART")
        self.assertEqual(self.dispatch(), [(JOB, "DENIED", "UNRESOLVED_AT_RESTART")])

    def test_a_restored_database_admits_nothing(self):
        self.assign()
        snap = self.db + "_snap"
        self.sql("create database %s template %s" % (snap, self.db), db="postgres")
        self.addCleanup(self.sql, "drop database if exists %s with (force)" % snap, db="postgres")
        self.process()
        line = self.r.request_line(600)
        self.grant(line)
        self.ends("LIVE_DISABLED")
        self.s.close()
        self.sql("drop database %s with (force)" % self.db, db="postgres")
        self.sql("create database %s template %s" % (self.db, snap), db="postgres")
        self.process()
        self.assertEqual(self.halted, "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")
        self.assertNotEqual(self.r.request_line(600), line)
        self.assertEqual(self.dispatch(), [(JOB, "DENIED", "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")])
        self.assertIsNone(self.s.job(JOB))
        self.assertEqual(self.calls, [])


class Unwired(unittest.TestCase):
    def test_nothing_in_production_imports_the_pilot_or_the_permit_and_its_gate_is_the_denying_one(self):
        users = set()
        for folder in ("acc", "deploy", "integration", "witness", "witnesslink", "signing", "spike"):
            for path in (ROOT / folder).rglob("*.py"):
                for node in ast.walk(ast.parse(path.read_text())):
                    names = [a.name for a in node.names] if isinstance(node, (ast.Import, ast.ImportFrom)) else []
                    names.append(getattr(node, "module", None) or "")
                    if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
                            n.split(".")[-1] in ("pilot", "permit") for n in names):
                        users.add(path.relative_to(ROOT).as_posix())
        self.assertEqual(users, {"acc/pilot.py"})
        self.assertIs(type(activation.new_gate()), activation.EffectGate)
        source = (ROOT / "acc" / "pilot.py").read_text()
        for banned in ("TestEffectGate", "effect_harness", "EffectGate(", "os.environ", "http"):
            self.assertNotIn(banned, source)


if __name__ == "__main__":
    unittest.main()
