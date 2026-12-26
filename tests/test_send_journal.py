"""The outbound write journal in the job store: every provider mutation has a durable intent before it and at most one
receipt after it, once per job and step. Runs on SQLite, PostgreSQL and the coordinator's witnessed store. Fake provider
and fake GitHub only. `python -m tests.test_send_journal SOCKDIR DB JOBS GATEFILE` is one process of the contention test."""
import contextlib
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from acc import devtransport as dt, pgstore, pgwitness, runner, store
from acc.agent import AdapterDenied
from tests import effect_harness as eh
from tests import pg_local as pl
from tests import test_devtransport as td
from tests.helpers import POL
from tests.test_broker import FakeChecks, FakeRemote
from tests.test_runner import APP, JOB, LIMITS, Clock, Poster, SeqReviewer, TreeSandbox
from witness import protocol as wp

ROOT = Path(__file__).resolve().parent.parent
H = "a" * 64
NOW = 1000
STEPS = ["source", "environment", "agent", "session", "message"]
SENDS = "select akey, state, result from attempts where job_id='%s' and kind='send' order by akey"
SID = "sesn_1"
STOP = {"events": [{"type": "user.interrupt"}]}
SCOPE = {"contract": H, "workspace": "wrkspc_" + "A" * 20, "manifest": H}
PATHS = {"source": "/v1/files", "environment": "/v1/environments", "agent": "/v1/agents", "session": "/v1/sessions"}


def intent(step="source", n=1):
    """A well-formed intent body; `n` makes two different ones."""
    return {"scope": SCOPE, "value": True,
            "request": {"method": "POST", "path": PATHS.get(step, f"/v1/sessions/{SID}/events"), "body_sha256": H, "bytes": n}}


def answer(step="source", ident="x_1"):
    value = ident
    if step == "source":
        value = {"receipt": {"base_sha": "b" * 40, "archive_sha256": H, "file_id": ident, "probe_path": "a", "probe_sha256": H,
                             "files": 1}, "bytes": 1}
    return {"scope": SCOPE, "value": value}


def record(holder="a", receipt=None, step="source", n=1):
    out = {"intent": intent(step, n), "holder": holder}
    return json.dumps({**out, **({"receipt": receipt} if receipt else {})}, sort_keys=True)


class Fixed:
    def __init__(self, t=NOW):
        self.t = t

    def now(self):
        return self.t


class Cases:
    """`open_store()` opens the same durable state again; `sql()` reads or edits it behind the store's back."""

    def fresh(self, budget=150):
        s = self.open_store()
        self.addCleanup(s.close)
        return s, s.claim(JOB, "k-1", "a", NOW, contract_sha256=H, timeout_seconds=6000, budget_cents=budget)

    def denied(self, code, fn, *args):
        with self.assertRaises(AdapterDenied) as c:
            fn(*args)
        self.assertEqual(c.exception.code, code)

    def rows(self):
        return self.sql(SENDS % JOB)

    def put(self, s, lease, step="source", n=1):
        s.send_intent(lease, Fixed(), step, intent(step, n))

    def got(self, s, lease, step="source", ident="x_1"):
        s.send_receipt(lease, Fixed(), step, answer(step, ident))

    def latched_code(self, s):
        return s.integrity_halt() if isinstance(s, pgwitness.WitnessedPgStore) else s.job(JOB)["halt"]

    def test_an_intent_is_recorded_once_and_takes_one_receipt(self):
        s, lease = self.fresh()
        self.put(s, lease)
        self.assertEqual(s.send_record(JOB, "source"), (intent(), None))
        for n in (1, 2):
            self.denied("ALREADY_RECORDED", self.put, s, lease, "source", n)
        self.got(s, lease)
        self.denied("ATTEMPT_NOT_OPEN", self.got, s, lease, "source", "x_2")
        self.assertEqual(s.send_record(JOB, "source"), (intent(), answer()))
        self.assertIsNone(s.send_record(JOB, "environment"))
        self.assertEqual(s.spend(JOB)["total_cents"], 0)                               # records reserve and free nothing
        self.denied("JOURNAL_MISMATCH", self.got, s, lease, "environment")             # never intended

    def test_a_receipt_needs_the_epoch_that_wrote_the_intent(self):
        s, lease = self.fresh()
        self.put(s, lease)
        self.sql(f"update attempts set epoch=9 where job_id='{JOB}' and kind='send'")
        self.denied("ATTEMPT_NOT_OPEN", self.got, s, lease)

    def test_a_bad_record_found_on_a_read_stops_later_writes(self):
        s, lease = self.fresh()
        self.put(s, lease)
        self.sql(f"update attempts set result='[1]' where job_id='{JOB}' and kind='send'")
        self.denied("JOURNAL_MISMATCH", s.send_record, JOB, "source")
        self.assertEqual(self.latched_code(s), "JOURNAL_MISMATCH")                    # the read itself latched
        self.sql(f"delete from attempts where job_id='{JOB}' and kind='send'")       # putting it "right" changes nothing
        self.denied("JOURNAL_MISMATCH", self.put, s, lease, "environment")

    def chain(self, s, lease):
        """Source and environment answered, agent open: the shortest run with predecessors."""
        for step in ("source", "environment"):
            self.put(s, lease, step)
            self.got(s, lease, step)
        self.put(s, lease, "agent")

    def test_every_field_is_typed_and_the_rows_must_agree(self):
        def at(*keys, value):
            def change(row):
                for k in keys[:-1]:
                    row = row[k]
                row[keys[-1]] = value
            return change
        r = ("receipt", "value")
        changes = [("environment", at(*r, value=v)) for v in (42, True, None, "", ["e"], {"id": "e"}, "a b")]
        changes += [("source", at(*r, value=v)) for v in (42, {"receipt": 42, "bytes": 1})]
        changes += [("source", at(*r, "bytes", value=v)) for v in (True, "1", 1.0)]
        changes += [("source", at(*r, "receipt", k, value=v)) for k, v in
                    (("base_sha", 42), ("archive_sha256", "x"), ("file_id", 7), ("probe_path", []), ("files", True))]
        changes += [("environment", at(*k, value=v)) for k, v in
                    ((("receipt",), 42), (("receipt", "scope"), {}), (("receipt", "extra"), 1), (("holder",), 5),
                     (("intent",), 42), (("intent", "value"), 1), (("intent", "scope", "manifest"), 42),
                     (("intent", "request", "bytes"), True), (("intent", "request", "path"), "/v1/agents"),
                     (("intent", "request", "method"), "PUT"), (("extra",), 1))]
        changes += [("source", lambda row: (row["intent"]["scope"].update(manifest="b" * 64),     # well formed, but
                                            row["receipt"]["scope"].update(manifest="b" * 64)))]  # another approval
        changes += [("environment", None)]                                            # the answered step before is gone
        for n, (step, change) in enumerate(changes):
            for how in ("read", "admission"):
                self.reset()
                s, lease = self.fresh()
                self.chain(s, lease)
                where = f"where job_id='{JOB}' and kind='send' and akey='{step}'"
                if change is None:
                    self.sql(f"delete from attempts {where}")
                else:
                    row = json.loads(self.sql(f"select result from attempts {where}"))
                    change(row)
                    self.sql(f"update attempts set result='{json.dumps(row, sort_keys=True)}' {where}")
                call = (s.send_record, JOB, "agent") if how == "read" else \
                    (s.admit, lease, Fixed(), [], (), ("agent", intent("agent")))
                self.denied("JOURNAL_MISMATCH", *call)
                self.assertEqual(self.latched_code(s), "JOURNAL_MISMATCH", (n, step, how))
                s.close()

    def test_every_record_names_the_one_session(self):
        def verified(row):
            row["local"]["value"] = "sesn_2"

        def events(row):
            row["intent"]["request"]["path"] = "/v1/sessions/sesn_2/events"
        for step, change in (("verified", verified), ("message", events), ("interrupt", events)):
            self.reset()
            s, lease = self.fresh()
            for done in STEPS[:4]:
                self.put(s, lease, done)
                self.got(s, lease, done, SID)
            s.send_note(lease, Fixed(), "verified", {"scope": SCOPE, "value": SID})
            self.put(s, lease, "message")
            self.put(s, lease, "interrupt")
            where = f"where job_id='{JOB}' and kind='send' and akey='{step}'"
            row = json.loads(self.sql(f"select result from attempts {where}"))
            change(row)
            self.sql(f"update attempts set result='{json.dumps(row, sort_keys=True)}' {where}")
            self.denied("JOURNAL_MISMATCH", s.send_record, JOB, "source")
            s.close()

    def test_an_untyped_or_out_of_order_record_is_never_written(self):
        for step, body in (("source", {"request": 1}), ("environment", intent("environment")), ("other", intent())):
            self.reset()
            s, lease = self.fresh()
            self.denied("JOURNAL_MISMATCH", s.send_intent, lease, Fixed(), step, body)
            self.assertEqual(self.rows(), "", step)
        self.reset()
        s, lease = self.fresh()
        self.chain(s, lease)
        self.denied("JOURNAL_MISMATCH", s.send_receipt, lease, Fixed(), "agent", {"scope": SCOPE, "value": 42})
        self.assertNotIn('"value": 42', self.rows())

    def test_only_a_named_local_fact_stands_without_a_request(self):
        s, lease = self.fresh()
        self.denied("BAD_ATTEMPT", s.send_note, lease, Fixed(), "agent", {})
        self.denied("BAD_ATTEMPT", s.send_intent, lease, Fixed(), "verified", {})
        for step in STEPS[:4]:
            self.put(s, lease, step)
            self.got(s, lease, step, SID)
        fact = {"scope": SCOPE, "value": SID}
        s.send_note(lease, Fixed(), "verified", fact)
        self.assertEqual(s.send_record(JOB, "verified"), (None, fact))
        self.denied("ALREADY_RECORDED", s.send_note, lease, Fixed(), "verified", fact)
        self.denied("ATTEMPT_NOT_OPEN", s.send_receipt, lease, Fixed(), "verified", fact)
        self.assertEqual(s.send_identity(JOB), [(SCOPE, SID), (SCOPE, SID)])

    def test_an_answer_must_match_the_intent_that_was_sent(self):
        s, lease = self.fresh()
        self.put(s, lease)
        self.denied("JOURNAL_MISMATCH", s.send_receipt, lease, Fixed(), "source", answer(), intent(n=2))

    def test_an_answer_from_anyone_but_the_holder_that_wrote_the_intent_is_refused(self):
        s, lease = self.fresh()
        self.put(s, lease)
        self.sql(f"update attempts set result='{record('q')}' where job_id='{JOB}' and kind='send'")
        code = "JOURNAL_MISMATCH" if isinstance(s, pgwitness.WitnessedPgStore) else "ATTEMPT_NOT_OPEN"
        self.denied(code, self.got, s, lease)

    def test_admission_needs_the_exact_open_intent(self):
        s, lease = self.fresh()
        self.put(s, lease)
        s.admit(lease, Fixed(), [], send=("source", intent()))
        for send in (("source", intent(n=2)), ("environment", intent("environment"))):
            self.reset()
            s, lease = self.fresh()
            self.put(s, lease)
            self.denied("JOURNAL_MISMATCH", s.admit, lease, Fixed(), [], (), send)

    def test_a_cancel_expiry_or_stale_holder_records_nothing(self):
        for name, code in (("cancel", "JOB_CANCELLED"), ("expiry", "LEASE_EXPIRED"), ("owner", "LEASE_LOST")):
            self.reset()
            s, lease = self.fresh()
            clock = Fixed()
            if name == "cancel":
                s.cancel(JOB)
            elif name == "expiry":
                clock.t += store.LEASE_SECONDS + 1
            else:
                lease = store.Lease(JOB, "b", 1)
            self.denied(code, s.send_intent, lease, clock, "source", intent())
            self.assertEqual(self.rows(), "", name)

    def test_after_a_takeover_nothing_is_sent_again_and_the_unknown_stays_unknown(self):
        s, lease = self.fresh()
        self.put(s, lease)
        later = Fixed(NOW + store.LEASE_SECONDS + 1)
        new = s.acquire(JOB, "b", later.t, H)
        self.assertEqual(new.epoch, 2)
        self.denied("ALREADY_RECORDED", s.send_intent, new, later, "source", intent())
        self.denied("ATTEMPT_NOT_OPEN", s.send_receipt, new, later, "source", answer())     # not the new holder's to claim
        self.denied("LEASE_LOST", s.send_receipt, lease, later, "source", answer())
        self.assertEqual(s.send_record(JOB, "source"), (intent(), None))


class Sqlite(Cases, unittest.TestCase):
    def setUp(self):
        self.reset()

    def reset(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(d.name, "acc.db")

    def open_store(self):
        return store.Store(self.path, LIMITS)

    def ledger(self, s):
        return store.DurableLedger(s)

    def sql(self, text):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            return "\n".join("|".join("" if v is None else str(v) for v in row) for row in db.execute(text).fetchall())
        finally:
            db.close()


class Postgres(Cases, unittest.TestCase):
    n = 0

    def setUp(self):
        if not pl.shared():
            self.skipTest("local PostgreSQL unavailable: UNRUN")
        self.reset()

    def database(self, template=None):
        Postgres.n += 1
        name = f"sj{os.getpid()}_{Postgres.n}"
        self.admin(f"create database {name}" + (f" template {template}" if template else "") + ";")
        return name

    def admin(self, text):
        c = pl.Connection(pl.shared())
        try:
            c.run(text, expect_rows=False)
        finally:
            c.close()

    def reset(self):
        self.db = self.database()

    def connect(self):
        return pl.Connection(pl.shared(), self.db)

    def open_store(self):
        return pgstore.PgStore(self.connect, LIMITS)

    def ledger(self, s):
        return store.DurableLedger(s)

    def sql(self, text):
        c = self.connect()
        try:
            return c.run(text.rstrip(";") + ";")
        finally:
            c.close()

    def contend(self, witness):
        s, lease = self.fresh()
        s.close()
        gate = os.path.join(tempfile.mkdtemp(), "go")
        env = dict(os.environ, ACC_TEST_WITNESS=witness)
        ready = [gate + f".ready{i}" for i in range(4)]
        ps = [subprocess.Popen([sys.executable, "-B", "-m", "tests.test_send_journal", pl.shared(), self.db, r, gate], cwd=ROOT,
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for r in ready]
        until = time.time() + 60
        while not all(os.path.exists(r) for r in ready):
            self.assertLess(time.time(), until, "a worker never became ready")
            time.sleep(0.01)
        Path(gate).touch()
        outs = []
        for p in ps:
            out, err = p.communicate(timeout=60)
            self.assertEqual(p.returncode, 0, err)
            outs.append(out.strip().splitlines()[-1])
        return outs

    def test_processes_contending_for_one_step_record_it_once(self):
        outs = self.contend("")
        self.assertEqual(sorted(outs), ["ALREADY_RECORDED"] * 3 + ["OK"])


class Witnessed(Postgres):
    def reset(self):
        super().reset()
        d = tempfile.mkdtemp()
        self.wpath = os.path.join(d, "witness")

    def open_store(self, db=None, witness=None):
        name = db or self.db
        s = pgwitness.WitnessedPgStore(lambda: pl.Connection(pl.shared(), name), LIMITS,
                                       wp.LocalWitness(witness or self.wpath))
        self.halted_at_start = s.start(provenance_attested=True)
        return s

    def ledger(self, s):
        return pgwitness.WitnessedLedger(s)

    def test_processes_contending_for_one_step_record_it_once(self):
        outs = self.contend(self.wpath)
        self.assertEqual(outs.count("OK"), 1, outs)
        self.assertTrue(set(outs) <= {"OK", "ALREADY_RECORDED", "WITNESS_BUSY"}, outs)

    def test_a_partly_restored_or_edited_record_is_refused_both_ways(self):
        where = f"where job_id='{JOB}' and kind='send' and akey='source'"
        done = lambda **k: record(receipt=answer(ident=k.get("ident", "x_1")), n=k.get("n", 1))         # noqa: E731
        changes = {                                                 # every one well formed: only the chain can tell
            "row removed": f"delete from attempts {where}",
            "receipt taken back": f"update attempts set state='STARTED', result='{record()}' {where}",
            "receipt edited": f"update attempts set result='{done(ident='x_2')}' {where}",
            "intent edited": f"update attempts set result='{done(n=2)}' {where}",
        }
        for name, change in changes.items():
            self.reset()
            s, lease = self.fresh()
            self.put(s, lease)
            self.got(s, lease)
            self.sql(change)
            self.denied("JOURNAL_MISMATCH", s.send_record, JOB, "source")
            self.denied("JOURNAL_MISMATCH", self.put, s, lease)
            self.denied("JOURNAL_MISMATCH", self.put, s, lease, "environment")

    def test_a_witness_fault_at_the_intent_refuses_the_send_and_halts(self):
        s, lease = self.fresh()
        real, s._w.append = s._w.append, lambda *a: (_ for _ in ()).throw(wp.WitnessUnavailable())
        self.denied("WITNESS_UNAVAILABLE", self.put, s, lease)
        s._w.append = real
        self.denied("WITNESS_UNAVAILABLE", self.put, s, lease, "environment")
        self.assertEqual(s.integrity_halt(), "WITNESS_UNAVAILABLE")

    def test_a_witness_fault_at_the_receipt_leaves_the_send_unusable(self):
        s, lease = self.fresh()
        self.put(s, lease)
        s._w.append = lambda *a: (_ for _ in ()).throw(wp.WitnessUnavailable())
        self.denied("WITNESS_UNAVAILABLE", self.got, s, lease)
        self.denied("WITNESS_UNAVAILABLE", self.put, s, lease, "environment")

    def test_an_intent_the_chain_does_not_call_witnessed_admits_nothing(self):
        s, lease = self.fresh()
        self.put(s, lease)
        self.sql("update wlog set state='AMBIGUOUS' where kind='intent'")
        self.denied("JOURNAL_MISMATCH", s.admit, lease, Fixed(), [], (), ("source", intent()))
        self.assertEqual(s.integrity_halt(), "JOURNAL_MISMATCH")

    def test_a_stop_is_told_only_what_the_chain_holds(self):
        s, lease = self.fresh()
        for step in STEPS[:4]:
            self.put(s, lease, step)
            self.got(s, lease, step, SID)
        self.assertEqual(s.send_identity(JOB), [(SCOPE, SID)])
        other = json.loads(self.sql("select result from attempts where kind='send' and akey='session'"))
        other["receipt"]["value"] = "sesn_2"
        self.sql(f"update attempts set result='{json.dumps(other, sort_keys=True)}' where kind='send' and akey='session'")
        self.assertEqual(s.send_identity(JOB), [])

    def before_and_after(self):
        """A database copy and a witness copy taken before an intent, then the intent."""
        s, lease = self.fresh()
        s.close()
        snap = self.database(self.db)
        with open(self.wpath, "rb") as f:
            old = f.read()
        s = self.open_store()
        s.send_intent(lease, Fixed(), "source", intent())
        s.close()
        return snap, old, lease

    def test_a_database_restored_alone_is_detected(self):
        snap, _, lease = self.before_and_after()
        r = self.open_store(db=snap)
        self.addCleanup(r.close)
        self.assertEqual(self.halted_at_start, "WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK")
        self.denied("WITNESS_AHEAD_OR_LEDGER_ROLLED_BACK", r.send_intent, lease, Fixed(), "source", intent())

    def test_database_and_witness_restored_together_are_not_detected(self):
        """THE OPEN BLOCKER, pinned so it cannot be mistaken for solved: nothing here is independent of such a restore."""
        snap, old, lease = self.before_and_after()
        with open(self.wpath, "wb") as f:
            f.write(old)
        r = self.open_store(db=snap)
        self.addCleanup(r.close)
        self.assertIsNone(self.halted_at_start)
        r.send_intent(lease, Fixed(), "source", intent())            # the same request could be sent a second time


class Sending(td.World):
    """The whole developer connection over the store journal."""

    def job(self, epoch=1, gate=eh.permitting, clock=None):
        self.backend = b = self.backend_class()
        b.addCleanup, b.skipTest = self.addCleanup, self.skipTest
        b.setUp()
        s = b.open_store()
        self.addCleanup(s.close)
        holder, clock = [], clock or Clock()
        journal = dt.StoreJournal(s, clock, lambda: holder[0]._lease if holder else None)
        self.github.approve(td.manifest(self.github, epoch=epoch))
        a = self.adapter(journal=journal, may_send=lambda send=None: holder[0].may_send(send))
        with gate():
            holder.append(runner.Runner(s, b.ledger(s), clock, POL, owner="p", dev=a, api=a, sandbox=TreeSandbox(),
                                        reviewer=SeqReviewer("APPROVE"), remote=FakeRemote(), checks=FakeChecks(APP),
                                        gate_app=APP, poster=Poster()))
        return holder[0], s, a

    backend_class = Sqlite

    def watch(self):
        """What is durably recorded at the moment each mutation reaches the provider."""
        seen, real = [], self.server.reply

        def reply(method, path, query, body):
            if method == "POST":
                rows = [r.split("|", 2) for r in self.backend.sql(SENDS % JOB).splitlines()]
                seen.append((path, {r[0]: json.loads(r[2]) for r in rows if r[1] == "STARTED"}, body))
            return real(method, path, query, body)
        self.server.reply = reply
        return seen

    def test_every_mutation_is_preceded_by_its_exact_durable_intent(self):
        r, s, a = self.job()
        seen = self.watch()
        got = r.start(td.JC, JOB, "k-1")
        self.assertEqual(got["outcome"], "DONE", got)
        self.assertEqual(len(seen), 5)
        for step, (path, open_, body) in zip(STEPS, seen):
            request = open_[step]["intent"]["request"]
            self.assertEqual((request["method"], request["path"], request["bytes"]), ("POST", path, len(body)))
            self.assertEqual(request["body_sha256"], hashlib.sha256(body).hexdigest())
        for step in STEPS:
            self.assertIsNotNone(s.send_record(JOB, step)[1], step)
        self.assertIsNotNone(s.send_record(JOB, "verified")[1])
        self.server.log.clear()                                      # a second process over the same records repeats nothing
        again = self.adapter(journal=dt.StoreJournal(s, Clock(), lambda: None))
        src = again.prepare_source(JOB, td.JC)
        self.assertEqual(self.server.log, [])
        self.denied("ALREADY_STARTED", again.start, JOB, td.JC, source=src)
        again.interrupt(td.SID)                                      # no lease to record it with: the stop is still sent
        self.assertEqual(json.loads(self.server.log[-1][3]), {"events": [{"type": "user.interrupt"}]})

    def test_an_unknown_answer_is_never_sent_again(self):
        for n, path in enumerate(("/v1/files", "/v1/environments", "/v1/agents", "/v1/sessions", f"/v1/sessions/{td.SID}/events")):
            self.server.ran, self.server.log[:], self.server.override = False, [], {("POST", path): lambda h: h.send(500, b"{}")}
            self.github = td.FakeGitHub()
            r, s, a = self.job()
            got = r.start(td.JC, JOB, "k-1")
            self.assertEqual(got["outcome"], "NEEDS_HUMAN", (path, got))
            self.server.override = {}
            self.assertEqual(s.send_record(JOB, STEPS[n])[1], None)
            again = self.adapter(journal=dt.StoreJournal(s, Clock(), lambda: None))
            if n == 0:
                self.denied("UNRESOLVED_SOURCE", again.prepare_source, JOB, td.JC)
            else:
                self.denied("ALREADY_STARTED", again.start, JOB, td.JC, source=again.prepare_source(JOB, td.JC))
            stop = [path] if n == 4 else []                 # only the paid message's unknown answer draws a stop
            self.assertEqual(self.server.posts(path), [path] + stop)

    def test_an_approval_for_another_epoch_reads_and_sends_nothing(self):
        r, s, a = self.job(epoch=2)
        got = r.start(td.JC, JOB, "k-1")
        self.assertEqual(got["code"], "MANIFEST_EPOCH_MISMATCH", got)
        self.assertEqual((self.server.log, self.github.source_reads()), ([], []))

    def test_the_production_gate_records_and_sends_nothing(self):
        r, s, a = self.job(gate=contextlib.nullcontext)
        got = r.start(td.JC, JOB, "k-1")
        self.assertEqual(got["code"], "LIVE_DISABLED", got)
        self.assertEqual((self.server.log, self.github.source_reads(), self.backend.sql(SENDS % JOB)), ([], [], ""))


    def reset(self):
        self.server.log.clear()
        self.server.ran, self.server.override = False, {}
        self.connections, self.wrote, self.while_connecting = 0, {}, (0, None)
        self.github = td.FakeGitHub()

    def write_connections(self):
        """The connection numbers of the five changes, taken from one clean run."""
        self.reset()
        r, _, _ = self.job()
        self.assertEqual(r.start(td.JC, JOB, "k-1")["outcome"], "DONE")
        out = [(n, path) for n, (method, path) in sorted(self.wrote.items()) if method == "POST"]
        self.assertEqual(len(out), 5)
        return out

    def during(self, step, change):
        """Run the job, applying `change` while the connection of that write is open and nothing is written on it."""
        number = self.writes[step][0]
        self.reset()
        r, s, a = self.job()
        self.while_connecting = (number, change)
        got = r.start(td.JC, JOB, "k-1")
        self.assertGreaterEqual(self.connections, number, got)
        self.assertNotEqual(got["outcome"], "DONE", got)
        self.assertEqual(self.server.posts(), [path for _, path in self.writes[:step]], got)     # not it, nor anything after
        return r, s, got

    def test_an_approval_that_changes_while_connecting_stops_that_write_and_all_later_ones(self):
        def check(**over):
            return lambda g: g.checks.__setitem__(0, {**g.checks[0], **over})

        def forged(g):
            kept = next(r["sha"] for r in g.tree if r["path"] == td.MANIFEST_PATH)
            g.blobs[kept] = g.manifest_bytes.replace(b'"epoch": 1', b'"epoch": 2')

        def unreadable(g):
            g.json = lambda path: (_ for _ in ()).throw(OSError("authority gone"))
        changes = {
            "main moved": lambda g: setattr(g, "head", "f" * 40),
            "head tree": lambda g: setattr(g, "head_tree", "e" * 40),
            "check failed": check(conclusion="failure"),
            "another check": lambda g: g.checks.append({**g.checks[0], "id": 9}),
            "checks cut short": lambda g: setattr(g, "check_total", 2),
            "check malformed": lambda g: g.checks.__setitem__(0, {"name": "acc/gate"}),
            "manifest forged": forged,
            "authority gone": unreadable,
        }
        self.writes = self.write_connections()
        for step in range(5):
            for name, change in changes.items():
                _, s, _ = self.during(step, lambda change=change: change(self.github))
                self.assertIsNone(s.send_record(JOB, STEPS[step])[1], (step, name))          # unknown, never answered

    def edit_row(self, step, change):
        where = f"where job_id='{JOB}' and kind='send' and akey='{STEPS[step]}'"
        if change is None:
            return self.backend.sql(f"delete from attempts {where}")
        state, epoch, result = self.backend.sql(f"select state, epoch, result from attempts {where}").split("|", 2)
        row = {"state": state, "epoch": int(epoch), "result": json.loads(result)}
        change(row)
        text = row["result"] if type(row["result"]) is str else json.dumps(row["result"], sort_keys=True)
        self.backend.sql(f"update attempts set state='{row['state']}', epoch={row['epoch']}, result='{text}' {where}")

    def test_an_intent_lost_or_altered_while_connecting_stops_that_write_and_stays_stopped(self):
        def request(key, value):
            return lambda row: row["result"]["intent"]["request"].__setitem__(key, value)
        changes = {
            "deleted": None,
            "method": request("method", "PUT"),
            "path": request("path", "/v1/other"),
            "digest": request("body_sha256", "0" * 64),
            "bytes": request("bytes", 1),
            "scope": lambda row: row["result"]["intent"]["scope"].__setitem__("manifest", "0" * 64),
            "holder": lambda row: row["result"].__setitem__("holder", "q"),
            "epoch": lambda row: row.__setitem__("epoch", 9),
            "closed": lambda row: (row.__setitem__("state", "DONE"), row["result"].__setitem__("receipt", {"value": "x"})),
            "unknown": lambda row: row.__setitem__("state", "AMBIGUOUS"),
            "made local": lambda row: row.__setitem__("result", {"local": {}, "holder": "p"}),
            "malformed": lambda row: row.__setitem__("result", "nonsense"),
        }
        self.writes = self.write_connections()
        for step in range(5):
            for name, change in changes.items():
                r, s, got = self.during(step, lambda change=change: self.edit_row(step, change))
                self.assertEqual(self.latched(s), "JOURNAL_MISMATCH", (step, name, got))
                if step:                                                 # the paid turn stays counted, nothing is freed
                    self.assertEqual(s.spend(JOB)["by_provider"]["anthropic"], 80, (step, name))
                left = self.backend.sql(SENDS % JOB)
                self.assertNotIn('"local": true', left)                  # nothing was made up to fill the gap
                if change is None:
                    self.assertNotIn(STEPS[step] + "|", left, (step, name))

    def test_an_answer_never_creates_the_intent_it_lacks(self):
        def lose(h):
            self.edit_row(2, None)
            h.send(200, json.dumps(self.server.reply("POST", "/v1/agents", "", h.server.log[-1][3])).encode())
        self.reset()
        r, s, a = self.job()
        self.server.override = {("POST", "/v1/agents"): lose}
        got = r.start(td.JC, JOB, "k-1")
        self.assertEqual(got["outcome"], "NEEDS_HUMAN", got)
        self.assertEqual(len(self.server.posts()), 3)
        self.assertNotIn("agent|", self.backend.sql(SENDS % JOB))
        self.assertEqual(self.latched(s), "JOURNAL_MISMATCH")

    def latched(self, s):
        """The sticky stop: the job's own, or on the witnessed store the store-wide one."""
        return s.integrity_halt() if self.backend_class is Witnessed else s.job(JOB)["halt"]

    def test_a_run_with_a_journal_admits_no_write_that_names_no_intent(self):
        self.writes = self.write_connections()
        self.reset()
        r, s, a = self.job()
        asked = []
        self.while_connecting = (self.writes[0][0], lambda: asked.append(r.may_send()))
        self.assertEqual(r.start(td.JC, JOB, "k-1")["outcome"], "DONE")
        self.assertEqual(asked, ["NO_SEND_INTENT"])

    def posted(self):
        return [json.loads(b) for m, p, _, b in self.server.log if m == "POST" and p.endswith("/events")]

    def fresh_adapter(self, s):
        return self.adapter(journal=dt.StoreJournal(s, Clock(), lambda: None))

    def stops(self, who, sid=SID):
        self.server.log.clear()
        who.interrupt(sid)
        return self.posted()

    def finished(self):
        self.reset()
        r, s, a = self.job()
        self.assertEqual(r.start(td.JC, JOB, "k-1")["outcome"], "DONE")
        return r, s, a

    def damage(self, step, text=None):
        where = f"where job_id='{JOB}' and kind='send' and akey='{step}'"
        self.backend.sql(f"delete from attempts {where}" if text is None else f"update attempts set result='{text}' {where}")

    def test_an_earlier_answer_of_the_wrong_type_stops_the_paid_message_and_latches(self):
        """Reproduction 1 of review 6515914767: an earlier step's answered value becomes the number 42."""
        self.writes = self.write_connections()
        for value in (42, None, ["env_1"], {"id": "env_1"}):
            def poison(value=value):
                where = f"where job_id='{JOB}' and kind='send' and akey='environment'"
                row = json.loads(self.backend.sql(f"select result from attempts {where}"))
                row["receipt"]["value"] = value
                self.backend.sql(f"update attempts set result='{json.dumps(row, sort_keys=True)}' {where}")
            r, s, got = self.during(4, poison)
            self.assertEqual(self.latched(s), "JOURNAL_MISMATCH", (value, got))
            self.denied("JOURNAL_MISMATCH", s.send_record, JOB, "environment")
            self.assertEqual(self.posted(), [], value)                    # the message never left, so no stop is due

    def test_no_session_but_the_recorded_one_can_be_stopped(self):
        """Reproduction 2: the verified note is lost and another session carries a copy of this job's description."""
        for lost in (("verified",), ("verified", "session")):
            r, s, a = self.finished()
            for step in lost:
                self.damage(step)
            other = {**self.server.session, "id": "sesn_other", "status": "running"}
            self.server.override = {("GET", "/v1/sessions/sesn_other"): lambda h, o=other: h.send(200, json.dumps(o).encode())}
            for who in (self.fresh_adapter(s), a):
                self.server.log.clear()
                self.denied("FOREIGN_SESSION", who.interrupt, "sesn_other")
                self.assertEqual(self.server.log, [], lost)
            self.assertEqual(self.stops(a), [STOP])                       # the process that made it still knows it
            if self.backend_class is not Witnessed or lost == ("verified",):
                self.assertEqual(self.stops(self.fresh_adapter(s)), [STOP], lost)     # the answered or sent record says which

    def test_records_that_disagree_about_the_session_stop_nothing_from_outside(self):
        r, s, a = self.finished()
        row = json.loads(self.backend.sql(f"select result from attempts where kind='send' and akey='verified'"))
        row["local"]["value"] = "sesn_other"
        self.damage("verified", json.dumps(row, sort_keys=True))
        self.server.log.clear()
        fresh = self.fresh_adapter(s)
        code = "SESSION_UNKNOWN" if self.backend_class is Witnessed else "FOREIGN_SESSION"
        for sid in (SID, "sesn_other"):
            if self.backend_class is Witnessed and sid == SID:
                continue                                                  # the chain still vouches for the true records
            self.denied("FOREIGN_SESSION", fresh.interrupt, sid)
        self.assertEqual(self.server.log, [])
        self.assertEqual(self.stops(a), [STOP])

    def test_the_owned_session_is_stopped_whatever_the_journal_can_say(self):
        r, s, a = self.finished()
        for _ in range(2):                                      # best effort, not exactly once: every call sends one
            self.assertEqual(self.stops(a), [STOP])
        fresh = self.fresh_adapter(s)
        for step in ("message", "environment", "verified"):
            self.damage(step, "x")
        self.assertEqual(self.stops(a), [STOP])                 # known to this process
        self.assertEqual(self.stops(fresh), [STOP])             # the session's own answered record is still sound
        self.damage("session", "x")
        self.assertEqual(self.stops(a), [STOP])
        self.server.log.clear()
        self.denied("SESSION_UNKNOWN", fresh.interrupt, SID)    # nothing sound names it: for a person, not by description
        self.assertEqual(self.server.log, [])
        self.server.session["metadata"] = {**self.server.session["metadata"], "acc_job": "job-8"}
        self.denied("WRONG_SESSION", a.interrupt, SID)          # never another job's
        self.assertEqual(self.posted(), [])

    def test_a_record_of_another_approval_names_no_session_to_stop(self):
        r, s, a = self.finished()
        for step, text in self.backend_rows():
            row = json.loads(text)
            for part in ("intent", "receipt", "local"):
                if part in row:
                    row[part]["scope"]["manifest"] = "b" * 64            # well formed, consistent, not this approval
            self.damage(step, json.dumps(row, sort_keys=True))
        self.server.log.clear()
        self.denied("SESSION_UNKNOWN", self.fresh_adapter(s).interrupt, SID)
        self.assertEqual(self.server.log, [])
        self.assertEqual(self.stops(a), [STOP])

    def backend_rows(self):
        return [(r.split("|", 2)[0], r.split("|", 2)[2]) for r in self.backend.sql(SENDS % JOB).splitlines()]

    def test_a_session_whose_id_could_not_be_saved_is_still_stopped(self):
        self.reset()
        r, s, a = self.job()
        real = s.checkpoint

        def checkpoint(lease, now, data):
            if data.get("step") == "COLLECT":
                raise AdapterDenied("LEASE_LOST")                        # the path that does no other cleanup
            return real(lease, now, data)
        s.checkpoint = checkpoint
        got = r.start(td.JC, JOB, "k-1")
        self.assertEqual(got, {"outcome": "STOPPED", "code": "LEASE_LOST"})
        self.assertEqual([b == STOP for b in self.posted()], [False, True])

    def accept_then_fail(self, h):
        self.server.reply("POST", f"/v1/sessions/{SID}/events", "", h.server.log[-1][3])
        h.send(500, b"{}")

    def test_a_paid_message_with_an_unknown_answer_is_stopped_once(self):
        """Reproduction 3: the provider accepts the message and answers 500."""
        message = ("POST", f"/v1/sessions/{SID}/events")

        def first_only(h):
            self.server.override.pop(message)
            self.accept_then_fail(h)
        self.reset()
        r, s, a = self.job()
        self.server.override = {message: first_only}
        got = r.start(td.JC, JOB, "k-1")
        self.assertEqual((got["outcome"], got["code"]), ("NEEDS_HUMAN", "DEVELOP_AMBIGUOUS"), got)
        self.assertEqual([b == STOP for b in self.posted()], [False, True])
        self.assertEqual(s.spend(JOB)["by_provider"]["anthropic"], 80)                # still held
        self.assertNotIn("session_id", s.job(JOB)["data"])
        r.resume(td.JC, JOB)
        self.assertEqual(len(self.posted()), 2)                                       # nothing replayed

    def test_a_stop_that_cannot_be_sent_is_reported(self):
        def fail(h):
            self.accept_then_fail(h)
        self.reset()
        r, s, a = self.job()
        self.server.override = {("POST", f"/v1/sessions/{SID}/events"): fail}          # the stop fails too
        got = r.start(td.JC, JOB, "k-1")
        self.assertEqual((got["outcome"], got["code"]), ("NEEDS_HUMAN", "STOP_NOT_SENT"), got)
        self.assertEqual(s.spend(JOB)["by_provider"]["anthropic"], 80)

    def during_the_message(self, change):
        """Accept the paid message, let `change` happen before the answer arrives, and answer normally."""
        def reply(method, path, query, body, real=self.server.reply):
            out = real(method, path, query, body)
            if method == "POST" and path.endswith("/events") and b"user.message" in body:
                change()
            return out
        self.server.reply = reply

    def test_a_cancel_or_expiry_while_the_answer_is_awaited_stops_the_owned_session(self):
        for name in ("cancel", "expiry"):
            self.reset()
            self.server.__dict__.pop("reply", None)
            clock = Clock()
            r, s, a = self.job(clock=clock)

            def change(name=name):
                if name == "expiry":
                    clock.t += store.LEASE_SECONDS + 1
                else:
                    other = self.backend.open_store()                     # this is the server's thread
                    other.cancel(JOB)
                    other.close()
            self.during_the_message(change)
            got = r.start(td.JC, JOB, "k-1")
            self.assertNotEqual(got["outcome"], "DONE", (name, got))
            self.assertEqual([b == STOP for b in self.posted()], [False, True], (name, got))
            # held whole after an expired lease, and by the witnessed store; a plain store books the cost it can read
            booked = name == "cancel" and self.backend_class is not Witnessed
            self.assertEqual(s.spend(JOB)["by_provider"]["anthropic"], 60 if booked else 80, name)

    def test_after_a_crash_the_recorded_session_is_the_one_stopped(self):
        class Crash(BaseException):
            pass
        clock = Clock()
        self.reset()
        r, s, a = self.job(clock=clock)

        def crash():
            raise Crash()
        sent = a.http.json

        def die_after(method, path, payload=None, **kw):
            out = sent(method, path, payload, **kw)
            if method == "POST" and path.endswith("/events"):
                crash()
            return out
        a.http.json = die_after
        with self.assertRaises(Crash):
            r.start(td.JC, JOB, "k-1")
        self.assertEqual(len(self.posted()), 1)
        self.server.log.clear()
        clock.t += store.LEASE_SECONDS + 1
        holder = []
        again = self.adapter(journal=dt.StoreJournal(s, clock, lambda: holder[0]._lease if holder else None),
                             may_send=lambda send=None: holder[0].may_send(send))
        with eh.permitting():
            holder.append(runner.Runner(s, self.backend.ledger(s), clock, POL, owner="q", dev=again, api=again,
                                        sandbox=TreeSandbox(), reviewer=SeqReviewer("APPROVE"), remote=FakeRemote(),
                                        checks=FakeChecks(APP), gate_app=APP, poster=Poster()))
        got = holder[0].resume(td.JC, JOB)
        self.assertNotEqual(got["outcome"], "DONE", got)
        self.assertEqual(self.posted(), [STOP], got)


class SendingPostgres(Sending):
    backend_class = Postgres


class SendingWitnessed(Sending):
    backend_class = Witnessed


def worker(sock, db, ready, gate):
    """One contending process: open, say so, wait for the others, then try to record the same step."""
    connect = lambda: pl.Connection(sock, db)                                        # noqa: E731
    if os.environ.get("ACC_TEST_WITNESS"):
        s = pgwitness.WitnessedPgStore(connect, LIMITS, wp.LocalWitness(os.environ["ACC_TEST_WITNESS"]))
        s.start(True)
    else:
        s = pgstore.PgStore(connect, LIMITS)
    Path(ready).touch()
    while not os.path.exists(gate):
        time.sleep(0.005)
    try:
        s.send_intent(store.Lease(JOB, "a", 1), Fixed(), "source", intent())
        print("OK")
    except AdapterDenied as d:
        print(d.code)
    s.close()


if __name__ == "__main__":
    worker(*sys.argv[1:5])
