"""Offline tests: every effect-capable runtime path is denied until every activation prerequisite holds, and an effect with an
unknown outcome latches permanently. Mock transports only; nothing here enables live or posts anything."""
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import test_broker as tb
from tests import test_integration as ti
from tests import effect_harness as eh
from tests import test_runner as tr
from acc import agent, broker, runner
from integration import activation as act
from integration import config, live
from witness import protocol as p

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = config.Config.from_json((ROOT / "deploy/config.json").read_text())
B, C, GATE = 6302518, 6302535, "a" * 40


def full_cfg(**over):
    d = dict(SHIPPED.__dict__)
    d.update(app_b_id=B, app_b_installation_id=194973443, app_c_id=C, app_c_login="x[bot]", gate_commit_sha=GATE,
             railway_workspace_id="w", railway_deployment_id="d")
    d.update(over)
    return config.Config.from_json(json.dumps(d))


def report(**status):
    names = ("b_approval", "main_ruleset", "old_workflow_retired")
    return {"checks": [{"name": n, "status": status.get(n, "OK")} for n in names]}


EVID = {"storage": {"kind": "postgres", "lease": "advisory_lock", "provenance_sha256": "1" * 64, "owner_decision_id": 77,
                    "monthly_cost_cents": 500, "isolated": True},
        "ceilings": {"all_in_cents": 2000, "global_cents": 400, "per_job_cents": 150, "source": "invoice"},
        "isolation": {"provider_keys_separate": True, "coordinator_only_storage_access": True, "no_other_projects": True}}
PINNED_TO_GATE = [("required_status_checks", {"required_status_checks": [{"context": "acc/gate", "integration_id": B}]})]


def ev(**over):
    d = json.loads(json.dumps(EVID))
    d.update(over)
    return d


class Prerequisites(unittest.TestCase):
    def status(self, rep):
        return {i["name"]: (i["status"], i["detail"]) for i in rep["items"]}

    def good(self, cfg=None, report_=None, evidence=None):
        with mock.patch.dict(config.MAIN_RULESET_PINNED, {"rules": PINNED_TO_GATE}):
            return act.evaluate(cfg or full_cfg(), report_ or report(), evidence or EVID)

    def test_today_nothing_is_ready_and_each_blocker_has_its_own_code(self):
        rep = act.evaluate(SHIPPED, report(old_workflow_retired="PENDING"), None)
        s = self.status(rep)
        self.assertFalse(rep["advisory_complete"])
        self.assertEqual(s["storage_provenance_lease"][1], "STORAGE_EVIDENCE_MISSING")
        self.assertEqual(s["gate_identity"][1], "GATE_IDENTITY_UNSET")
        self.assertEqual(s["legacy_retired"][1], "LEGACY_WORKFLOW_NOT_RETIRED")
        self.assertTrue(s["config_cost_ceilings"][1].startswith("CONFIG_UNSET"))
        self.assertEqual(s["isolation"][1], "ISOLATION_EVIDENCE_MISSING")

    def test_the_main_ruleset_pin_is_app_b_6302518_and_any_other_app_id_is_blocked(self):
        self.assertEqual(config.MAIN_RULESET_PINNED["rules"][3][1]["required_status_checks"],
                         [{"context": "acc/gate", "integration_id": 6302518}])             # as read from the live ruleset
        s = self.status(act.evaluate(full_cfg(), report(), EVID))
        self.assertEqual(s["gate_identity"][0], "ADVISORY")
        s = self.status(act.evaluate(full_cfg(app_b_id=B + 7), report(), EVID))
        self.assertEqual(s["gate_identity"], ("BLOCKED", "REQUIRED_CHECK_NOT_PINNED_TO_GATE_APP"))
        s = self.status(act.evaluate(full_cfg(app_b_id=6290994), report(), EVID))             # the old shared spike app is never the gate
        self.assertEqual(s["gate_identity"], ("BLOCKED", "GATE_NOT_INDEPENDENT"))

    def test_a_complete_input_is_only_advisory_never_live_ready_and_nothing_is_called_verified(self):
        rep = self.good()
        self.assertTrue(rep["advisory_complete"], rep)
        self.assertIs(rep["live_ready"], False)
        self.assertEqual({i["status"] for i in rep["items"]}, {"ADVISORY"})
        self.assertNotIn("VERIFIED", json.dumps(rep))
        forged = act.evaluate(full_cfg(), {"checks": [{"name": n, "status": "OK"} for n in ("b_approval", "main_ruleset", "old_workflow_retired")]}, EVID)
        self.assertIs(forged["live_ready"], False)                         # a forged report cannot make anything live-ready

    def test_each_single_missing_or_wrong_prerequisite_blocks(self):
        cases = [
            ("storage_provenance_lease", dict(evidence=ev(storage=None))),
            ("storage_provenance_lease", dict(evidence=ev(storage=dict(EVID["storage"], kind="sqlite")))),
            ("storage_provenance_lease", dict(evidence=ev(storage=dict(EVID["storage"], lease="none")))),
            ("storage_provenance_lease", dict(evidence=ev(storage=dict(EVID["storage"], owner_decision_id=0)))),
            ("storage_provenance_lease", dict(evidence=ev(storage=dict(EVID["storage"], monthly_cost_cents=True)))),
            ("storage_provenance_lease", dict(evidence=ev(storage=dict(EVID["storage"], extra=1)))),
            ("storage_provenance_lease", dict(cfg=full_cfg(railway_deployment_id=None))),
            ("gate_identity", dict(cfg=full_cfg(gate_commit_sha=None))),
            ("gate_identity", dict(cfg=full_cfg(gate_commit_sha="short"))),
            ("gate_identity", dict(cfg=full_cfg(app_b_id=C))),                          # same App as the witness
            ("gate_identity", dict(cfg=full_cfg(app_b_id=act.OLD_SPIKE_APP_ID))),       # the shared spike app
            ("gate_identity", dict(report_=report(b_approval="UNSET"))),
            ("gate_identity", dict(report_=report(main_ruleset="FAIL"))),
            ("gate_identity", dict(report_={"checks": []})),
            ("legacy_retired", dict(report_=report(old_workflow_retired="PENDING"))),
            ("legacy_retired", dict(report_={"checks": [{"name": "b_approval", "status": "OK"}, {"name": "main_ruleset", "status": "OK"}]})),
            ("config_cost_ceilings", dict(cfg=full_cfg(app_c_login=None))),
            ("config_cost_ceilings", dict(evidence=ev(ceilings=None))),
            ("config_cost_ceilings", dict(evidence=ev(ceilings=dict(EVID["ceilings"], global_cents=5000)))),     # above the all-in ceiling
            ("config_cost_ceilings", dict(evidence=ev(ceilings=dict(EVID["ceilings"], per_job_cents=999)))),
            ("config_cost_ceilings", dict(evidence=ev(ceilings=dict(EVID["ceilings"], source="memo")))),
            ("config_cost_ceilings", dict(evidence=ev(ceilings=dict(EVID["ceilings"], global_cents=401)))),     # above the $4.00 plan cap
            ("isolation", dict(evidence=ev(isolation=None))),
            ("isolation", dict(evidence=ev(isolation=dict(EVID["isolation"], no_other_projects=False)))),
            ("isolation", dict(evidence=ev(isolation=dict(EVID["isolation"], no_other_projects=1)))),
        ]
        for name, kw in cases:
            rep = self.good(**kw)
            self.assertFalse(rep["advisory_complete"], (name, kw))
            self.assertEqual(self.status(rep)[name][0], "BLOCKED", (name, kw))

    def test_garbage_input_blocks_everything(self):
        rep = act.evaluate(full_cfg(), report(), "not a dict")
        self.assertFalse(rep["advisory_complete"])


class ProductionGateIsUnconditional(unittest.TestCase):
    def test_the_reported_counterexamples_no_longer_run_an_effect(self):
        hits = []
        for ctor in (lambda: act.EffectGate(lambda _: None), lambda: act.EffectGate.for_tests(), lambda: act.EffectGate(permit=lambda k: None),
                     lambda: act.EffectGate(None, None, False)):
            with self.assertRaises((TypeError, AttributeError)):
                ctor().call("provider", lambda: hits.append("CALLED"))
        self.assertEqual(hits, [])
        with self.assertRaises(act.EffectDenied) as cm:
            act.EffectGate().call("provider", lambda: hits.append("CALLED"))
        self.assertEqual((cm.exception.code, hits), ("LIVE_DISABLED", []))
        for name in ("make_permit", "denied_permit"):
            self.assertFalse(hasattr(act, name), name)

    def test_production_classes_accept_no_gate_permit_or_effects_argument(self):
        import inspect
        for fn in (broker.Broker.__init__, broker.Gate.__init__, agent.GuardedTransport.__init__, runner.Runner.__init__):
            self.assertFalse({"effects", "permit", "gate", "fx"} & set(inspect.signature(fn).parameters), fn)
        with self.assertRaises(TypeError):
            broker.Broker(broker.Ledger(), tb.FakeRemote(), lambda k: None)
        with self.assertRaises(TypeError):
            agent.GuardedTransport(tr.FakeAgents(), effects=lambda k: None)

    def test_a_forged_live_flag_or_evidence_cannot_change_a_production_gate(self):
        from integration import live
        with mock.patch.object(live, "LIVE_ENABLED", True):
            with self.assertRaises(act.EffectDenied):
                act.new_gate().call("x", lambda: 1)
            remote = tb.FakeRemote()
            b = broker.Broker(broker.Ledger(), remote)
            with self.assertRaises(act.EffectDenied):
                b._w.open_pr("r", "h", "b", "t", "x", "0" * 40, "0" * 40)
            self.assertEqual(remote.count("open_pr"), 0)


class RuntimePathsAreDenied(unittest.TestCase):
    def test_default_runner_issues_no_provider_write_check_or_comment(self):
        for _ in range(1):
            r = tr.rig(self, gate=act.EffectGate())
            r.start()
            self.assertEqual(r.calls(), {"dev": 0, "revise": 0, "review": 0, "branch": 0, "pr": 0, "publish": 0, "posts": 0})

    def test_default_broker_gate_and_transport_deny_each_effect_and_reads_still_work(self):
        remote, checks, ledger = tb.FakeRemote(), tb.FakeChecks(tb.APP), broker.Ledger()
        b, g = broker.Broker(ledger, remote), broker.Gate(ledger, remote, checks, tb.APP)
        for call in (lambda: b._w.create_branch_commit("r", "b", "0" * 40, "p", "m", "0" * 64),
                     lambda: b._w.open_pr("r", "h", "b", "t", "x", "0" * 40, "0" * 40),
                     lambda: g._c.publish_check("r", "0" * 40, "acc/gate")):
            with self.assertRaises(act.EffectDenied) as cm:
                call()
            self.assertEqual(cm.exception.code, "LIVE_DISABLED")
        self.assertEqual((remote.count("create_branch_commit"), remote.count("open_pr"), checks.publishes), (0, 0, 0))
        self.assertTrue(callable(b._w.read_base))
        api = tr.FakeAgents()
        with self.assertRaises(act.EffectDenied):
            agent.GuardedTransport(api).send_events("sesn_" + "a" * 20, [{"type": "user.tool_confirmation", "tool_use_id": "toolu_" + "a" * 10,
                                                                         "result": "deny"}])
        self.assertEqual(api.sent if hasattr(api, "sent") else [], [])

    def test_the_test_harness_is_referenced_only_by_tests(self):
        for path in ROOT.rglob("*.py"):
            if path.relative_to(ROOT).parts[0] == "tests":
                continue
            text = path.read_text(encoding="utf-8")
            for word in ("effect_harness", "TestEffectGate", "permitting", "for_tests"):
                self.assertNotIn(word, text, f"{path} {word}")

    def test_the_deployed_runtime_imports_no_effect_capable_package(self):
        for d in ("integration", "deploy", "witness", "signing", "gate"):
            for path in (ROOT / d).glob("*.py"):
                text = path.read_text(encoding="utf-8")
                self.assertIsNone(re.search(r"^\s*(from|import)\s+acc\b", text, re.M), str(path))
        self.assertIsNone(re.search(r"\bacc\.(broker|runner|agent)\b", (ROOT / "deploy/entry.py").read_text()))


class UnknownOutcomeLatch(unittest.TestCase):
    def test_an_exception_after_the_effect_started_latches_permanently_and_never_retries(self):
        hooked, calls = [], []
        fx = eh.TestEffectGate(on_latch=hooked.append)

        def boom():
            calls.append(1)
            raise TimeoutError("unknown whether it was sent")
        with self.assertRaises(TimeoutError):
            fx.call("provider_send", boom)
        self.assertEqual((fx.latched, hooked, calls), ("EFFECT_OUTCOME_UNKNOWN", ["EFFECT_OUTCOME_UNKNOWN"], [1]))
        for kind in ("provider_send", "check_publish", "branch_or_pr_write"):
            with self.assertRaises(act.EffectLatched):
                fx.call(kind, lambda: calls.append(2))
        self.assertEqual(calls, [1])
        self.assertEqual([n for n in dir(fx) if re.search("reset|clear|unlatch|recover|resume", n, re.I)], [])

    def test_a_base_exception_and_a_failing_hook_still_latch(self):
        fx = eh.TestEffectGate(on_latch=lambda c: 1 / 0)
        with self.assertRaises(KeyboardInterrupt):
            fx.call("x", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
        self.assertEqual(fx.latched, "EFFECT_OUTCOME_UNKNOWN")

    def test_a_denial_is_not_a_latch_and_issues_nothing(self):
        fx = eh.TestEffectGate(lambda k: "NOPE")
        with self.assertRaises(act.EffectDenied):
            fx.call("x", lambda: 1)
        self.assertIsNone(fx.latched)

    def test_the_test_latch_is_local_and_a_halt_row_is_what_survives_a_restart(self):
        tmp = tempfile.mkdtemp()
        c = p.Coordinator(os.path.join(tmp, "l.db"), p.LocalWitness(os.path.join(tmp, "w")), p.Limits(500, 1000), authority=lambda job: None)
        c.start()
        fx = eh.TestEffectGate(on_latch=lambda code: c.halt(code))
        with self.assertRaises(RuntimeError):
            fx.call("provider_send", lambda: (_ for _ in ()).throw(RuntimeError("x")))
        rows = p.read_ledger_rows(os.path.join(tmp, "l.db"))
        self.assertEqual([r[3] for r in rows if r[1] == "halt"], ["halt:OPERATOR_EFFECT_OUTCOME_UNKNOWN"])
        with self.assertRaises(p.Halted):
            c.begin("reservation", "job1", "k1", 10)
        c.close()

    def test_the_runner_stops_after_an_unknown_provider_outcome_and_no_other_effect_follows(self):
        fx = eh.TestEffectGate()
        r = tr.rig(self, gate=fx)
        r.dev.start = lambda job_id, job: (_ for _ in ()).throw(TimeoutError("x"))
        r.start()
        self.assertEqual(fx.latched, "EFFECT_OUTCOME_UNKNOWN")
        c = r.calls()
        self.assertEqual((c["branch"], c["pr"], c["publish"]), (0, 0, 0))


if __name__ == "__main__":
    unittest.main()
