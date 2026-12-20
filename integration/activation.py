"""Activation guard. Every effect-capable runtime path (branch write, PR open, check publish, developer/reviewer/sandbox provider
calls, comment post) goes through an EffectGate whose permit denies unless live is enabled AND every prerequisite below is
verified. LIVE_ENABLED is a constant in integration.live that only a separate reviewed change can alter, so today the permit
always denies. The guard fails closed on any error. Nothing here writes, spends or approves anything.

Statuses: VERIFIED = a machine check of pinned config or a read-only preflight result. ATTESTED = owner/hosting evidence that code
can only check for shape, never prove (storage provenance and lease, cost ceilings, isolation); it is reported as such and never
called verified. BLOCKED = missing, malformed or contradicted."""
import re

from . import config, live

SHA40 = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
OLD_SPIKE_APP_ID = 6290994           # the integration id the main ruleset's required check is pinned to today

ORDER = ("storage_provenance_lease", "gate_identity", "legacy_retired", "config_cost_ceilings", "isolation")


class EffectDenied(Exception):
    """The permit denied; no effect was issued. Not a latch: the caller may stop or ask again after the prerequisite changes."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class EffectLatched(Exception):
    """An earlier effect ended in an unknown outcome. Permanent for this gate: no automatic recovery, no retry, no reset."""
    def __init__(self, code="EFFECT_OUTCOME_UNKNOWN"):
        super().__init__(code)
        self.code = code


def _posint(v):
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def _check(preflight_report, name):
    for c in (preflight_report or {}).get("checks", []):
        if isinstance(c, dict) and c.get("name") == name:
            return c.get("status")
    return None


def _storage(cfg, ev):
    s = (ev or {}).get("storage")
    if not (isinstance(s, dict) and set(s) == {"kind", "lease", "provenance_sha256", "owner_decision_id", "monthly_cost_cents", "isolated"}):
        return "BLOCKED", "STORAGE_EVIDENCE_MISSING"
    if s["kind"] != "postgres" or s["lease"] != "advisory_lock" or s["isolated"] is not True \
            or not (isinstance(s["provenance_sha256"], str) and SHA256.fullmatch(s["provenance_sha256"])) \
            or not _posint(s["owner_decision_id"]) or not _posint(s["monthly_cost_cents"]):
        return "BLOCKED", "STORAGE_EVIDENCE_INVALID"
    if cfg.railway_workspace_id is None or cfg.railway_deployment_id is None:
        return "BLOCKED", "STORAGE_HOST_UNSET"
    return "ATTESTED", "storage provenance and lease are owner/hosting evidence, not proven by code"


def _gate(cfg, report):
    if not (_posint(cfg.app_b_id) and _posint(cfg.app_b_installation_id) and isinstance(cfg.gate_commit_sha, str)
            and SHA40.fullmatch(cfg.gate_commit_sha)):
        return "BLOCKED", "GATE_IDENTITY_UNSET"
    if cfg.app_b_id in (OLD_SPIKE_APP_ID, config.WORKER_APP_ID, cfg.app_c_id):
        return "BLOCKED", "GATE_NOT_INDEPENDENT"
    pinned = [c["integration_id"] for rule, p in config.MAIN_RULESET_PINNED["rules"] if rule == "required_status_checks"
              for c in p["required_status_checks"] if c["context"] == "acc/gate"]
    if pinned != [cfg.app_b_id]:
        return "BLOCKED", "REQUIRED_CHECK_NOT_PINNED_TO_GATE_APP"        # changing the ruleset is an owner decision
    if _check(report, "b_approval") != "OK" or _check(report, "main_ruleset") != "OK":
        return "BLOCKED", "GATE_PREFLIGHT_NOT_OK"
    return "VERIFIED", "gate app pinned in config, ruleset and a read-only preflight"


def _ceilings(cfg, ev):
    c = (ev or {}).get("ceilings")
    if cfg.unset():
        return "BLOCKED", "CONFIG_UNSET:" + ",".join(cfg.unset())
    if not (isinstance(c, dict) and set(c) == {"all_in_cents", "global_cents", "per_job_cents", "source"}):
        return "BLOCKED", "CEILING_EVIDENCE_MISSING"
    if not all(_posint(c[k]) for k in ("all_in_cents", "global_cents", "per_job_cents")) or c["source"] not in ("console", "invoice") \
            or not (c["per_job_cents"] <= c["global_cents"] <= c["all_in_cents"]):
        return "BLOCKED", "CEILING_EVIDENCE_INVALID"
    return "ATTESTED", "ceilings are owner evidence from a console or invoice, not proven by code"


def _isolation(cfg, ev):
    i = (ev or {}).get("isolation")
    keys = ("provider_keys_separate", "coordinator_only_storage_access", "no_other_projects")
    if not (isinstance(i, dict) and set(i) == set(keys)):
        return "BLOCKED", "ISOLATION_EVIDENCE_MISSING"
    if any(i[k] is not True for k in keys):
        return "BLOCKED", "ISOLATION_EVIDENCE_INVALID"
    return "ATTESTED", "isolation is owner/hosting evidence, not proven by code"


def evaluate(cfg, preflight_report=None, evidence=None):
    """Ordered prerequisite report. `ready` needs no BLOCKED; `attested_only` lists what code could not prove."""
    try:
        legacy = ("VERIFIED", "spike workflow absent on main") if _check(preflight_report, "old_workflow_retired") == "OK" \
            else ("BLOCKED", "LEGACY_WORKFLOW_NOT_RETIRED")
        rows = {"storage_provenance_lease": _storage(cfg, evidence), "gate_identity": _gate(cfg, preflight_report),
                "legacy_retired": legacy, "config_cost_ceilings": _ceilings(cfg, evidence), "isolation": _isolation(cfg, evidence)}
    except Exception:  # noqa: BLE001  (any malformed input is a block, never a pass)
        rows = {n: ("BLOCKED", "EVALUATION_ERROR") for n in ORDER}
    items = [{"name": n, "status": rows[n][0], "detail": rows[n][1]} for n in ORDER]
    return {"items": items, "ready": all(i["status"] != "BLOCKED" for i in items),
            "attested_only": [i["name"] for i in items if i["status"] == "ATTESTED"]}


def make_permit(cfg, report_fn, evidence_fn):
    """A permit(kind) -> None | code. Denies while live is disabled, else on the first blocked prerequisite; any error denies."""
    def permit(kind):
        try:
            if live.LIVE_ENABLED is not True:
                return "LIVE_DISABLED"
            rep = evaluate(cfg, report_fn(), evidence_fn())
            bad = next((i for i in rep["items"] if i["status"] == "BLOCKED"), None)
            return None if bad is None else "PREREQUISITE_" + bad["name"].upper()
        except Exception:  # noqa: BLE001
            return "PERMIT_ERROR"
    return permit


def denied_permit(kind):
    return "LIVE_DISABLED"


class EffectGate:
    """The single choke point for effects. `call` checks the latch, then the permit, then issues the effect once. Any exception from
    an issued effect is an unknown outcome: the gate latches permanently (and calls `on_latch` once, best effort, never a retry)
    and the original exception propagates. There is no reset."""

    def __init__(self, permit=denied_permit, on_latch=None, _latching=True):
        self._permit, self._on_latch, self._latching = permit, on_latch, _latching
        self._latched = None

    @classmethod
    def for_tests(cls):
        """Tests only (a static test forbids any use outside tests/): permits everything and never latches."""
        return cls(lambda kind: None, None, False)

    @property
    def latched(self):
        return self._latched

    def call(self, kind, fn, *args, **kwargs):
        if self._latched:
            raise EffectLatched(self._latched)
        try:
            code = self._permit(kind)
        except Exception:  # noqa: BLE001
            code = "PERMIT_ERROR"
        if code is not None:
            raise EffectDenied(code if isinstance(code, str) and code.isidentifier() else "PERMIT_INVALID")
        try:
            return fn(*args, **kwargs)
        except BaseException:
            if self._latching:
                self._latched = "EFFECT_OUTCOME_UNKNOWN"
                hook, self._on_latch = self._on_latch, None
                if hook is not None:
                    try:
                        hook(self._latched)
                    except Exception:  # noqa: BLE001  (the latch holds even if recording it fails; no retry)
                        pass
            raise

    def wrap(self, inner, ops, kind):
        """A proxy whose listed operations go through `call`; every other attribute passes through unchanged."""
        return _Proxy(inner, frozenset(ops), kind, self)

    def wrap_callable(self, fn, kind):
        return lambda *a, **k: self.call(kind, fn, *a, **k)


class _Proxy:
    def __init__(self, inner, ops, kind, gate):
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "_ops", ops)
        object.__setattr__(self, "_kind", kind)
        object.__setattr__(self, "_gate", gate)

    def __getattr__(self, name):
        attr = getattr(self._inner, name)
        if name in self._ops:
            return lambda *a, **k: self._gate.call(self._kind, attr, *a, **k)
        return attr
