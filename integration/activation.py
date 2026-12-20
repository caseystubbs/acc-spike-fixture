"""Activation boundary. Every effect-capable production path (branch write, PR open, check publish, developer/reviewer/sandbox
provider calls, comment post) goes through an EffectGate that UNCONDITIONALLY DENIES: it takes no permit, callback or flag and never
invokes the effect. There is no live mode here; real activation needs separately reviewed wiring that does not exist yet. Test
doubles that execute fake effects live only under tests/.

`evaluate` is ADVISORY only. Its inputs (config, a preflight report dict, evidence dicts) are caller-supplied and unauthenticated,
so nothing it reports is an authenticated verification and `live_ready` is always False. ADVISORY = the supplied data has the right
shape; BLOCKED = missing, malformed or contradicted. Scope limit: this is an in-process boundary. It does not defend against code
that already runs in the process and rebinds names, and it makes no claim about proxies or other passthrough paths. A latch kept in
memory is local only: durable atomic lease, reservation and halt are an outstanding real-runtime prerequisite."""
import re

from . import config

SHA40 = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
PLAN_GLOBAL_CENTS = 400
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
    return "ADVISORY", "storage evidence has the right shape; provenance and lease are not proven by code"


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
    return "ADVISORY", "gate pins match in the supplied config and report; the report is unauthenticated"


def _ceilings(cfg, ev):
    c = (ev or {}).get("ceilings")
    if cfg.unset():
        return "BLOCKED", "CONFIG_UNSET:" + ",".join(cfg.unset())
    if not (isinstance(c, dict) and set(c) == {"all_in_cents", "global_cents", "per_job_cents", "source"}):
        return "BLOCKED", "CEILING_EVIDENCE_MISSING"
    if not all(_posint(c[k]) for k in ("all_in_cents", "global_cents", "per_job_cents")) or c["source"] not in ("console", "invoice") \
            or not (c["per_job_cents"] <= c["global_cents"] <= c["all_in_cents"]):
        return "BLOCKED", "CEILING_EVIDENCE_INVALID"
    if c["global_cents"] > PLAN_GLOBAL_CENTS:
        return "BLOCKED", "CEILING_ABOVE_APPROVED_PLAN"          # the plan's incremental reservation cap is $4.00 including buffer
    return "ADVISORY", "ceilings have the right shape; the source is not proven by code"


def _isolation(cfg, ev):
    i = (ev or {}).get("isolation")
    keys = ("provider_keys_separate", "coordinator_only_storage_access", "no_other_projects")
    if not (isinstance(i, dict) and set(i) == set(keys)):
        return "BLOCKED", "ISOLATION_EVIDENCE_MISSING"
    if any(i[k] is not True for k in keys):
        return "BLOCKED", "ISOLATION_EVIDENCE_INVALID"
    return "ADVISORY", "isolation evidence has the right shape; not proven by code"


def evaluate(cfg, preflight_report=None, evidence=None):
    """Ordered ADVISORY report over caller-supplied data. It never says live-ready and nothing may gate an effect on it."""
    try:
        legacy = ("ADVISORY", "the supplied report says the spike workflow is absent") if _check(preflight_report, "old_workflow_retired") == "OK" \
            else ("BLOCKED", "LEGACY_WORKFLOW_NOT_RETIRED")
        rows = {"storage_provenance_lease": _storage(cfg, evidence), "gate_identity": _gate(cfg, preflight_report),
                "legacy_retired": legacy, "config_cost_ceilings": _ceilings(cfg, evidence), "isolation": _isolation(cfg, evidence)}
    except Exception:  # noqa: BLE001  (any malformed input is a block, never a pass)
        rows = {n: ("BLOCKED", "EVALUATION_ERROR") for n in ORDER}
    items = [{"name": n, "status": rows[n][0], "detail": rows[n][1]} for n in ORDER]
    return {"items": items, "advisory_complete": all(i["status"] != "BLOCKED" for i in items), "live_ready": False,
            "note": "advisory only: inputs are unauthenticated and no activation wiring exists"}


class EffectGate:
    """Production gate: no constructor arguments, no permit, no callback, no latch. `call` never invokes the effect."""

    __slots__ = ()

    @property
    def latched(self):
        return None

    def call(self, kind, fn, *args, **kwargs):
        raise EffectDenied("LIVE_DISABLED")

    def wrap(self, inner, ops, kind):
        """A proxy whose listed operations go through `call`; every other attribute passes through unchanged."""
        return _Proxy(inner, frozenset(ops), kind, self)

    def wrap_callable(self, fn, kind):
        return lambda *a, **k: self.call(kind, fn, *a, **k)


def new_gate():
    """What the production classes call to get their gate. Always the denying gate."""
    return EffectGate()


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
