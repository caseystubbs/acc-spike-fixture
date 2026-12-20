"""The live path. It is disabled: LIVE_ENABLED is a constant and nothing here posts, writes or spends. Enabling it needs a
separate reviewed change AFTER every blocker below is proven; no preflight result can turn it on."""
LIVE_ENABLED = False
FIXED_BLOCKERS = (
    "current_authorization_unenforced: GitHub keeps a posted success valid while the gate is offline; expiry is not enforced",
    "effect_boundary_unproven: no real effect boundary or lease has been demonstrated",
    "independent_failure_unproven: owner administration is trusted, so owner-controlled rulesets prove restriction, not independent failure",
    "recovery_authority_unavailable: no external source attests that a coordinator database was not restored; GitHub evidence cannot",
    "real_evidence_unexercised: the authenticated read path has only run against test doubles; no real read was made",
    "app_jwt_signing_undecided: RS256 signing for App tokens needs a dependency or binary that the stdlib-only gate does not have",
)


def live_status(preflight_report=None):
    blockers = list(FIXED_BLOCKERS)
    for c in (preflight_report or {}).get("checks", []):
        if c["status"] in ("FAIL", "UNSET"):
            blockers.append(f"preflight:{c['name']}:{c['status']}")
    return {"live_enabled": False, "blockers": blockers}


def authorize_live(*_args, **_kwargs):
    return {"allowed": False, "live_enabled": False, "code": "LIVE_DISABLED"}
