"""Role-separated App installation identity verification. For ONE role: the exact expected App and installation (permissions,
selected repositories, not suspended) are checked with the vetted signing client, then one short-lived token narrowed to
metadata:read on the fixture repository is requested and used for GET /installation/repositories to prove the selected
membership is exactly the fixture repository. Nothing is written; no key, JWT or token is returned or printed."""
from integration import config, http
from signing import jwt as sjwt
from signing import tokens as st

ROLES = {"approval-gate": ("B", "installation_b_approval", "app_b_id", "app_b_installation_id"),
         "witness": ("C", "installation_c_witness", "app_c_id", "app_c_installation_id")}


def verify(role, cfg, key_pem, transport, read_factory, clock):
    """Returns {"name","status","detail","fingerprint"}; status is OK, FAIL or UNSET. Never raises, never echoes secrets."""
    letter, name, app_attr, inst_attr = ROLES[role]
    app_id, inst_id = getattr(cfg, app_attr), getattr(cfg, inst_attr)
    out = {"name": name, "status": "FAIL", "detail": "", "fingerprint": None}
    if app_id is None or inst_id is None:
        return dict(out, status="UNSET", detail="app or installation id unset")
    try:
        client = st.InstallationClient(letter, app_id, inst_id, key_pem, transport, clock)
        out["fingerprint"] = client.fingerprint
        tok = client.mint_token(st.MEMBERSHIP_PERMS)        # verifies the installation first, then narrows to metadata read
        header = tok.authorization_header()["Authorization"]
        d = http.GitHubRead(read_factory(header[len("Bearer "):])).json("/installation/repositories")
        repos = d.get("repositories") if isinstance(d, dict) else None
        names = [r.get("full_name") if isinstance(r, dict) else None for r in repos] if isinstance(repos, list) else None
        if names != [config.REPO] or d.get("total_count") != 1:
            return dict(out, detail="MEMBERSHIP_NOT_EXACTLY_FIXTURE")
    except (sjwt.SigningError, http.TransportError) as e:
        return dict(out, detail=str(getattr(e, "code", None) or e))
    except Exception as e:  # noqa: BLE001  (class name only: a message could quote request text)
        return dict(out, detail=type(e).__name__)
    return dict(out, status="OK")
