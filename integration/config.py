"""Pinned deployment configuration. Every identity and deployment id is explicitly UNSET (None) until separately verified,
and anything unset fails closed. This file holds no secret and no token."""
from __future__ import annotations

import json
from dataclasses import dataclass

REPO = "caseystubbs/acc-spike-fixture"
OWNER = "caseystubbs"
CONNECTOR_APP_ID = 1144995          # OpenAI connector app (owner `openai`); the only accepted receipt source
CONNECTOR_APP_SLUG = "chatgpt-codex-connector"
WORKER_APP_ID = 1236702             # Claude worker app: explicitly NOT accepted as a receipt source
PROTECTED_MAIN_RULESET_ID = 29944219
MAIN_RULESET_PINNED = {             # exactly what was read back; the old rule stays unchanged until separately proven
    "types": ["deletion", "non_fast_forward", "pull_request", "required_status_checks"],
    "required_checks": [["acc/gate", 6290994]],
    "strict": False,
    "bypass": [],
}
APP_B_PERMISSIONS = {"checks": "write", "metadata": "read", "pull_requests": "read", "contents": "read"}
APP_C_PERMISSIONS = {"contents": "write", "metadata": "read"}
SPIKE_WORKFLOW = ".github/workflows/spike.yml"


@dataclass(frozen=True)
class Config:
    receipt_issue: int = 6
    app_b_id: object = None                 # approval identity (checks write only plus necessary reads)
    app_b_installation_id: object = None
    app_c_id: object = None                 # witness identity (contents write only), sole writer of the state branch
    app_c_installation_id: object = None
    app_c_login: object = None              # e.g. "<slug>[bot]"
    witness_branch: object = None           # a named protected branch, never an arbitrary ref
    witness_sole_writer_ruleset_id: object = None
    witness_no_bypass_ruleset_id: object = None
    gate_commit_sha: object = None          # the pinned, independently reviewed gate commit
    railway_workspace_id: object = None     # the isolated workspace, once Casey creates it
    railway_deployment_id: object = None

    def unset(self):
        return [k for k, v in self.__dict__.items() if v is None]

    @classmethod
    def from_json(cls, text):
        """Trusted config text from outside candidate data. Unknown keys or wrong types fail closed."""
        try:
            d = json.loads(text)
        except (TypeError, ValueError):
            raise ValueError("CONFIG_MALFORMED")
        if not isinstance(d, dict) or set(d) - set(cls.__dataclass_fields__):
            raise ValueError("CONFIG_MALFORMED")
        return cls(**d)


DEFAULT = Config()
