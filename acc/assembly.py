"""P3B (offline): the one place the real provider adapters are connected to the serialized runner.

`build_runner` constructs the already-reviewed `Runner` with `ManagedAgentsDeveloper` (+ trusted source uploader),
`ManagedAgentsHttp` as the guarded session transport, and `OpenAIReviewer` as the reviewer. Nothing else changes: the runner
still serializes through the lease/ledger, builds the review request from independent evidence, parses the review strictly,
and wraps every provider call in its own effect gate. The adapters also hold their own gates; in production both deny, so
this module cannot make a request. No entrypoint calls it.

Credential isolation: the runner process may hold the two provider keys and nothing else. `keys_from` takes a mapping (the
caller passes the environment; this module never reads it) by the existing scoped names only, and refuses if any
approval-role key is present or either provider key is missing. Values are never copied into an error.
"""
from __future__ import annotations

from . import agent, runner
from integration import providers, snapshot

# the names already used by the accepted spike workflow and issue #6; provider keys only
CREDENTIAL_NAMES = {"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY"}
FORBIDDEN_NAMES = ("ACC_APP_PRIVATE_KEY", "ACC_APP_B_PRIVATE_KEY", "ACC_APP_C_PRIVATE_KEY", "ACC_READONLY_TOKEN",
                   "GITHUB_TOKEN", "GATE_TOKEN", "WORKER_TOKEN")


class AssemblyRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def keys_from(environ):
    """(anthropic_key, openai_key) from a mapping, or a fixed refusal code."""
    for n in FORBIDDEN_NAMES:
        if environ.get(n):
            raise AssemblyRefused("OTHER_ROLE_CREDENTIAL_PRESENT")
    got = []
    for n in CREDENTIAL_NAMES.values():
        v = environ.get(n)
        if type(v) is not str or not v:
            raise AssemblyRefused("MISSING_PROVIDER_KEY")
        got.append(v)
    if got[0] == got[1]:
        raise AssemblyRefused("KEYS_NOT_DISTINCT")
    return tuple(got)


_SHAPES = {"ANTHROPIC_API_KEY": "sk-an" + "t-", "OPENAI_API_KEY": "sk-"}


def credential_metadata(environ):
    """Presence and shape of the two provider credentials, as booleans only. Values are never returned, logged or
    printed; the only names that appear are the fixed credential names. `ok` is True only when exactly the two provider
    keys are present, well-formed and distinct, and no other role's credential is in the environment."""
    forbidden = sorted(n for n in FORBIDDEN_NAMES if environ.get(n))
    meta = {}
    for n in CREDENTIAL_NAMES.values():
        v = environ.get(n)
        meta[n] = {"present": type(v) is str and bool(v),
                   "well_formed": type(v) is str and v.startswith(_SHAPES[n]) and len(v) >= 20 and v.strip() == v}
    a, o = (environ.get(n) for n in CREDENTIAL_NAMES.values())
    distinct = not (type(a) is str and a and a == o)
    return {"credentials": meta, "other_role_credentials_present": forbidden, "distinct": distinct,
            "ok": not forbidden and distinct and all(m["present"] and m["well_formed"] for m in meta.values())}


def build_runner(store, ledger, clock, pol, *, owner, anthropic_key, openai_key, github_get, sandbox, remote, checks,
                 gate_app, poster, anthropic_opener=None, openai_opener=None, **runner_kw):
    """github_get is the read-only `HttpGetTransport.get`. sandbox/remote/checks/poster are the reviewed P1 roles."""
    http = providers.ManagedAgentsHttp(anthropic_key, opener=anthropic_opener)
    uploader = snapshot.SourceUploader(http, github_get, agent.contains_secret)
    dev = providers.ManagedAgentsDeveloper(http, uploader, agent.build_specs, agent.check_outbound,
                                           start_cap_cents=runner_kw.get("dev_reserve", 60),
                                           revise_cap_cents=runner_kw.get("revise_reserve", 40))
    reviewer = providers.OpenAIReviewer(openai_key, opener=openai_opener)
    r = runner.Runner(store, ledger, clock, pol, owner=owner, dev=dev, api=http, sandbox=sandbox, reviewer=reviewer,
                      remote=remote, checks=checks, gate_app=gate_app, poster=poster, **runner_kw)
    return r, dev, uploader
