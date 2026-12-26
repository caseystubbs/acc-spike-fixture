"""Private coordinator process. `init` (once, migration role) creates the schema, the restricted runtime role and the anchor;
`serve` polls GitHub read-only and dispatches queued jobs. Prints fixed codes and job ids only, never a URL or a secret."""
import os
import re
import sys
import time

from acc import anchor, dispatch, pgstore, pgwitness, runner, store
from acc.agent import AdapterDenied
from acc.policy import load_policy
from integration import config, http

ROLE, SCHEMA = "acc_runtime", "coord"
LIMITS = store.Limits(300, 400, 20, (("anthropic", 300), ("openai", 100)))          # cents; nothing can be spent while gated
INTERVAL_SECONDS = 60


class Clock:
    def now(self):
        return int(time.time())


def _connector(url):
    import psycopg                                                # only this process needs the driver
    # the encoding is pinned: on an SQL_ASCII server the driver would otherwise return text as bytes
    return lambda: psycopg.connect(url, autocommit=True, connect_timeout=10, client_encoding="utf8")


def init(migration_url, runtime_password, anchor_path, connect=None):
    """Refuses a second run: an existing anchor, schema or role is an error, never something to overwrite."""
    from psycopg import sql
    if os.path.exists(anchor_path):
        raise AdapterDenied("ANCHOR_EXISTS")
    connect = connect or _connector(migration_url)

    def in_schema():
        c = connect()
        c.execute(f"set search_path = {SCHEMA}")
        return c
    with connect() as admin:
        if admin.execute("select 1 from pg_namespace where nspname=%s union select 1 from pg_roles where rolname=%s",
                         (SCHEMA, ROLE)).fetchone():
            raise AdapterDenied("ALREADY_INITIALISED")
        admin.execute(f"create schema {SCHEMA}")
        admin.execute(sql.SQL("create role {} login password {}").format(sql.Identifier(ROLE), sql.Literal(runtime_password)))
    pgwitness.migrate(in_schema, LIMITS)
    with connect() as admin:
        for statement in pgwitness.runtime_grants(SCHEMA, ROLE):
            admin.execute(statement)
    digest = pgstore.read_provenance(in_schema)["digest"]
    anchor.VolumeAnchor.initialise(anchor_path, digest)
    return digest


def open_store(connect, anchor_path, digest):
    s = pgwitness.WitnessedPgStore(connect, LIMITS, anchor.VolumeAnchor(anchor_path, digest), provenance_digest=digest)
    halt = s.start(provenance_attested=True)                      # the pinned digest and the anchor are the attestation
    return s, halt


def build_runner(s, pol):
    off = dispatch.OFF
    return runner.Runner(s, pgwitness.WitnessedLedger(s), Clock(), pol, owner="coordinator", dev=off, api=off, sandbox=off,
                         reviewer=off, remote=off, checks=off, gate_app=config.WORKER_APP_ID, poster=off)


def issue_list(text):
    """The only issues this process may dispatch. There is no "all": a job outside the list is left untouched."""
    if not re.fullmatch(r"[1-9][0-9]{0,8}(,[1-9][0-9]{0,8}){0,9}", text):
        raise AdapterDenied("BAD_ISSUE_LIST")
    return tuple(sorted({int(n) for n in text.split(",")}))


def cycle(r, read, pol, issues):
    for job_id, outcome, code in dispatch.dispatch(r, dispatch.queued(read, pol, config.REPO, issues)):
        print(f"acc-coordinator: {job_id} {outcome} {code}", flush=True)


def serve(env):
    pol = load_policy()
    issues = issue_list(env["ACC_DISPATCH_ISSUES"])                # checked before anything is opened
    s, halt = open_store(_connector(env["ACC_DATABASE_URL"]), env["ACC_ANCHOR_PATH"], env["ACC_PROVENANCE_SHA256"])
    print(f"acc-coordinator: started halt={halt or 'none'} effects=denied issues={",".join(map(str, issues))}", flush=True)
    read = http.GitHubRead(http.HttpGetTransport(env["ACC_READONLY_TOKEN"]))
    r = build_runner(s, pol)
    while True:
        try:
            cycle(r, read, pol, issues)
        except http.TransportError as e:
            print(f"acc-coordinator: read failed {e}", flush=True)
        except AdapterDenied as e:
            print(f"acc-coordinator: denied {e.code}", flush=True)
            if e.code in (pgstore.LOST, "COMMIT_UNCERTAIN"):
                return 1                                          # restart: the next start reconciles against the anchor
        time.sleep(INTERVAL_SECONDS)


def main(argv, env):
    try:
        if argv[1:] == ["init"]:
            digest = init(env["ACC_MIGRATION_DATABASE_URL"], env["ACC_RUNTIME_PASSWORD"], env["ACC_ANCHOR_PATH"])
            print(f"acc-coordinator: initialised ACC_PROVENANCE_SHA256={digest}")
            return 0
        if argv[1:] == ["serve"]:
            return serve(env)
        print("usage: python -m deploy.coordinator init|serve")
        return 2
    except KeyError as e:
        print(f"acc-coordinator: missing setting {e.args[0]}")
        return 2
    except AdapterDenied as e:
        print(f"acc-coordinator: denied {e.code}")
        return 1
    except Exception as e:  # noqa: BLE001  a driver error may quote the connection string: print the type only
        print(f"acc-coordinator: error {type(e).__name__}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv, os.environ))
