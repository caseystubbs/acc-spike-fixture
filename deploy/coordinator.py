"""Private coordinator process. `init` (once, migration role) creates the schema, the restricted runtime role and the anchor;
`adopt` (once, operator) puts the existing ledger on the independent witness; `serve` polls GitHub read-only and dispatches
queued jobs. Prints fixed codes, job ids and chain heads only, never a URL or a secret."""
import os
import re
import signal
import sys
import threading
import time

from acc import anchor, dispatch, pgstore, pgwitness, runner, store
from acc.agent import AdapterDenied
from acc.policy import load_policy
from integration import config, http
from witness import recovery, wire
from witnesslink import client

ROLE, SCHEMA = "acc_runtime", "coord"
LIMITS = store.Limits(300, 400, 20, (("anthropic", 300), ("openai", 100)))          # cents; nothing can be spent while gated
INTERVAL_SECONDS = 60
# the only independent witness this process accepts: the protected branch, its genesis and its single writer App
PIN = recovery.Pin(config.REPO, "refs/heads/acc-state", "0c943003ed8711a9c5f53a0b1af365a21743722a", 6302535)


FORBIDDEN = ("ACC_APP_C_PRIVATE_KEY", "ACC_APP_B_PRIVATE_KEY", "ACC_RECOVERY_KEY")


def independent_witness(env):
    """The witness service, if both settings are present. This process never holds the App key or the recovery key."""
    if any(k in env for k in FORBIDDEN):
        raise AdapterDenied("SIGNING_MATERIAL_PRESENT")
    if "ACC_WITNESS_URL" not in env or "ACC_WITNESS_KEY" not in env:
        return None
    try:
        return client.WitnessClient(env["ACC_WITNESS_URL"], wire.key(env["ACC_WITNESS_KEY"]))
    except ValueError:
        raise AdapterDenied("BAD_WITNESS_SETTINGS") from None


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


def open_store(connect, anchor_path, digest, external=None, grant=None):
    """Without an independent witness the store opens but admits nothing: the anchor and digest restore with the database."""
    witness = anchor.VolumeAnchor(anchor_path, digest)
    if external is not None:
        witness = recovery.RecoveryWitness(external, PIN, witness)
    s = pgwitness.WitnessedPgStore(connect, LIMITS, witness, provenance_digest=digest)
    return s, s.start(grant=grant)


def adopt(env):
    external = independent_witness(env)
    if external is None:
        print("acc-coordinator: denied RECOVERY_WITNESS_NOT_CONFIGURED")
        return 1
    digest = env["ACC_PROVENANCE_SHA256"]
    witness = recovery.RecoveryWitness(external, PIN, anchor.VolumeAnchor(env["ACC_ANCHOR_PATH"], digest))
    s = pgwitness.WitnessedPgStore(_connector(env["ACC_DATABASE_URL"]), LIMITS, witness, provenance_digest=digest)
    try:
        s.adopt()
    finally:
        s.close()
    print("acc-coordinator: adopted")
    return 0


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


def run(s, read, pol, issues, stop):
    """Poll until asked to stop, then seal the session so that the next start can be admitted."""
    r = build_runner(s, pol)
    while not stop.is_set():
        try:
            cycle(r, read, pol, issues)
        except http.TransportError as e:
            print(f"acc-coordinator: read failed {e}", flush=True)
        except AdapterDenied as e:
            print(f"acc-coordinator: denied {e.code}", flush=True)
            if e.code in (pgstore.LOST, "COMMIT_UNCERTAIN"):
                return 1                                          # unsealed: stays stopped until independently recovered
        stop.wait(INTERVAL_SECONDS)
    try:
        s.seal()
    except AdapterDenied as e:
        print(f"acc-coordinator: not sealed {e.code}", flush=True)
        return 1
    print("acc-coordinator: sealed", flush=True)
    return 0


def serve(env):
    pol = load_policy()
    issues = issue_list(env["ACC_DISPATCH_ISSUES"])                # checked before anything is opened
    database, anchor_path, digest, token = (env[k] for k in ("ACC_DATABASE_URL", "ACC_ANCHOR_PATH",
                                                             "ACC_PROVENANCE_SHA256", "ACC_READONLY_TOKEN"))
    external = independent_witness(env)
    if external is None:
        print("acc-coordinator: denied RECOVERY_WITNESS_NOT_CONFIGURED")
        return 1
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    s, halt = open_store(_connector(database), anchor_path, digest, external, env.get("ACC_RECOVERY_GRANT"))
    print(f"acc-coordinator: started halt={halt or 'none'} effects=denied issues={",".join(map(str, issues))}", flush=True)
    if halt:
        if halt == "UNSEALED_SESSION":                             # what the recovery authority signs, after checking for stops
            print(f"acc-coordinator: recovery head {s.head[0]} {s.head[1]}", flush=True)
        return 1
    return run(s, http.GitHubRead(http.HttpGetTransport(token)), pol, issues, stop)


def main(argv, env):
    try:
        if argv[1:] == ["init"]:
            digest = init(env["ACC_MIGRATION_DATABASE_URL"], env["ACC_RUNTIME_PASSWORD"], env["ACC_ANCHOR_PATH"])
            print(f"acc-coordinator: initialised ACC_PROVENANCE_SHA256={digest}")
            return 0
        if argv[1:] == ["serve"]:
            return serve(env)
        if argv[1:] == ["adopt"]:
            return adopt(env)
        print("usage: python -m deploy.coordinator init|adopt|serve")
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
