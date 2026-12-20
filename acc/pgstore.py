"""P2A (offline): the same coordinator store, on PostgreSQL. `PgStore` is `acc.store.Store` with a different engine: every rule
(claim once, idempotent attempts, budget reservation, fenced lease and takeover, sticky halt, cancellation, clock high-water) is the
same code; only the transaction and a few SQL spellings change. Writers are serialized by one transaction-scoped advisory lock taken
first in every write transaction, so the guarantees equal SQLite's single-writer lock and hold across processes.

The connection is injected (`connect()` returns an autocommit DB-API connection whose paramstyle is `%s`). No driver is imported and
no host, credential or service is named here; choosing and pinning a driver, and provisioning the database, are separate owner
decisions. This module issues no external effect and does not touch the production effect gate."""
import hashlib
import json
import re
from contextlib import contextmanager

from . import store as _store
from .agent import AdapterDenied, _need

LOCK_KEY = 0x41434301                      # one advisory lock key for this coordinator's write transactions
_SCHEMA = _store._SCHEMA.replace(" integer", " bigint").replace(
    "create table if not exists auths(", "create table if not exists auths(seq bigserial, ")
SCHEMA_SHA256 = hashlib.sha256(_SCHEMA.encode()).hexdigest()


def _translate(sql):
    sql = sql.replace("uncertain=(provider!='none')", "uncertain=(case when provider!='none' then 1 else 0 end)")
    sql = sql.replace("order by rowid desc", "order by seq desc")
    m = re.match(r"\s*insert or replace into meta values\(('[a-z]+'), \?\)\s*$", sql)
    if m:
        return f"insert into meta values({m.group(1)}, %s) on conflict(key) do update set value=excluded.value"
    m = re.match(r"\s*insert or ignore into (\w+) values\(\?\)\s*$", sql)
    if m:
        return f"insert into {m.group(1)} values(%s) on conflict do nothing"
    return sql.replace("?", "%s")


class _Row(dict):
    def __getitem__(self, k):
        return super().__getitem__(k) if isinstance(k, str) else list(self.values())[k]


class _Result:
    def __init__(self, cur):
        names = [d[0] for d in (cur.description or ())]
        self._rows = [_Row(zip(names, r)) for r in cur.fetchall()] if names else []
        self.rowcount = cur.rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return self._rows


class _Conn:
    """The tiny surface Store uses: execute(sql, args) -> result with fetchone/fetchall/rowcount."""

    def __init__(self, raw):
        self._raw = raw

    def execute(self, sql, args=()):
        if sql.strip().lower() == "pragma journal_mode=wal":
            return _Result(_NoCursor())
        cur = self._raw.cursor()
        cur.execute(_translate(sql), tuple(args))
        return _Result(cur)

    def executescript(self, script):
        for stmt in [s.strip() for s in script.split(";") if s.strip()]:
            self.execute(stmt)

    def close(self):
        self._raw.close()


class _NoCursor:
    description, rowcount = None, 0

    def fetchall(self):
        return []


class PgStore(_store.Store):
    def __init__(self, connect, limits):
        self._db = _Conn(connect())
        try:
            self._db.execute("begin")
            self._db.execute("select pg_advisory_xact_lock(%s)" % LOCK_KEY)
            self._db.executescript(_SCHEMA)
            self._db.execute("commit")
        except BaseException:
            self._safe_rollback()
            self._db.close()
            raise
        self.limits = limits
        try:
            with self._tx() as db:  # limits and the provenance id are persistent: a restart cannot loosen them
                row = db.execute("select value from meta where key='limits'").fetchone()
                if row is None:
                    db.execute("insert into meta values('limits', ?)", (limits.canonical(),))
                    db.execute("insert into meta values('provenance_id', ?)", (_fresh_id(db),))
                else:
                    _need(row[0] == limits.canonical(), "LIMITS_CHANGED")
        except BaseException:
            self._db.close()
            raise

    def _safe_rollback(self):
        try:
            self._db.execute("rollback")
        except Exception:  # noqa: BLE001
            pass

    @contextmanager
    def _tx(self):
        self._db.execute("begin")
        try:
            self._db.execute("select pg_advisory_xact_lock(%s)" % LOCK_KEY)   # every writer waits here; statements then see the latest commit
            yield self._db
        except BaseException:
            self._safe_rollback()
            raise
        self._db.execute("commit")


def _fresh_id(db):
    return db.execute("select md5(random()::text || clock_timestamp()::text) || md5(random()::text)").fetchone()[0]


def read_provenance(connect):
    """Strictly read-only. Returns what identifies THIS coordinator database, or raises if it is not one. `digest` is stable (it does
    not move with jobs or spend) and is what an owner can pin as the storage provenance evidence. A copy restored from an older
    state has the same digest, so rollback is still NOT detectable here: that needs the witness (see the checklist)."""
    try:
        raw = connect()
    except Exception:  # noqa: BLE001
        _need(False, "NOT_A_COORDINATOR_DATABASE")
    try:
        c = _Conn(raw)
        c.execute("begin read only")
        try:
            meta = {r["key"]: r["value"] for r in c.execute("select key, value from meta").fetchall()}
            _need("provenance_id" in meta and "limits" in meta, "NOT_A_COORDINATOR_DATABASE")
            counts = {t: c.execute(f"select count(*) from {t}").fetchone()[0] for t in ("jobs", "attempts", "auths", "cancels")}
            halts = c.execute("select count(*) from jobs where halt is not null").fetchone()[0]
            uncertain = c.execute("select count(*) from attempts where uncertain=1").fetchone()[0]
        except AdapterDenied:
            raise
        except Exception:  # noqa: BLE001  (a foreign or damaged schema is not a coordinator database)
            _need(False, "NOT_A_COORDINATOR_DATABASE")
        finally:
            try:
                c.execute("rollback")
            except Exception:  # noqa: BLE001
                pass
    finally:
        raw.close()
    digest = hashlib.sha256(json.dumps({"provenance_id": meta["provenance_id"], "schema_sha256": SCHEMA_SHA256,
                                        "limits": meta["limits"]}, sort_keys=True).encode()).hexdigest()
    return {"digest": digest, "provenance_id": meta["provenance_id"], "schema_sha256": SCHEMA_SHA256, "limits": meta["limits"],
            "clock_high_water": int(meta.get("clock", 0)), "counts": counts, "halted_jobs": halts, "uncertain_attempts": uncertain}
