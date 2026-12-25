"""TEST ONLY. A disposable local PostgreSQL (unix socket only, no network, fsync off) and a minimal DB-API-style connection over one
persistent `psql` process, so the PostgreSQL adapter can be exercised without installing a driver or touching any service. If a
server cannot be started here, `start()` returns None and the conformance tests are reported as skipped (UNRUN), never as passed."""
import json
import os
from decimal import Decimal
import shutil
import subprocess
import tempfile

BIN = "/usr/lib/postgresql/16/bin"
END = "__ACC_END__"


class PgError(Exception):
    pass


def _as_pg(cmd):
    return ["runuser", "-u", "postgres", "--"] + cmd if os.geteuid() == 0 else cmd


def start():
    if not os.path.exists(f"{BIN}/initdb") or not shutil.which("psql"):
        return None
    d = tempfile.mkdtemp(prefix="accpg.")
    try:
        os.chmod(d, 0o755)
        if os.geteuid() == 0:
            shutil.chown(d, "postgres")
        r = subprocess.run(_as_pg([f"{BIN}/initdb", "-D", f"{d}/data", "-A", "trust", "-U", "postgres"]), capture_output=True)
        if r.returncode:
            raise OSError("initdb")
        r = subprocess.run(_as_pg([f"{BIN}/pg_ctl", "-D", f"{d}/data", "-o", f"-c listen_addresses='' -c unix_socket_directories={d} -c fsync=off",
                                   "-w", "-l", f"{d}/log", "start"]), capture_output=True)
        if r.returncode:
            raise OSError("pg_ctl")
        return d
    except Exception:  # noqa: BLE001
        shutil.rmtree(d, ignore_errors=True)
        return None


def stop(d):
    subprocess.run(_as_pg([f"{BIN}/pg_ctl", "-D", f"{d}/data", "-m", "immediate", "stop"]), capture_output=True)
    shutil.rmtree(d, ignore_errors=True)


def literal(v):
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str) and "\0" not in v:
        return "'" + v.replace("'", "''") + "'"
    raise PgError("unsupported parameter")


class Cursor:
    def __init__(self, conn):
        self._c, self.description, self.rowcount, self._rows = conn, None, -1, []

    def execute(self, sql, args=()):
        parts = sql.split("%s")
        if len(parts) - 1 != len(args):
            raise PgError("parameter count")
        text = parts[0] + "".join(literal(a) + p for a, p in zip(args, parts[1:]))
        head = text.lstrip().lower()
        if head.startswith(("select", "with")):
            out = self._c.run(f"select coalesce(json_agg(row_to_json(t)), '[]'::json) from ({text}) t;")
            rows = json.loads(out)
            self._rows = [list(r.values()) for r in rows]
            self.description = None
            if rows:
                self.description = [(k,) for k in rows[0]]
            self.rowcount = len(rows)
        elif head.startswith(("update", "insert", "delete")):
            out = self._c.run(f"with u as ({text} returning 1) select count(*) from u;")
            self._rows, self.description, self.rowcount = [], None, int(out)
        else:
            self._c.run(text + ";", expect_rows=False)
            self._rows, self.description, self.rowcount = [], None, -1
        return self

    def fetchall(self):
        return self._rows


class Connection:
    autocommit = True

    def __init__(self, sockdir, db="postgres"):
        self._p = subprocess.Popen(["psql", "-X", "-q", "-A", "-t", "-h", sockdir, "-U", "postgres", "-d", db], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)

    def run(self, sql, expect_rows=True):
        self._p.stdin.write(sql.replace("\n", " ") + f"\n\\echo {END}\n")
        self._p.stdin.flush()
        lines = []
        while True:
            line = self._p.stdout.readline()
            if not line:
                raise PgError("psql exited")
            if line.strip() == END:
                break
            lines.append(line.rstrip("\n"))
        err = [x for x in lines if x.startswith(("ERROR:", "FATAL:"))]
        if err:
            raise PgError(err[0])
        return "\n".join(lines) if expect_rows else ""

    def cursor(self):
        return Cursor(self)

    def close(self):
        try:
            self._p.stdin.close()
            self._p.wait(timeout=10)
            self._p.stdout.close()
        except Exception:  # noqa: BLE001
            self._p.kill()


class DriverShaped:
    """What a real driver does that the psql JSON shim does not: SUM(bigint) comes back as Decimal. Wraps a Connection."""
    autocommit = True

    def __init__(self, inner, convert=None):
        self._i = inner
        self._convert = convert or (lambda v: Decimal(v))

    def cursor(self):
        from decimal import Decimal  # noqa: F401
        cur, conv = self._i.cursor(), self._convert

        class C:
            description = None
            rowcount = -1
            _sum = False

            def execute(c, sql, args=()):
                cur.execute(sql, args)
                c.description, c.rowcount, c._sum = cur.description, cur.rowcount, "sum(" in sql.lower()
                return c

            def fetchall(c):
                rows = cur.fetchall()
                if not c._sum:
                    return rows
                return [tuple(conv(v) if isinstance(v, (int, Decimal)) and not isinstance(v, bool) else v for v in r) for r in rows]
        return C()

    def close(self):
        self._i.close()


_SHARED = []


def shared():
    """One disposable server per test process, started on first use and stopped at exit; None if it cannot be started (tests skip)."""
    import atexit
    if not _SHARED:
        d = start()
        _SHARED.append(d)
        if d:
            atexit.register(stop, d)
    return _SHARED[0]


# The same suites against the real driver: ACC_PG_DRIVER=psycopg swaps the shim for psycopg over the same disposable unix socket.
# The wrappers only give psycopg the shim's test surface (patchable execute, psql-style run() text, PgError); results are the driver's.
def _text(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "t" if v else "f"
    return json.dumps(v) if isinstance(v, (list, dict)) else str(v)


class _RealCursor:
    def __init__(self, cur):
        self._c = cur

    def execute(self, sql, args=()):
        self._c.execute(sql, tuple(args))
        return self

    def fetchall(self):
        return [list(r) for r in self._c.fetchall()]

    @property
    def description(self):
        return self._c.description

    @property
    def rowcount(self):
        return self._c.rowcount


if os.environ.get("ACC_PG_DRIVER") == "psycopg":
    import psycopg  # noqa: E402  test-only; never imported by runtime code

    class Connection:  # noqa: F811
        autocommit = True

        def __init__(self, sockdir, db="postgres", user="postgres"):
            self._c = psycopg.connect(host=sockdir, user=user, dbname=db, autocommit=True)

        def cursor(self):
            return _RealCursor(self._c.cursor())

        def run(self, sql, expect_rows=True):
            try:
                cur = self._c.execute(sql)
                if not (expect_rows and cur.description):
                    return ""
                return "\n".join("|".join(_text(v) for v in r) for r in cur.fetchall())
            except psycopg.Error as e:
                raise PgError(str(e)) from None

        def close(self):
            self._c.close()
