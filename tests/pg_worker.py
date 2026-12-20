"""TEST ONLY. One OS process of the two-process conformance tests: `python -m tests.pg_worker SOCKDIR DB OPJSON GATEFILE`. It waits for
the gate file (so both processes start together), runs one store operation and prints one JSON line with the result or fixed code."""
import json
import os
import sys
import time

from acc import pgstore, store
from acc.agent import AdapterDenied
from tests import pg_local as pl

LIM = store.Limits(*json.loads(os.environ["ACC_TEST_LIMITS"])[:3], tuple(map(tuple, json.loads(os.environ["ACC_TEST_LIMITS"])[3])))


def main(sock, db, op, gate):
    o = json.loads(op)
    if os.environ.get("ACC_TEST_WITNESS"):
        from acc import pgwitness
        from witness import protocol as wp
        s = pgwitness.WitnessedPgStore(lambda: pl.Connection(sock, db), LIM, wp.LocalWitness(os.environ["ACC_TEST_WITNESS"]))
        s.start(True)
    else:
        s = pgstore.PgStore(lambda: pl.Connection(sock, db), LIM)
    while not os.path.exists(gate):
        time.sleep(0.005)
    try:
        if o["op"] == "claim":
            r = s.claim(o["job"], o["idem"], o["owner"], o["now"], contract_sha256="a" * 64, timeout_seconds=600, budget_cents=o["budget"])
            out = {"ok": [r.owner, r.epoch]}
        elif o["op"] == "attempt":
            s.attempt(store.Lease(o["job"], o["owner"], o["epoch"]), o["now"], "develop", o["key"], provider="anthropic", cents=o["cents"])
            out = {"ok": True}
        elif o["op"] == "acquire":
            r = s.acquire(o["job"], o["owner"], o["now"], "a" * 64)
            out = {"ok": [r.owner, r.epoch]}
        else:
            out = {"error": "BAD_OP"}
    except AdapterDenied as d:
        out = {"error": d.code}
    s.close()
    print(json.dumps(out))


if __name__ == "__main__":
    main(*sys.argv[1:5])
