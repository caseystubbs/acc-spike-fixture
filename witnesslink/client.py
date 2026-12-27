"""The coordinator's side of the wire: the independent-witness contract over one authenticated endpoint. Holds only the client
key. No cache, no retry, no redirect, no proxy; any doubt is WitnessUnavailable (the outcome of an append is then unknown)."""
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.request

from witness import wire
from witness.protocol import WitnessRejected, WitnessUnavailable
from witness.recovery import Pin

URL = re.compile(r"http://(127\.0\.0\.1|[a-z0-9-]{1,63}\.railway\.internal):[0-9]{1,5}")
TIMEOUT = 120                                                             # an append is several GitHub calls in the service


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class WitnessClient:
    def __init__(self, url, client_key, clock=time.time, timeout=TIMEOUT):
        if not URL.fullmatch(url):
            raise ValueError("BAD_WITNESS_URL")
        self._url, self._k, self.clock, self.timeout = url + wire.PATH, client_key, clock, timeout
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()).open

    def __repr__(self):
        return "WitnessClient"

    def _call(self, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        when, nonce = str(int(self.clock())), os.urandom(16).hex()
        req = urllib.request.Request(self._url, data=body, method="POST", headers={
            "X-ACC-Time": when, "X-ACC-Nonce": nonce, "X-ACC-MAC": wire.mac(self._k, "acc-req", "1", when, nonce, body=body)})
        try:
            try:
                with self._open(req, timeout=self.timeout) as r:
                    status, headers, raw = r.status, r.headers, r.read(wire.MAX_RESPONSE + 1)
            except urllib.error.HTTPError as e:
                status, headers, raw = e.code, e.headers, e.read(wire.MAX_RESPONSE + 1)
            want = wire.mac(self._k, "acc-res", "1", nonce, str(status), body=raw)
            if not hmac.compare_digest(want, headers.get("X-ACC-MAC", "")):
                raise WitnessUnavailable()                                # not from the key holder, or not for this request
            if status == 409:
                raise WitnessRejected()
            if status != 200:
                raise WitnessUnavailable()
            return json.loads(raw)
        except (WitnessRejected, WitnessUnavailable):
            raise
        except Exception:  # noqa: BLE001
            raise WitnessUnavailable() from None

    def attest(self):
        got = self._call({"op": "attest"}).get("pin")
        if type(got) is not list or len(got) != 4:
            raise WitnessUnavailable()
        return Pin(*got)

    def read_all(self):
        got = self._call({"op": "read"}).get("entries")
        if type(got) is not list or not all(type(e) is list and len(e) == 2 and type(e[0]) is int and type(e[1]) is str for e in got):
            raise WitnessUnavailable()
        return [(g, d) for g, d in got]

    def append(self, gen, digest):
        self._call({"op": "append", "gen": gen, "digest": digest})

    def recover(self, grant):
        self._call({"op": "recover", "grant": grant})
