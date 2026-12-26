"""The witness service: the only process holding the App C key. One authenticated endpoint with four operations (attest, read,
append, recover), one request at a time. It signs nothing on request and cannot be told a ref, a path or a message: an append is
exactly head+1 on the pinned chain. Listens on the private network only; never give it a public domain.

`python -B -m witnesslink.service serve`   run the service
`python -B -m witnesslink.service hold`    operator, inside this service's environment: stop all admission, for good
`python -B -m witnesslink.service grant GEN HEAD_SHA256 MINUTES`   the recovery authority signs one grant, offline"""
import errno
import hmac
import json
import os
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from witness import wire
from witness.protocol import GENESIS, WitnessRejected, WitnessUnavailable


class Service:
    def __init__(self, chain, client_key, recovery_key, clock=time.time):
        if client_key == recovery_key:
            raise ValueError("KEYS_NOT_SEPARATE")
        self.chain, self._k, self._r, self.clock, self._seen = chain, client_key, recovery_key, clock, {}

    def authenticate(self, when, nonce, given, body):
        """The nonce if the request is authentic, fresh and not seen before, else None."""
        now = self.clock()
        self._seen = {n: t for n, t in self._seen.items() if t > now - 2 * wire.SKEW}
        if not (when.isdigit() and len(nonce) == 32 and nonce.isalnum() and nonce.isascii() and given.isascii()):
            return None
        if not hmac.compare_digest(wire.mac(self._k, "acc-req", "1", when, nonce, body=body), given):
            return None
        if abs(now - int(when)) > wire.SKEW or nonce in self._seen:
            return None
        self._seen[nonce] = now
        return nonce

    def answer(self, body):
        """(status, object) for an authenticated request."""
        try:
            req = json.loads(body)
            op = req["op"]
            if op == "attest" and set(req) == {"op"}:
                pin = self.chain.attest()
                return 200, {"pin": [pin.repo, pin.ref, pin.genesis, pin.writer_app_id]}
            if op == "read" and set(req) == {"op"}:
                return 200, {"entries": self.chain.read_all()}
            if op == "append" and set(req) == {"op", "gen", "digest"}:
                have = self.chain.read_all()
                if have and req["digest"] == wire.recover_digest(*have[-1]):
                    return 409, {"error": "REJECTED"}                     # a recovery entry only ever comes from a grant
                self.chain.append(req["gen"], req["digest"])
                return 200, {}
            if op == "recover" and set(req) == {"op", "grant"}:
                target = wire.grant_target(self._r, req["grant"], self.clock())
                have = self.chain.read_all()
                if target is None or not have or have[-1] != target or wire.held(have):
                    return 409, {"error": "REJECTED"}                     # forged, expired, used, or a hold stands
                self.chain.attest()
                self.chain.append(target[0] + 1, wire.recover_digest(*target))
                return 200, {}
            return 400, {"error": "BAD_REQUEST"}
        except WitnessRejected:
            return 409, {"error": "REJECTED"}
        except WitnessUnavailable:
            return 503, {"error": "UNAVAILABLE"}
        except Exception:  # noqa: BLE001  (never a partial or descriptive answer)
            return 503, {"error": "UNAVAILABLE"}


class _Server(HTTPServer):
    def handle_error(self, request, client_address):
        pass                                                              # a caller that went away: nothing to print

    def server_bind(self):
        if self.address_family == socket.AF_INET6:                        # the private network is IPv6; accept IPv4 too
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def server(service, host, port):
    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *a):
            pass                                                          # no request line or header is ever logged

        def _send(self, status, body, nonce=None):
            self.send_response(status)
            if nonce:
                self.send_header("X-ACC-MAC", wire.mac(service._k, "acc-res", "1", nonce, str(status), body=body))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = self.headers.get("Content-Length", "")
            if self.path != wire.PATH or not length.isdigit() or int(length) > wire.MAX_REQUEST:
                return self._send(400, b"")
            body = self.rfile.read(int(length))
            nonce = service.authenticate(self.headers.get("X-ACC-Time", ""), self.headers.get("X-ACC-Nonce", ""),
                                         self.headers.get("X-ACC-MAC", ""), body)
            if nonce is None:
                return self._send(401, b"")
            status, obj = service.answer(body)
            self._send(status, json.dumps(obj, separators=(",", ":")).encode(), nonce)

    class Bound(_Server):
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
    return Bound((host, port), Handler)


def hold(chain, tries=5):
    """True once a hold is read back from the chain. A writer that takes the generation first is followed, at most `tries` times;
    what was written is decided by reading, never assumed."""
    chain.attest()
    for _ in range(tries):
        have = chain.read_all()
        if wire.held(have):
            return True
        head = have[-1][1] if have else GENESIS
        try:
            chain.append(len(have) + 1, wire.hold_digest(len(have), head))
        except (WitnessRejected, WitnessUnavailable):
            pass
    return wire.held(chain.read_all())


def github_chain(env):
    """The real wiring. The App C key never leaves this process; signing code is imported only here."""
    from integration import config, http
    from signing import tokens as st

    from .github_chain import APP_C_ID, GitHubChain, WriteTransport
    clock = lambda: int(time.time())
    client = st.InstallationClient("C", APP_C_ID, 194973690, env["ACC_APP_C_PRIVATE_KEY"].encode(), st.BoundedTransport(), clock)
    assert config.APP_C_PERMISSIONS == {"contents": "write", "metadata": "read"}
    return GitHubChain(http.GitHubRead(http.HttpGetTransport(env["ACC_READONLY_TOKEN"])), WriteTransport(),
                        client.verify_installation,
                       lambda: client.mint_token().authorization_header()["Authorization"][len("Bearer "):], clock)


def github_service(env):
    return Service(github_chain(env), wire.key(env["ACC_WITNESS_KEY"]), wire.key(env["ACC_RECOVERY_KEY"]))


def main(argv, env):
    if argv[1:] == ["hold"]:
        try:
            done = hold(github_chain(env))
        except Exception:  # noqa: BLE001  whatever failed, the operator must not think the hold stands
            done = False
        print("acc-witness: hold recorded" if done else "acc-witness: hold NOT recorded")
        return 0 if done else 1
    try:
        if argv[1:] == ["serve"]:
            svc, port = github_service(env), int(env.get("PORT", "8080"))
            try:
                srv = server(svc, "::", port)
            except OSError as e:
                if e.errno != errno.EAFNOSUPPORT:                         # only a host with no IPv6 at all
                    raise
                srv = server(svc, "0.0.0.0", port)
            print("acc-witness: serving", flush=True)
            srv.serve_forever()
        if len(argv) == 5 and argv[1] == "grant":
            gen, head, minutes = int(argv[2]), argv[3], int(argv[4])
            if not (0 < minutes * 60 <= wire.GRANT_MAX_TTL):
                raise ValueError("BAD_TTL")
            print(wire.sign_grant(wire.key(env["ACC_RECOVERY_KEY"]), gen, head, int(time.time()) + minutes * 60))
            return 0
        print("usage: python -m witnesslink.service serve | hold | grant GEN HEAD MINUTES")
        return 2
    except KeyError as e:
        print(f"acc-witness: missing setting {e.args[0]}")
        return 2
    except Exception as e:  # noqa: BLE001  (class name only: a message could quote a setting)
        print(f"acc-witness: error {type(e).__name__}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv, os.environ))
