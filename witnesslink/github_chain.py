"""The witness chain on refs/heads/acc-state, as the witness service sees it. Adapted from the reviewed `witness/github_witness.py`
(P1F/P1I, never merged): the same pinned genesis, strict linear chain, create-commit plus NON-FORCED ref update (GitHub applies it
only as a fast-forward, so concurrent writers get one winner), exact-object check and read-back. Each entry is one commit with the
message `ACCW1 <gen> <digest>`. Anything unexpected is WitnessUnavailable, a lost race WitnessRejected; nothing is retried.

Independent of the coordinator's storage, not of the repository owner, who administers the rulesets."""
import hashlib
import json
import re
import urllib.error
import urllib.request
from calendar import timegm
from time import gmtime, strftime, strptime

from integration import config

from witness.protocol import WitnessRejected, WitnessUnavailable
from witness.recovery import Pin

BRANCH = "acc-state"
REF = f"refs/heads/{BRANCH}"
AUTHOR = {"name": "acc-witness-genesis", "email": "acc-witness-genesis@users.noreply.github.com", "date": "2026-12-19T00:00:00Z"}
GENESIS_MESSAGE = "ACC witness genesis v1"
GEN_MESSAGE = re.compile(r"ACCW1 ([1-9][0-9]{0,9}) ([0-9a-f]{64})")
HEX40 = re.compile(r"[0-9a-f]{40}")
ROOT = f"/repos/{config.REPO}/git"
REF_PATH = f"{ROOT}/refs/heads/{BRANCH}"
APP_C_ID = 6302535
RULESETS = ((30000468, ["creation", "update"], [(APP_C_ID, "Integration", "always")]),
            (30000415, ["deletion", "non_fast_forward"], []))


def _git_sha(kind, body):
    return hashlib.sha1(f"{kind} {len(body)}".encode() + b"\0" + body).hexdigest()  # noqa: S324  (git object id, not security)


TREE_SHA = _git_sha("tree", b"100644 GENESIS\0" + bytes.fromhex(_git_sha("blob", b"ACC witness genesis v1\n")))
GENESIS_SHA = _git_sha("commit", ("tree %s\nauthor %s\ncommitter %s\n\n%s" % (
    TREE_SHA, *2 * (f"{AUTHOR['name']} <{AUTHOR['email']}> {timegm(strptime(AUTHOR['date'], '%Y-%m-%dT%H:%M:%SZ'))} +0000",),
    GENESIS_MESSAGE)).encode())
PIN = Pin(config.REPO, REF, GENESIS_SHA, APP_C_ID)


def _iso(epoch):
    return strftime("%Y-%m-%dT%H:%M:%SZ", gmtime(epoch))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class WriteTransport:
    """api.github.com, exactly two writes: a witness commit on the genesis tree, and a fast-forward (never forced) of acc-state."""

    def __init__(self, opener=None):
        self._opener = opener or urllib.request.build_opener(_NoRedirect()).open

    @staticmethod
    def allowed(method, path, body):
        if method == "POST" and path == ROOT + "/commits":
            a = body.get("author")
            return (set(body) == {"message", "tree", "parents", "author", "committer"} and body["tree"] == TREE_SHA
                    and bool(GEN_MESSAGE.fullmatch(str(body["message"]))) and type(body["parents"]) is list
                    and len(body["parents"]) == 1 and bool(HEX40.fullmatch(str(body["parents"][0]))) and body["committer"] == a
                    and type(a) is dict and set(a) == {"name", "email", "date"} and a["name"] == AUTHOR["name"]
                    and a["email"] == AUTHOR["email"])
        return (method == "PATCH" and path == REF_PATH and set(body) == {"sha", "force"} and body["force"] is False
                and bool(HEX40.fullmatch(str(body["sha"]))))

    def request(self, method, path, bearer, body):
        """(status, parsed JSON); status 422 is returned for the lost fast-forward race. Errors never quote the request."""
        if not self.allowed(method, path, body) or not (type(bearer) is str and bearer.isascii() and bearer.isprintable()):
            raise WitnessUnavailable()
        req = urllib.request.Request("https://api.github.com" + path, data=json.dumps(body).encode(), method=method, headers={
            "Authorization": "Bearer " + bearer, "Accept": "application/vnd.github+json", "User-Agent": "acc-witness",
            "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with self._opener(req, timeout=15) as r:
                return r.status, json.loads(r.read(100_000))
        except urllib.error.HTTPError as e:
            if e.code == 422:
                return 422, None
            raise WitnessUnavailable() from None
        except (urllib.error.URLError, OSError, ValueError):
            raise WitnessUnavailable() from None


class GitHubChain:
    """attest / read_all / append, the independent-witness contract. `gh` is the read-only GitHub client, `identity()` raises
    unless the App installation is exactly the witness identity, `bearer()` returns a fresh App C token for one append."""

    def __init__(self, gh, writer, identity, bearer, clock):
        self.gh, self.t, self.identity, self.bearer, self.clock = gh, writer, identity, bearer, clock

    def _protected(self):
        """Both witness rulesets, read live. A response without the bypass list is a failure, never an empty list."""
        for number, rules, bypass in RULESETS:
            rs = self.gh.json(f"/repos/{config.REPO}/rulesets/{number}")
            if not (type(rs) is dict and rs.get("target") == "branch" and rs.get("enforcement") == "active"
                    and rs.get("conditions", {}).get("ref_name") == {"include": [REF], "exclude": []}
                    and sorted(r["type"] for r in rs.get("rules", [])) == rules and type(rs.get("bypass_actors")) is list
                    and [(b.get("actor_id"), b.get("actor_type"), b.get("bypass_mode")) for b in rs["bypass_actors"]] == bypass):
                raise WitnessUnavailable()

    def _head(self):
        ref = self.gh.json(f"{ROOT}/ref/heads/{BRANCH}")
        sha = ref["object"]["sha"]
        if ref.get("ref") != REF or not HEX40.fullmatch(str(sha)):
            raise WitnessUnavailable()
        return sha

    def _read(self):
        head, commits = self._head(), []
        for page in range(1, config.MAX_PAGES + 1):
            d = self.gh.json(f"/repos/{config.REPO}/commits?sha={head}&per_page={config.PAGE_SIZE}&page={page}")
            if type(d) is not list:
                raise WitnessUnavailable()
            commits += d
            if len(d) < config.PAGE_SIZE:
                break
        else:
            raise WitnessUnavailable()                                    # longer than the bound: never a partial chain
        if not commits or commits[0]["sha"] != head or len({c["sha"] for c in commits}) != len(commits):
            raise WitnessUnavailable()
        out = []
        for i, c in enumerate(commits):
            meta, parents = c["commit"], [p["sha"] for p in c["parents"]]
            who = [meta["author"], meta["committer"]]
            if meta["tree"]["sha"] != TREE_SHA or any((w["name"], w["email"]) != (AUTHOR["name"], AUTHOR["email"]) for w in who):
                raise WitnessUnavailable()
            if i == len(commits) - 1:
                if (c["sha"] != GENESIS_SHA or parents or meta["message"] != GENESIS_MESSAGE
                        or any(w["date"] != AUTHOR["date"] for w in who)):
                    raise WitnessUnavailable()
                break
            m = GEN_MESSAGE.fullmatch(meta["message"])
            if not m or parents != [commits[i + 1]["sha"]]:
                raise WitnessUnavailable()
            out.append((int(m.group(1)), m.group(2)))
        out.reverse()
        if [g for g, _ in out] != list(range(1, len(out) + 1)):
            raise WitnessUnavailable()
        return head, out

    def _closed(self, fn, *a):
        try:
            return fn(*a)
        except (WitnessRejected, WitnessUnavailable):
            raise
        except Exception:  # noqa: BLE001  (transport, shape and signing errors alike: unavailable, nothing quoted)
            raise WitnessUnavailable() from None

    def attest(self):
        self._closed(self.identity)
        self._closed(self._protected)
        return PIN

    def read_all(self):
        return self._closed(self._read)[1]

    def append(self, gen, digest):
        self._closed(self._append, gen, digest)

    def _append(self, gen, digest):
        if type(gen) is not int or type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise WitnessRejected()
        self._protected()
        head, have = self._read()
        if gen != len(have) + 1:
            raise WitnessRejected()
        when, message = self.clock(), f"ACCW1 {gen} {digest}"
        who = dict(AUTHOR, date=_iso(when))
        bearer = self.bearer()
        status, c = self.t.request("POST", f"{ROOT}/commits", bearer,
                                   {"message": message, "tree": TREE_SHA, "parents": [head], "author": who, "committer": who})
        line = f"{AUTHOR['name']} <{AUTHOR['email']}> {when} +0000"
        sha = _git_sha("commit", f"tree {TREE_SHA}\nparent {head}\nauthor {line}\ncommitter {line}\n\n{message}".encode())
        if status != 201 or c.get("sha") != sha:                          # the exact object, before any ref can point at it
            raise WitnessUnavailable()
        self._protected()
        status, r = self.t.request("PATCH", REF_PATH, bearer, {"sha": sha, "force": False})
        if status == 422:
            raise WitnessRejected()                                       # not a fast-forward: another writer won
        if status != 200 or r.get("ref") != REF or r.get("object", {}).get("sha") != sha:
            raise WitnessUnavailable()
        if self._read() != (sha, have + [(gen, digest)]):
            raise WitnessUnavailable()
        self._protected()
