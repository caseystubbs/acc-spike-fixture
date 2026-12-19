"""The real witness source for the protocol, on the protected branch refs/heads/acc-state (written only by App C, with a
sole-writer ruleset and a deletion/non-fast-forward ruleset). Each witness entry is ONE commit on top of the verified genesis,
carrying the genesis marker tree and the message `ACCW1 <gen> <digest>`. An append is a create-commit POST with the current head
as its only parent, then a NON-FORCED ref PATCH: GitHub applies it only as a fast-forward, so concurrent writers get exactly one
winner. Interface is the protocol's: read_all() -> [(gen, digest)], append(gen, digest). Anything unexpected is
WitnessUnavailable, a lost race WitnessRejected; nothing is retried. Not independent of the repository owner, who administers the
rulesets; it proves restriction, not independent failure. Reads are bounded (MAX_PAGES x PAGE_SIZE commits)."""
import json
import re

from deploy import genesis
from integration import config, preflight
from signing import jwt as sjwt
from signing import tokens as st

from .protocol import WitnessRejected, WitnessUnavailable

BRANCH = genesis.BRANCH
GEN_MESSAGE = re.compile(r"ACCW1 ([1-9][0-9]{0,9}) ([0-9a-f]{64})")
HEX40 = re.compile(r"[0-9a-f]{40}")
ROOT = f"/repos/{config.REPO}/git"
REF_PATH = f"{ROOT}/refs/heads/{BRANCH}"


class WitnessTransport(st.BoundedTransport):
    """Exactly two writes: create a witness commit on the genesis tree, and fast-forward (never force) acc-state to a commit."""

    @staticmethod
    def _allowed(method, path, body):
        if not isinstance(body, dict):
            return False
        if method == "POST" and path == ROOT + "/commits":
            a = body.get("author")
            return (set(body) == {"message", "tree", "parents", "author", "committer"} and body["tree"] == genesis.TREE_SHA
                    and isinstance(body["message"], str) and bool(GEN_MESSAGE.fullmatch(body["message"]))
                    and isinstance(body["parents"], list) and len(body["parents"]) == 1 and isinstance(body["parents"][0], str)
                    and bool(HEX40.fullmatch(body["parents"][0])) and body["committer"] == a and isinstance(a, dict)
                    and set(a) == {"name", "email", "date"} and a["name"] == genesis.AUTHOR["name"]
                    and a["email"] == genesis.AUTHOR["email"] and isinstance(a["date"], str)
                    and bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", a["date"])))
        if method == "PATCH" and path == REF_PATH:
            return set(body) == {"sha", "force"} and body["force"] is False and isinstance(body["sha"], str) \
                and bool(HEX40.fullmatch(body["sha"]))
        return False


def token_source(client):
    """Fresh App C token (exact installation, permissions and fixture-only scope verified by the signing client) per append."""
    return lambda: client.mint_token().authorization_header()["Authorization"][len("Bearer "):]


class GitHubWitness:
    def __init__(self, cfg, gh, write_transport, bearer, clock):
        """cfg pinned (genesis set); gh = read-only GitHubRead; bearer() -> App C token string; clock() -> epoch int."""
        if cfg.witness_branch != BRANCH or cfg.witness_genesis_sha != genesis.EXPECTED_COMMIT or cfg.app_c_id is None:
            raise WitnessUnavailable()
        self.cfg, self.gh, self.t, self.bearer, self.clock = cfg, gh, write_transport, bearer, clock

    def _head(self):
        br = self.gh.json(f"/repos/{config.REPO}/branches/{BRANCH}")
        sha = (br.get("commit") or {}).get("sha") if isinstance(br, dict) else None
        if not isinstance(sha, str) or not HEX40.fullmatch(sha):
            raise WitnessUnavailable()
        return sha

    def _protected(self):
        if preflight.check_witness_rulesets(self.gh, self.cfg).status != "OK" or preflight.check_main_ruleset(self.gh).status != "OK":
            raise WitnessUnavailable()

    def _read(self):
        """(head, [(gen, digest)] oldest first), or WitnessUnavailable. The chain must be linear, on the genesis tree, from head
        down to exactly the pinned genesis, with strictly sequential generations."""
        head, commits = self._head(), []
        for page in range(1, config.MAX_PAGES + 1):
            d = self.gh.json(f"/repos/{config.REPO}/commits?sha={head}&per_page={config.PAGE_SIZE}&page={page}")
            if not isinstance(d, list):
                raise WitnessUnavailable()
            commits += d
            if len(d) < config.PAGE_SIZE:
                break
        else:
            raise WitnessUnavailable()
        if not commits or commits[0].get("sha") != head:
            raise WitnessUnavailable()
        out = []
        for i, c in enumerate(commits):
            if not isinstance(c, dict) or not isinstance(c.get("commit"), dict):
                raise WitnessUnavailable()
            parents = [p.get("sha") for p in c.get("parents", []) if isinstance(p, dict)]
            last = i == len(commits) - 1
            if last:
                if c.get("sha") != self.cfg.witness_genesis_sha or parents:
                    raise WitnessUnavailable()
                break
            m = GEN_MESSAGE.fullmatch(str(c["commit"].get("message")))
            if not m or parents != [commits[i + 1].get("sha")] or (c["commit"].get("tree") or {}).get("sha") != genesis.TREE_SHA:
                raise WitnessUnavailable()
            out.append((int(m.group(1)), m.group(2)))
        out.reverse()
        if [g for g, _ in out] != list(range(1, len(out) + 1)):
            raise WitnessUnavailable()
        return head, out

    def read_all(self):
        try:
            return self._read()[1]
        except (WitnessUnavailable, WitnessRejected):
            raise WitnessUnavailable() from None
        except Exception:  # noqa: BLE001  (transport and parse errors alike: unavailable, never a partial answer)
            raise WitnessUnavailable() from None

    def append(self, gen, digest):
        if isinstance(gen, bool) or not isinstance(gen, int) or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise WitnessRejected()
        try:
            self._protected()                       # fresh: both witness rulesets and main unchanged, immediately before writing
            head, have = self._read()
            if gen != len(have) + 1:
                raise WitnessRejected()
            from time import gmtime, strftime
            who = dict(genesis.AUTHOR, date=strftime("%Y-%m-%dT%H:%M:%SZ", gmtime(self.clock())))
            bearer = self.bearer()
            st1, c = self.t.request("POST", f"{ROOT}/commits", bearer, {
                "message": f"ACCW1 {gen} {digest}", "tree": genesis.TREE_SHA, "parents": [head], "author": who, "committer": who})
            sha = c.get("sha") if isinstance(c, dict) else None
            if st1 != 201 or not isinstance(sha, str) or not HEX40.fullmatch(sha):
                raise WitnessUnavailable()
            try:
                st2, r = self.t.request("PATCH", REF_PATH, bearer, {"sha": sha, "force": False})
            except sjwt.SigningError as e:
                if e.code == "HTTP_422":            # not a fast-forward: another writer moved the head first (lost the race)
                    raise WitnessRejected() from None
                raise
            if st2 != 200 or not isinstance(r, dict) or r.get("ref") != f"refs/heads/{BRANCH}" or (r.get("object") or {}).get("sha") != sha:
                raise WitnessUnavailable()
        except WitnessRejected:
            raise
        except Exception:  # noqa: BLE001  (unknown outcome: the entry may or may not exist; the protocol halts, nothing is retried)
            raise WitnessUnavailable() from None
