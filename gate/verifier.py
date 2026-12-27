"""P1F offline gate verifier. Stdlib only. Inert: it reads from an injected, mocked transport and RETURNS a decision.

It never posts a check, never calls a provider, never reads files, the network or the environment, and never executes
candidate code. Trusted receipts are passed in by the caller (built from fixtures that live outside candidate data);
nothing in the PR, its title, body or diff can add, change or vouch for a receipt. Receipts here must be synthetic:
a real bootstrap receipt is refused until a separately reviewed, independent source exists.

The candidate and live path is explicitly denied (see `authorize_candidate`). A successful decision here is an OFFLINE
decision only: GitHub keeps a posted success check valid after a gate shutdown, and expiry in check output is not enforced,
so this module offers no revocation and claims none.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from types import MappingProxyType

REPO = "caseystubbs/acc-spike-fixture"
MAX_DIFF_BYTES = 200_000
MAX_FILES = 100
SHA = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
PATH = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]*$")
SPIKE = ".github/workflows/spike.yml"
CLASSES = ("RETIRE_SPIKE", "STACK", "REVIEWED_TEMPLATE")
# Reviewed immutable template (PR #32, accepted offline at head ef567dc01a6da9d3ecf9d5e43fb756b5432748ba): exact paths, statuses and
# SHA-256 of the exact file bytes at the PR head. Trusted code constants, independent of any receipt or candidate text. A change to
# any byte, any extra or missing file, or any other workflow change is not this class (the latter stays WORKFLOW_PROHIBITED).
TEMPLATE_FILES = MappingProxyType({
    ".github/workflows/acc-review.yml": ("added", "93d51df17d1c1050d550c0e87dafcfde23647d8015bac8479ce5b8408e2a765d"),
    "spike/REVIEW_ACTIVATION.md": ("added", "aeec08f0193adccd7b6795d32ffe14c915a93707d1758492a53b7f1f235426cc"),
    "spike/review_pr.py": ("added", "c99ad91abb12c77e0bc6beba502c192defeaa8192a02f51f1d72a1201b5ee0d2"),
    "spike/test_review_pr.py": ("added", "6f9f2ba53774b640b9f9217d77a4c873e276ef84bf9100853f95adedb5f79c64"),
})
MAX_TEMPLATE_FILE_BYTES = 100_000
# Third reviewed template (Increment 1: trusted job intake, the PR #7 files). Same class, its own exact set, added only, and ONLY for
# this base and head. Only the exact set is routed here; any subset or superset falls through to derive_class.
INTAKE_WORKFLOW = ".github/workflows/acc-intake.yml"
INTAKE_BASE = "72ea715f62c8da9d9dea3e6a73eb4c309bfa7ad3"
INTAKE_HEAD = "562f3e608113778a765783dc8abdc166abf1a219"
INTAKE_FILES = MappingProxyType({
    ".github/workflows/acc-intake.yml": ("added", "10f83f5e15df55b9cb9c50b98f275065a4fa5d0ebde6c2499788e402dd4a8101"),
    "acc/README.md": ("added", "8d574f1023e8fc63275af088ffabceec4c299880f7c87f99f35ec5a4ec51aae6"),
    "acc/__init__.py": ("added", "dc43a3528be8374d507b3bdcea0af29ae780f82310b084c1193895c59f4d70d7"),
    "acc/contract.py": ("added", "8744d492dea567ff01f5ce7937f4eb726983bc934cf759e026193a1b76896bf4"),
    "acc/events.py": ("added", "2479d976e909d94890906b96ba7f46ffb3c8d6a8055122c4ee5c15e82c69b3ec"),
    "acc/github.py": ("added", "e03e9e589c10d708f464d6f155495144da46ce097c8c2c4ac387312d13e9a9ce"),
    "acc/intake.py": ("added", "b26f8eda3839d97bb0d239c7482114a469875e80f89da8f0a9c4aba3b12100b8"),
    "acc/policy.json": ("added", "f259f351677e361cc217a2ccd7adac8c6c9180c1b65711c19dc0e008c853cfc9"),
    "acc/policy.py": ("added", "cf4957720a84e36915b3564a6e38fb85954b4341e9b0f505e513a68acb95a3b2"),
    "acc/run_intake.py": ("added", "3c0c539bf05dc878fe746baac1965f7fa81947cda9cf3a92e9792726b65ae754"),
    "tests/__init__.py": ("added", "47c6934b748ce7cd6e6cbd82db5cb8c326220f463adbb3d0a14c818a2c3d3349"),
    "tests/helpers.py": ("added", "ff7d335ed62b44e965b9821ca6714b079ec016d53ced17ced116eff7a26edd52"),
    "tests/test_client_and_entrypoint.py": ("added", "30ca33619d45cfa988f643b53dd9c07efdd8680d33a7a236f50c9b70d9ce5c4e"),
    "tests/test_contract_events.py": ("added", "07d22cd0a43c607e2b64a7e388ac4c2d527417d15381623d88d25de682e9c9f3"),
    "tests/test_intake.py": ("added", "27b40cd76decbe1cc93eb8d091824a5b76cd31c7e8a88e6a7ba5bd2ead3307b3"),
    "tests/test_static_security.py": ("added", "769116cb9fe36727a95ca453d78925fd5d5f1f6d6a107028260cabab7847ed81"),
})
# Second reviewed template (PR #34: non-expiring reviewer key, one named run). Same class, a separate exact set: these three paths,
# status "modified", these bytes at the head, and ONLY for this base and head. Matching one set never borrows paths from the other.
MODIFY_BASE = "72ea715f62c8da9d9dea3e6a73eb4c309bfa7ad3"
MODIFY_HEAD = "b86fb558a79f74caccfc9db7020ee5dd4bf2f2d2"
MODIFY_FILES = MappingProxyType({
    "spike/REVIEW_ACTIVATION.md": ("modified", "c850e14f5d2f28550c887d62d83371bff57b3125ecb20169d4c434733ec01953"),
    "spike/review_pr.py": ("modified", "bcac9f75475929557078b52b48901d932048f5b4d84113e2058c7c025084b82a"),
    "spike/test_review_pr.py": ("modified", "b68e9cb176d88a29de2324c332810ef3eb3076f4ce94c58f86048669b9ff6a9f"),
})
PR_KEYS = frozenset({"number", "state", "draft", "merged", "title", "body", "base_ref", "base_sha", "head_sha", "head_repo"})
FILE_KEYS = frozenset({"filename", "status"})
BLOCKED_PREREQUISITES = ("independent_receipt_source", "durable_pre_effect_witness", "enforced_current_authorization")


class Deny(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    cls: str = ""
    receipt_id: str = ""
    # Fixed facts about every decision, so no caller can read more into one:
    offline_only: bool = True
    posts_check: bool = False
    revocable_by_shutdown: bool = False
    enforces_expiry: bool = False


def _deny(code):
    return Decision(False, code)


def receipt_id(body):
    """Hash of the canonical receipt fields (everything except `id`)."""
    fields = {k: body[k] for k in sorted(body) if k != "id"}
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class TrustedReceipts:
    """Immutable set of synthetic receipts, keyed by (repo, pr). Built only by the caller from trusted text."""
    by_pr: object

    @classmethod
    def from_json(cls, text):
        return cls._load(text, True)

    @classmethod
    def from_attested(cls, text):
        """Receipts whose attribution was verified by the caller (integration/receipt.py). Shape identical, synthetic False."""
        return cls._load(text, False)

    @classmethod
    def _load(cls, text, synthetic):
        try:
            rows = json.loads(text)
        except (TypeError, ValueError):
            raise Deny("RECEIPTS_MALFORMED")
        if not isinstance(rows, list):
            raise Deny("RECEIPTS_MALFORMED")
        out = {}
        for r in rows:
            if not isinstance(r, dict) or set(r) != {"id", "synthetic", "repo", "pr", "cls", "base_sha", "head_sha",
                                                     "diff_sha256", "files"}:
                raise Deny("RECEIPTS_MALFORMED")
            if r["synthetic"] is not synthetic:
                raise Deny("RECEIPT_NOT_SYNTHETIC" if synthetic else "RECEIPT_NOT_ATTESTED")
            if (r["repo"] != REPO or not isinstance(r["pr"], int) or isinstance(r["pr"], bool)
                    or r["cls"] not in CLASSES or not SHA.match(str(r["base_sha"])) or not SHA.match(str(r["head_sha"]))
                    or not SHA256.match(str(r["diff_sha256"])) or not isinstance(r["files"], list)):
                raise Deny("RECEIPTS_MALFORMED")
            files = []
            for f in r["files"]:
                if not (isinstance(f, list) and len(f) == 2 and all(isinstance(x, str) for x in f)):
                    raise Deny("RECEIPTS_MALFORMED")
                files.append((f[0], f[1]))
            if r["id"] != receipt_id(r):
                raise Deny("RECEIPT_ID_MISMATCH")
            key = (r["repo"], r["pr"])
            if key in out:
                raise Deny("RECEIPTS_AMBIGUOUS")
            out[key] = MappingProxyType({**r, "files": tuple(sorted(files))})
        return cls(MappingProxyType(out))

    @classmethod
    def empty(cls):
        return cls(MappingProxyType({}))


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _check_pr(pr, number):
    if not isinstance(pr, dict) or set(pr) - PR_KEYS or not {"number", "state", "base_ref", "base_sha", "head_sha",
                                                              "head_repo"} <= set(pr):
        raise Deny("PR_MALFORMED")  # unknown keys (e.g. a smuggled 'receipt' or 'provenance') are denied, not ignored
    if pr["number"] != number or not _int(pr["number"]):
        raise Deny("PR_MISMATCH")
    if pr["state"] != "open" or pr.get("merged") or pr.get("draft"):
        raise Deny("PR_NOT_OPEN")
    if pr["base_ref"] != "main":
        raise Deny("BASE_REF")
    if pr["head_repo"] != REPO:
        raise Deny("FORK_OR_OTHER_REPO")
    if not SHA.match(str(pr["base_sha"])) or not SHA.match(str(pr["head_sha"])):
        raise Deny("PR_MALFORMED")
    return pr["base_sha"], pr["head_sha"]


HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")
HEADER = re.compile(r"^diff --git a/(\S+) b/(\S+)$")
INDEX = re.compile(r"^index ([0-9a-f]{7,40})\.\.([0-9a-f]{7,40})(?: (\d{6}))?$")
UNSUPPORTED_META = re.compile(
    r"^(rename|copy|old mode|new mode|similarity|dissimilarity|Binary files|GIT binary patch|literal|delta)")
ZEROS = re.compile(r"^0+$")
MODES = ("100644", "100755")


def _path_ok(path):
    parts = path.split("/")
    return bool(PATH.match(path)) and all(p not in ("", ".", "..") and p.lower() != ".git" for p in parts)


def parse_diff(raw):
    """Return {path: status} from a strict, complete, plain git diff. Unsupported or incomplete forms are denied."""
    if not isinstance(raw, bytes) or not raw:
        raise Deny("DIFF_MALFORMED")
    if len(raw) > MAX_DIFF_BYTES:
        raise Deny("DIFF_OVERSIZE")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Deny("DIFF_MALFORMED")
    if "\x00" in text or "\r" in text or not text.startswith("diff --git ") or not text.endswith("\n"):
        raise Deny("DIFF_MALFORMED")
    lines = text[:-1].split("\n")
    out, i, n = {}, 0, len(lines)

    def need(cond, code="DIFF_MALFORMED"):
        if not cond:
            raise Deny(code)

    while i < n:
        m = HEADER.match(lines[i])
        need(m and m.group(1) == m.group(2) and _path_ok(m.group(1)))
        path = m.group(1)
        need(path not in out, "DIFF_AMBIGUOUS")
        i += 1
        # Extended headers: exactly one mode line, then one index line, nothing else.
        need(i < n, "DIFF_INCOMPLETE")
        if UNSUPPORTED_META.match(lines[i]):
            raise Deny("DIFF_AMBIGUOUS")
        mode = re.match(r"^(new|deleted) file mode (\d{6})$", lines[i])
        if mode:
            status = "added" if mode.group(1) == "new" else "removed"
            need(mode.group(2) in MODES, "DIFF_UNSUPPORTED_MODE")  # symlink 120000, gitlink 160000, others
            i += 1
        else:
            status = "modified"
        need(i < n, "DIFF_INCOMPLETE")
        if UNSUPPORTED_META.match(lines[i]):
            raise Deny("DIFF_AMBIGUOUS")
        idx = INDEX.match(lines[i])
        need(idx)
        old_zero, new_zero = bool(ZEROS.match(idx.group(1))), bool(ZEROS.match(idx.group(2)))
        if status == "added":
            need(old_zero and not new_zero and idx.group(3) is None)
        elif status == "removed":
            need(new_zero and not old_zero and idx.group(3) is None)
        else:
            need(not old_zero and not new_zero)
            need(idx.group(3) in MODES, "DIFF_UNSUPPORTED_MODE")
        i += 1
        need(i + 1 < n, "DIFF_INCOMPLETE")
        old_name = "/dev/null" if status == "added" else "a/" + path
        new_name = "/dev/null" if status == "removed" else "b/" + path
        need(lines[i] == "--- " + old_name and lines[i + 1] == "+++ " + new_name)
        i += 2
        hunks = 0
        while i < n and lines[i].startswith("@@"):
            h = HUNK.match(lines[i])
            need(h)
            os_, oc, ns, nc = int(h.group(1)), int(h.group(2) or 1), int(h.group(3)), int(h.group(4) or 1)
            if status == "added":
                need(os_ == 0 and oc == 0 and ns == 1 and nc >= 1 and hunks == 0)
            elif status == "removed":
                need(os_ == 1 and oc >= 1 and ns == 0 and nc == 0 and hunks == 0)
            else:
                need(oc + nc > 0)
            i += 1
            while oc > 0 or nc > 0:
                need(i < n, "DIFF_INCOMPLETE")  # truncated patch
                ln = lines[i]
                if ln.startswith("+"):
                    need(nc > 0 and status != "removed")
                    nc -= 1
                elif ln.startswith("-"):
                    need(oc > 0 and status != "added")
                    oc -= 1
                elif ln.startswith(" "):
                    need(oc > 0 and nc > 0 and status == "modified")
                    oc -= 1
                    nc -= 1
                else:
                    raise Deny("DIFF_MALFORMED")
                i += 1
                if i < n and lines[i] == "\\ No newline at end of file":
                    i += 1
            hunks += 1
        need(hunks >= 1, "DIFF_INCOMPLETE")
        need(i >= n or lines[i].startswith("diff --git "))  # nothing stray between or after blocks
        out[path] = status
        need(len(out) <= MAX_FILES, "TOO_MANY_FILES")
    return out


def _check_files(api_files, parsed):
    if not isinstance(api_files, list) or len(api_files) > MAX_FILES:
        raise Deny("FILES_MALFORMED")
    listed = []
    for f in api_files:
        if not isinstance(f, dict) or set(f) != FILE_KEYS or not all(isinstance(v, str) for v in f.values()):
            raise Deny("FILES_MALFORMED")
        listed.append((f["filename"], f["status"]))
    if len(set(p for p, _ in listed)) != len(listed):
        raise Deny("FILES_AMBIGUOUS")
    if sorted(listed) != sorted(parsed.items()):
        raise Deny("FILES_MISMATCH")
    return tuple(sorted(listed))


# Fourth reviewed template (Increment 2, first of four: the parts the STACK class cannot carry). Exact set, added only, this base
# and head only. The other three merges add files under acc/ and tests/ and use the unchanged STACK class.
INC2A_BASE = "800bd4cb961a247249c7656b01a86b66a4daa9a1"
INC2A_HEAD = "d42389ad11315fbfb250e66270028b73d799fbb9"
INC2A_FILES = MappingProxyType({
    "deploy/Dockerfile.coordinator": ("added", "0a9211787081cb48cc62f2d02226d3f64fd257d26d5c622e804b39847604c48f"),
    "deploy/__init__.py": ("added", "95c094e28a85437dd311e1405b612f9fb0bb4135a475858db3a28dd60810e747"),
    "deploy/coordinator.py": ("added", "6da9e09f7316774e4a87ead22f410e97c797016c726549306da57fd0113f54f8"),
    "deploy/requirements-coordinator.txt": ("added", "ea44d3489ee9643ce144929fa3ffed742fa6258f84a535c8eab54149849a7b11"),
    "integration/__init__.py": ("added", "8597f474cd91288808e00a1eef7dcaaead29042c65165432cb745efab7b73710"),
    "integration/activation.py": ("added", "7108b3310429e5b0d1369fceb1b15691b9891068a4dde546d2030b95040ad66b"),
    "integration/config.py": ("added", "8437e3c4579e652f37f08499e4940b8b887e40890d6199be3e210494e03e360a"),
    "integration/http.py": ("added", "4700db4a8e0ed9957311f71298fcc20ce2f8543d7976c4bd9f5a5731100c05bb"),
    "tests/test_integration_static.py": ("added", "264ba167e727b997134a788450928cd09c93d6d7ef1c2d75865acad1485c41f5"),
    "tests/test_witness_protocol.py": ("added", "7ba822e623ae9462063f2b44bb6f4be89bd5e74b831d972d161c309641909d85"),
    "witness/__init__.py": ("added", "61cd8b01d907b266d9c56d289f8dfe8a6805814b08b357bd54f1acba459725fc"),
    "witness/protocol.py": ("added", "beba896a6e4e45510dec1c982b94467032953505ad04d66ea374ce4503c3d906"),
})


# Fifth reviewed template (witness log: one unmarked entry at a time). Exact set, this base and head only, and the exact raw diff.
WITNESS_BASE = "1a61b81211d90c5af98402c6a8c97d82b110550f"
WITNESS_HEAD = "fed057384bae333e66cc678497c01e5b7abb2c92"
WITNESS_DIFF_SHA256 = "4f03d00f9f9c06c91ccb7d2e252152e70930fb834e02bef8ee5ab7f44d6414d4"
WITNESS_FILES = MappingProxyType({
    "acc/pgwitness.py": ("modified", "a9afeacf39582c875f7f40a79be3bc0177e27022ca29ffcfbd496882f2e071a8"),
    "tests/test_witness_concurrency.py": ("added", "52b22c9aed01d89727873cd359d9a2a915fc2abe2bcbbebdac472bcbda529215"),
    "witness/protocol.py": ("modified", "ad18374ed4aa4fa640e97267fa7f76d105c982ce74148c9fc27449b955ff9cca"),
})


# Sixth reviewed template (the source upload goes behind the runner's effect gate, PR #52). Exact set, this base and head only,
# and the exact raw diff.
SOURCE_BASE = "cecae3839b61448dc7effbf8db1da04315b018a8"
SOURCE_HEAD = "39035716fcda0c8d161af1f4d526804e32e3167b"
SOURCE_DIFF_SHA256 = "57b1eed77b2c23bae017f17af82b26e67a0b43f5165fb6147f45b91e003397a7"
SOURCE_FILES = MappingProxyType({
    "acc/DEV_TRANSPORT.md": ("modified", "1d73368e69f402991170f8581bf766e8b279abb1b488d9d3c1cd156216e9c1b4"),
    "acc/devtransport.py": ("modified", "d5cf679c7091db870a6abd050394f0c9bfbd368bb4d9af65ee4488e06ba98e6a"),
    "acc/pgwitness.py": ("modified", "50176e0c06d3612a21e6ba7d26ebcd8b2b7d5a07653b9b68a0166f20a84831e0"),
    "acc/runner.py": ("modified", "2b24f488025fb9c8e2233b810a7953bfbeb77c6a180012f515fd73f352c7db19"),
    "acc/store.py": ("modified", "1b35c62a28ab08e3d4988fc86a2aee5c332b91b3365bc6628e09b7eec0e31524"),
    "tests/test_devtransport.py": ("modified", "12ba7ab90fa7f83b322a4e08ec1ce7805339186c67078a8f3726c181ed6f26ad"),
    "tests/test_source_gate.py": ("added", "93f9094c376700bfd6cd5a0e426de099685bc22ef9a5c69f0865620763d580a8"),
})


# Seventh reviewed template (the read-only Project Dashboard, PR #59). Exact set of added files, this base and head only, and the
# exact raw diff. No other file under dashboard/ is allowed by this or by any class.
DASHBOARD_BASE = "2ea93212862ac5618c1f608ceb6a08ab18a5a9de"
DASHBOARD_HEAD = "3a10e770c9600fdbe4f956c52c91cf6766e750c1"
DASHBOARD_DIFF_SHA256 = "1c066d84d97299c4f1a86373f3ae3137d099517652bc04f8ae2daf7c13e8621c"
DASHBOARD_FILES = MappingProxyType({
    "dashboard/Dockerfile": ("added", "7640784e99917525fdc0dc2740bc1b7849271505af103e4c13fb0d7ffcbf5a6d"),
    "dashboard/README.md": ("added", "6ca424e1a3ee91b4a8a1203df983e6648900fa17afc7ef35f7ad08f1064f2330"),
    "dashboard/__init__.py": ("added", "095d07ef164902890beb205cd94c688ad45ec52d62836805ee329bcafb231ab4"),
    "dashboard/fixtures/demo.json": ("added", "873ae99c7df4f9ddddf2d001accd4f977f31fd976cf8479584ad59822a0a67fd"),
    "dashboard/github.py": ("added", "ebb2f2cb5c3290d32fbe1f1d82da80157ee76ba78257f88432babd5e86b4d7c6"),
    "dashboard/jobs.json": ("added", "cff42c258f98d082737e1023ef3ef1c2ef8b823bf40479d87a1a2d92c4766de8"),
    "dashboard/railway.json": ("added", "a6b6f2a387d76df46ec1123bd397deca10ac763066032f6187ca444db837a69f"),
    "dashboard/server.py": ("added", "c0b139ab48a8ac55c5368d5f07a475ea0b17f74b1d850753393ea174f193cd31"),
    "dashboard/static/app.js": ("added", "0a76d8feac449dbaf60624b5dff54b3c83f4190b07f0b81ed1b1103e844c7211"),
    "dashboard/static/index.html": ("added", "4f726e42faef2034d51652d0e34b36b0dc9c0889df64a70be153b7a8c5040d04"),
    "dashboard/static/style.css": ("added", "f8823fd860597303aff11557fadf24fea0e4373d09f646495fd085c49aa4540c"),
    "dashboard/status.py": ("added", "14d0e823ff78ba458dd29b6076bb5bb7a706d1407ceb87f6908b9361da8f465c"),
    "tests/test_dashboard.py": ("added", "2760688fcb268009f83b6d2d52114aa8df57aabaa637e17097e929dd5cb092b7"),
})


# Eighth reviewed template (dashboard project discovery, PR #62). Exactly these modified and added files, this base and head only,
# and the exact raw diff. No path under dashboard/ or tests/ is allowed by prefix.
DISCOVERY_BASE = "4947623cb2f1dd4b13c6d1e5fea46e9af8534995"
DISCOVERY_HEAD = "b75325e9c8ba839b989a136f35aae242f7ef7680"
DISCOVERY_DIFF_SHA256 = "1e12f33d09f1a478099d074e7c1de80afd9eb1d9a6897fcba2c13e655527913b"
DISCOVERY_FILES = MappingProxyType({
    "dashboard/README.md": ("modified", "7946b09de604ec82e7b054676b8cfb114144cf088f9723fc3edd8517073eed0d"),
    "dashboard/discover.py": ("added", "333c5dc25c6681d8358ccd2c2d448dde3504b04c2b7170f27baa4389ac47ca44"),
    "dashboard/fixtures/discovery.json": ("added", "e22ba3042e34e66237ca1847e5e75bd122679090fb0206bfae98f05c07c272f5"),
    "dashboard/github.py": ("modified", "4db7dae60d5292d80877d719061243063cc0aa8ecbc7088000fadb1201fdee92"),
    "dashboard/server.py": ("modified", "5ebc874016f2d6f45e6d234914b21fdc606b64ffd12d18970cd8145d48f89628"),
    "dashboard/static/app.js": ("modified", "85830d41df26e89e5adb2de46ab96df00064dbb3a2b3d0bcc24e5c4c8520f117"),
    "dashboard/static/index.html": ("modified", "00238ac86623f0f55f7a5a7fd8fcab69c31020850245636c41e3b3fe4eebef5b"),
    "dashboard/static/style.css": ("modified", "6bb217e0e5fbe601435f7ed7675f088f8d53e1e9c348f727b4b85c0ea5c579a8"),
    "dashboard/status.py": ("modified", "41eba81dce479ddd0c59783914017df40362d2e96f6bd6ea7fc61181d63439fc"),
    "tests/test_dashboard.py": ("modified", "74f9bcbcd1ac2d42675139cf29f693b9b868008c8f4b2a69aafd3c7c666f6db8"),
    "tests/test_dashboard_discovery.py": ("added", "82a605baa90c36415c1c32171571873fcf63104bb92dc8655cc75e1b51199102"),
})


# Ninth reviewed template (dashboard project inventory, PR #64). Exactly these modified files, this base and head only, and the
# exact raw diff. No path under dashboard/ or tests/ is allowed by prefix.
INVENTORY_BASE = "25daa69d0631d2aa914be48fe3ea539141a83090"
INVENTORY_HEAD = "b588c565e76e53a68971f38c3036133539bed9e0"
INVENTORY_DIFF_SHA256 = "2aacf82d4a0b291bae7d965a725c39e065b495b30be7a1adfb9dbb6ad3d798ba"
INVENTORY_FILES = MappingProxyType({
    "dashboard/README.md": ("modified", "51f40e74bc970890099f5444851f423538367991152790b921d7543ed9ce3d19"),
    "dashboard/discover.py": ("modified", "1c3e08a87601a4e1faab7aa6315e4203f566151e072686a7bc7ca5940b5f9b2e"),
    "dashboard/fixtures/discovery.json": ("modified", "c79bd2fd31a9e72dd818333fbaea614cc2074418baaf4e382f8e2adbc3b3397e"),
    "dashboard/github.py": ("modified", "c49cce21d4b8c8ff9dc50cfda9333c6ba5448bb42849bb35aba7d82f3f5522d7"),
    "dashboard/server.py": ("modified", "7ca5c4766f2da049f59455224c6cbbee9736d494dcf165e0b0f2574a0b65791e"),
    "dashboard/static/app.js": ("modified", "dbdf24e48f36c3cc3ae213d566fa418f1052eb696d7d79cbb255d96265de64da"),
    "dashboard/static/index.html": ("modified", "eee551bbc2fc0382cea415d9470a6a69ffe39692e13044c47910d454d3b4c448"),
    "dashboard/static/style.css": ("modified", "8721ac7bb2270e4e68193513ca0c5d7e50d0a8e06cb8d9b24b373a2361872b43"),
    "dashboard/status.py": ("modified", "16d15535fca3c0a36272540f301f3b9b38f8740c9b6c744735e15ce484299a60"),
    "tests/test_dashboard_discovery.py": ("modified", "644179b9e6b911c46e58557b2f42cc721377db50e0cd8e7246624b6009be391c"),
})


def derive_class(parsed):
    """Independent of any receipt, PR text or API label. Unexpected files make it None (denied).

    Workflow additions or changes are denied outright: no content scan is trusted to judge YAML. They can be permitted only
    later, by exact bytes of a separately reviewed immutable template whose hash is trusted outside receipt and candidate.
    That route is `template_class` (REVIEWED_TEMPLATE, constant TEMPLATE_FILES): exactly four named paths, status added, each
    file's bytes at the verified head hashing to the constant. Nothing here is broadened: every other workflow change still
    reaches the WORKFLOW_PROHIBITED denial below."""
    paths = set(parsed)
    if paths == {SPIKE} and parsed[SPIKE] == "removed":
        return "RETIRE_SPIKE"
    if any(p.startswith(".github/") for p in paths):
        raise Deny("WORKFLOW_PROHIBITED")
    if not paths:
        return None
    for p, status in parsed.items():
        if status != "added" or not (p.startswith("acc/") or p.startswith("tests/")):
            return None  # includes spike/**, gate/**, and anything at the root
    return "STACK"


def template_class(transport, parsed, base, head):
    """REVIEWED_TEMPLATE only if the PR touches exactly MODIFY_FILES at MODIFY_BASE/MODIFY_HEAD, or exactly TEMPLATE_FILES, each with the exact status, and the bytes of every file at the
    verified head hash to the trusted constant. Anything else raises; nothing is broadened to a path prefix or a pattern."""
    if set(parsed) == set(INVENTORY_FILES):
        files, refs = INVENTORY_FILES, (INVENTORY_BASE, INVENTORY_HEAD)
    elif set(parsed) == set(DISCOVERY_FILES):
        files, refs = DISCOVERY_FILES, (DISCOVERY_BASE, DISCOVERY_HEAD)
    elif set(parsed) == set(DASHBOARD_FILES):
        files, refs = DASHBOARD_FILES, (DASHBOARD_BASE, DASHBOARD_HEAD)
    elif set(parsed) == set(SOURCE_FILES):
        files, refs = SOURCE_FILES, (SOURCE_BASE, SOURCE_HEAD)
    elif set(parsed) == set(WITNESS_FILES):
        files, refs = WITNESS_FILES, (WITNESS_BASE, WITNESS_HEAD)
    elif set(parsed) == set(INC2A_FILES):
        files, refs = INC2A_FILES, (INC2A_BASE, INC2A_HEAD)
    elif set(parsed) == set(INTAKE_FILES):
        files, refs = INTAKE_FILES, (INTAKE_BASE, INTAKE_HEAD)
    elif set(parsed) == set(MODIFY_FILES):
        files, refs = MODIFY_FILES, (MODIFY_BASE, MODIFY_HEAD)
    else:
        files, refs = TEMPLATE_FILES, None
    if set(parsed) != set(files) or any(parsed[p] != files[p][0] for p in files):
        raise Deny("TEMPLATE_FILES_MISMATCH")
    if refs is not None and (base, head) != refs:
        raise Deny("TEMPLATE_REFS_MISMATCH")
    for path, (_, want) in sorted(files.items()):
        data = transport.get_file(REPO, path, head)
        if not isinstance(data, (bytes, bytearray)) or not 0 < len(data) <= MAX_TEMPLATE_FILE_BYTES:
            raise Deny("TEMPLATE_UNREADABLE")
        if hashlib.sha256(bytes(data)).hexdigest() != want:
            raise Deny("TEMPLATE_BYTES_MISMATCH")
    return "REVIEWED_TEMPLATE"


def verify_bootstrap(transport, receipts, number):
    """Offline decision for one PR. Never raises; any surprise is a denial (fail closed)."""
    try:
        return _verify(transport, receipts, number)
    except Deny as d:
        return _deny(d.code)
    except Exception:
        return _deny("INTERNAL_ERROR")


def _verify(transport, receipts, number):
    if not isinstance(receipts, TrustedReceipts) or not _int(number):
        raise Deny("BAD_ARGUMENTS")
    receipt = receipts.by_pr.get((REPO, number))
    if receipt is None:
        raise Deny("NO_TRUSTED_RECEIPT")
    base, head = _check_pr(transport.get_pr(REPO, number), number)
    if transport.get_main_sha(REPO) != base:
        raise Deny("BASE_NOT_CURRENT")
    raw = transport.get_diff(REPO, number, head)
    parsed = parse_diff(raw)
    files = _check_files(transport.get_files(REPO, number, head), parsed)
    templated = set(parsed) in (set(INVENTORY_FILES), set(DISCOVERY_FILES), set(DASHBOARD_FILES), set(SOURCE_FILES), set(WITNESS_FILES), set(INC2A_FILES), set(INTAKE_FILES)) or any(p in TEMPLATE_FILES or p in MODIFY_FILES for p in parsed)
    cls = template_class(transport, parsed, base, head) if templated else derive_class(parsed)
    if cls is None:
        raise Deny("UNEXPECTED_FILES")
    if set(parsed) == set(WITNESS_FILES) and hashlib.sha256(raw).hexdigest() != WITNESS_DIFF_SHA256:
        raise Deny("TEMPLATE_DIFF_MISMATCH")                  # this template pins the raw diff too, whatever a receipt says
    if set(parsed) == set(SOURCE_FILES) and hashlib.sha256(raw).hexdigest() != SOURCE_DIFF_SHA256:
        raise Deny("TEMPLATE_DIFF_MISMATCH")
    if set(parsed) == set(INVENTORY_FILES) and hashlib.sha256(raw).hexdigest() != INVENTORY_DIFF_SHA256:
        raise Deny("TEMPLATE_DIFF_MISMATCH")
    if set(parsed) == set(DISCOVERY_FILES) and hashlib.sha256(raw).hexdigest() != DISCOVERY_DIFF_SHA256:
        raise Deny("TEMPLATE_DIFF_MISMATCH")
    if set(parsed) == set(DASHBOARD_FILES) and hashlib.sha256(raw).hexdigest() != DASHBOARD_DIFF_SHA256:
        raise Deny("TEMPLATE_DIFF_MISMATCH")
    # Re-read: base, head and state must not move between the reads above.
    base2, head2 = _check_pr(transport.get_pr(REPO, number), number)
    if (base2, head2) != (base, head) or transport.get_main_sha(REPO) != base:
        raise Deny("CHANGED_DURING_VERIFY")
    if receipt["cls"] != cls:
        raise Deny("CLASS_MISMATCH")
    if receipt["base_sha"] != base or receipt["head_sha"] != head:
        raise Deny("RECEIPT_REFS_MISMATCH")
    if receipt["diff_sha256"] != hashlib.sha256(raw).hexdigest():
        raise Deny("RECEIPT_DIFF_MISMATCH")
    if receipt["files"] != files:
        raise Deny("RECEIPT_FILES_MISMATCH")
    return Decision(True, "OFFLINE_RECEIPT_MATCH", cls, receipt["id"])


def authorize_candidate(*_args, **_kwargs):
    """Candidate and live path: always denied until all three prerequisites are proven and separately reviewed."""
    return Decision(False, "CANDIDATE_LIVE_BLOCKED:" + ",".join(BLOCKED_PREREQUISITES))
