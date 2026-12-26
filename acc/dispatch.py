"""Hand queued intake jobs to the existing runner. Reads GitHub only; every effect stays denied by the runner's effect gate.

A job is dispatched only if the Actions bot recorded exactly one ASSIGNED event for it on an open, owner-authored issue whose
brief still validates and still has the hash the owner started. Nothing from a comment is executed or echoed."""
from . import contract, events, intake
from .agent import AdapterDenied
from .store import TERMINAL

MAX_PAGES = 10


_OPTIONAL = frozenset({"prepare_source", "cumulative_cents", "settled_cents", "interrupt", "revision_blocker"})


class _Off:
    """A port that does not exist in this increment. The runner's effect gate denies before any of these is reached."""

    def __getattr__(self, name):
        if name in _OPTIONAL:                                   # the runner probes for these; absent means not offered
            raise AttributeError(name)

        def off(*a, **k):
            raise AdapterDenied("PORT_NOT_WIRED")
        return off


OFF = _Off()


def _pages(read, path):
    out = []
    for page in range(1, MAX_PAGES + 1):
        batch = read.json(f"{path}per_page=100&page={page}")
        if type(batch) is not list:
            raise AdapterDenied("GITHUB_READ_FAILED")
        out += batch
        if len(batch) < 100:
            return out
    raise AdapterDenied("TOO_MANY_PAGES")


def queued(read, pol, repo, issues):
    """[(job_id, JobContract, idem_key)] for the verifiably assigned jobs among `issues`, in that order. Nothing else is read."""
    found = []
    for number in issues:
        issue = read.json(f"/repos/{repo}/issues/{number}")
        if type(issue) is not dict or issue.get("number") != number or issue.get("state") != "open":
            continue
        user = issue.get("user") or {}
        block = contract.extract_block(issue.get("body"))
        if "pull_request" in issue or block is None or user.get("login") != pol.authorized_owner or user.get("type") != "User":
            continue
        job_id = f"job-{number}"
        assigned = [e for e in events.extract_events(_pages(read, f"/repos/{repo}/issues/{number}/comments?"))
                    if e["type"] == "ASSIGNED" and e["job_id"] == job_id]
        if len(assigned) != 1:
            continue
        try:
            job, errors = contract.validate(contract.parse_block(block), pol)
        except ValueError:
            continue
        data = assigned[0]["data"]
        if errors or job.sha256() != data.get("brief_sha256") or data.get("idem_key") != intake.idem_key(repo, number, job.sha256()):
            continue                                             # the brief changed after the owner started it
        found.append((job_id, job, data["idem_key"]))
    return found


def dispatch(runner, jobs):
    """Start each new job once, resume an interrupted one, skip a finished one. Returns [(job_id, outcome, code)]."""
    done = []
    for job_id, job, key in jobs:
        have = runner.store.job(job_id)
        if have is not None and have["state"] in TERMINAL:
            continue
        out = runner.start(job, job_id, key) if have is None else runner.resume(job, job_id)
        done.append((job_id, out["outcome"], out.get("code")))
    return done
