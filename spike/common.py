"""Shared helpers. Never print tokens/keys. Fail closed."""
import base64, json, os, subprocess, sys, tempfile, time
import requests

REPO = os.environ.get("GITHUB_REPOSITORY", "")
API = "https://api.github.com"
T0 = time.time()


def mask(*vals):
    for v in vals:
        if v:
            print(f"::add-mask::{v}", flush=True)


def _retry(fn):
    """One retry on 429/5xx (or connection error) with backoff; never retry other 4xx."""
    for attempt in (0, 1):
        try:
            r = fn()
        except requests.RequestException:
            if attempt:
                raise
            time.sleep(5)
            continue
        if (r.status_code == 429 or r.status_code >= 500) and not attempt:
            time.sleep(5)
            continue
        return r


def gh(method, path, token, **kw):
    h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
         "X-GitHub-Api-Version": "2022-11-28"}
    return _retry(lambda: requests.request(method, API + path, headers=h, timeout=30, **kw))


def gh_read_get(path, token, accept="application/vnd.github+json"):
    """One read-only GET (no retry, no body). Returns (status, bytes). The token is never printed."""
    h = {"Authorization": f"Bearer {token}", "Accept": accept, "X-GitHub-Api-Version": "2022-11-28"}
    r = requests.get(API + path, headers=h, timeout=30)
    return r.status_code, r.content


def api_status_retry(fn):
    """Wrap an SDK call: one retry on HTTP 429/5xx (SDKs created with max_retries=0)."""
    for attempt in (0, 1):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            code = getattr(e, "status_code", None)
            if attempt == 0 and (code == 429 or (code or 0) >= 500):
                time.sleep(5)
                continue
            raise


def git(args, token, cwd, check=True):
    b64 = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_COUNT="1",
               GIT_CONFIG_KEY_0="http.extraheader",
               GIT_CONFIG_VALUE_0=f"Authorization: basic {b64}")
    p = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=120)
    if check and p.returncode:
        raise RuntimeError(f"git {args[0]} failed rc={p.returncode}: {p.stderr[-300:]}")
    return p


def clone(token):
    d = tempfile.mkdtemp()
    git(["clone", "--quiet", f"https://github.com/{REPO}.git", d], token, None)
    for k, v in (("user.name", "acc-spike"), ("user.email", "acc-spike@users.noreply.github.com")):
        git(["config", k, v], token, d)
    return d


def protection(token, res):
    """Assert main has active pull_request, deletion, non_fast_forward rules."""
    r = gh("GET", f"/repos/{REPO}/rules/branches/main", token)
    types = {x.get("type") for x in r.json()} if r.ok else set()
    need = {"pull_request", "deletion", "non_fast_forward"}
    ok = r.ok and need <= types
    res.check("main protection rules active", ok, f"http={r.status_code} types={sorted(types)}")
    return ok


class Result:
    def __init__(self, name):
        self.name, self.checks, self.extra = name, [], {}

    def check(self, label, ok, detail=""):
        self.checks.append({"check": label, "pass": bool(ok), "detail": str(detail)[:400]})
        print(f"{'PASS' if ok else 'FAIL'}: {label} {detail}", flush=True)

    def finish(self):
        ok = bool(self.checks) and all(c["pass"] for c in self.checks)
        elapsed = round(time.time() - T0, 1)
        out = {"test": self.name, "overall": "PASS" if ok else "FAIL", "elapsed_s": elapsed,
               "checks": self.checks, **self.extra}
        json.dump(out, open(f"result-{self.name}.json", "w"), indent=2, default=str)
        lines = [f"## spike {self.name}: **{out['overall']}** ({elapsed}s)", "",
                 "| check | result | detail |", "|---|---|---|"]
        lines += [f"| {c['check']} | {'PASS' if c['pass'] else 'FAIL'} | `{c['detail'][:150]}` |" for c in self.checks]
        for k in ("outcome", "missing", "tokens", "list_cost_cents", "cost_usd"):
            if k in self.extra:
                lines.append(f"\n{k}: `{self.extra[k]}`")
        with open(os.environ.get("GITHUB_STEP_SUMMARY", os.devnull), "a") as f:
            f.write("\n".join(lines) + "\n")
        sys.exit(0 if ok else 1)
