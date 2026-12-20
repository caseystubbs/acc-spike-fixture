"""P3B (offline): the trusted source snapshot the developer session mounts read-only.

The tree is read from the exact accepted base commit through the read-only GitHub transport (integration.http), and every
blob is verified against its git object id, so the bytes are the commit's bytes or the build fails. The archive is a
deterministic tar (sorted, fixed owner/mode/mtime) so the same base always yields the same digest. Bounded, no symlinks or
submodules, no path tricks, secret-scanned (the scanner is injected: this package imports nothing from acc).
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import tarfile

from . import config

MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES = 400, 200_000, 2_000_000
_SHA40 = re.compile(r"[0-9a-f]{40}")
_PATH = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")


class SnapshotError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _need(ok, code):
    if not ok:
        raise SnapshotError(code)


def _get_json(get, path):
    status, body = get(path)
    _need(status == 200, "NOT_FOUND")
    try:
        v = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise SnapshotError("BAD_RESPONSE") from None
    _need(type(v) is dict, "BAD_RESPONSE")
    return v


def read_tree(get, repo, base_sha):
    """get(path) -> (status, bytes), as HttpGetTransport.get. Returns {path: bytes} for exactly the base commit."""
    _need(repo == config.REPO and type(base_sha) is str and _SHA40.fullmatch(base_sha), "BAD_BASE")
    commit = _get_json(get, f"/repos/{repo}/git/commits/{base_sha}")
    tree_sha = (commit.get("tree") or {}).get("sha")
    _need(commit.get("sha") == base_sha and type(tree_sha) is str and _SHA40.fullmatch(tree_sha), "BAD_RESPONSE")
    tree = _get_json(get, f"/repos/{repo}/git/trees/{tree_sha}?recursive=1")
    _need(tree.get("sha") == tree_sha and tree.get("truncated") is False and type(tree.get("tree")) is list, "TREE_TRUNCATED")
    entries = [e for e in tree["tree"] if type(e) is dict and e.get("type") != "tree"]
    _need(len(entries) <= MAX_FILES, "TOO_MANY_FILES")
    out, total = {}, 0
    for e in entries:
        path, sha, size = e.get("path"), e.get("sha"), e.get("size")
        _need(e.get("type") == "blob" and e.get("mode") in ("100644", "100755"), "UNSUPPORTED_ENTRY")  # no symlink/submodule
        _need(type(path) is str and _PATH.fullmatch(path) and ".." not in path.split("/") and path not in out, "BAD_PATH")
        _need(type(sha) is str and _SHA40.fullmatch(sha) and type(size) is int and 0 <= size <= MAX_FILE_BYTES, "BAD_ENTRY")
        total += size
        _need(total <= MAX_TOTAL_BYTES, "TOO_LARGE")
        blob = _get_json(get, f"/repos/{repo}/git/blobs/{sha}")
        _need(blob.get("encoding") == "base64" and type(blob.get("content")) is str, "BAD_RESPONSE")
        try:
            data = base64.b64decode(blob["content"], validate=False)
        except ValueError:
            raise SnapshotError("BAD_RESPONSE") from None
        _need(len(data) == size and hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == sha, "BLOB_MISMATCH")
        out[path] = data
    _need(out, "EMPTY")
    return out


def build_archive(files, contains_secret):
    """Deterministic tar bytes plus its sha256. Refuses a secret-shaped or binary file rather than dropping it silently."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(files):
            data = files[path]
            _need(b"\0" not in data, "BINARY_FILE")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                raise SnapshotError("BINARY_FILE") from None
            _need(not contains_secret(text), "SECRET_IN_SOURCE")
            ti = tarfile.TarInfo(path)
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = len(data), 0o644, 0, 0, 0, "", ""
            tar.addfile(ti, io.BytesIO(data))
    raw = buf.getvalue()
    return raw, hashlib.sha256(raw).hexdigest()


class SourceUploader:
    """`uploader(job_id, job) -> provenance record` (base_sha, archive_sha256, files, file_id, probe_path, probe_sha256)."""

    def __init__(self, http, get, contains_secret):
        self._h, self._get, self._scan = http, get, contains_secret
        self.records = {}   # a cache only: the runner stores the returned record durably before any paid effect

    def __call__(self, job_id, job):
        files = read_tree(self._get, job.repository, job.base_sha)
        raw, digest = build_archive(files, self._scan)
        file_id = self._h.upload(f"source-{job.base_sha[:12]}.tar", raw)
        probe = sorted(files)[0]
        self.records[job_id] = rec = {"base_sha": job.base_sha, "archive_sha256": digest, "files": len(files),
                                      "file_id": file_id, "probe_path": probe,
                                      "probe_sha256": hashlib.sha256(files[probe]).hexdigest()}
        return rec
