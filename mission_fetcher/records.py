"""Billy's run records, as the fetcher reads them (A5b, step 5; website issue #228).

Each Billy step writes a run record in its own user's home, which no other account can read.
A small helper runs as each writer (`records.py` in the website repository's scripts/billy/) and
answers one request, `RECORDS\\n`, only from this fetcher's account, with each record's checked
fields: step, repository name, commit SHAs, verdict, finding severities, PR number and times.
This module asks each configured helper once per refresh, over its Unix socket, and:

- talks only to a listener owned by root (systemd's socket activation) or the helper's own
  account, checked by the kernel, so nothing else listening at the path can answer;
- takes an answer only if it is whole: every line a well-formed record, then the helper's end
  line with a matching count, its journal trusted, nothing unreadable and nothing left out;
- otherwise reads nothing at all from any helper (`None`): a partial list could make a reviewed
  commit look unreviewed, so every task's runs then stay "not read", as before step 5.

Nothing in a record is free text: the helper never sends summaries, findings' words or branch
names, and anything else is refused here too.
"""

from __future__ import annotations

import json
import os
import re
import socket
import time
from collections.abc import Callable

from mission_control.stopper import peer_uid

REQUEST = b"RECORDS\n"
TIMEOUT = 30.0  # each part of a reply; the helper reads its files before it answers
MAX_REPLY = 8 * 1024 * 1024
MAX_RECORDS = 5000  # the helper's own cap: more lines than this is not its answer
SHA = re.compile(r"[0-9a-f]{40}")
BRANCH_ID = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,99}")
SEVERITIES = ("blocking", "should_fix", "note")


def _sha(v) -> bool:
    return isinstance(v, str) and bool(SHA.fullmatch(v))


def _seconds(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v < 2**33


def _count(v, limit: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= limit


FIELDS: dict[str, Callable] = {
    "step": lambda v: v in ("review", "fetch", "publish"),
    "repo": lambda v: isinstance(v, str) and bool(NAME.fullmatch(v)),
    "sha": _sha,
    "merge_base": _sha,
    "main": _sha,
    "pr_head": _sha,
    # A branch only as its SHA-256 (the helper never sends a branch name).
    "source_id": lambda v: isinstance(v, str) and bool(BRANCH_ID.fullmatch(v)),
    "branch_id": lambda v: isinstance(v, str) and bool(BRANCH_ID.fullmatch(v)),
    "verdict": lambda v: v in ("no_blocking_findings", "changes_needed"),
    "reviewed_at": _seconds,
    "fetched_at": _seconds,
    "recorded_at": _seconds,
    "files": lambda v: _count(v, 10**7 - 1),
    "via": lambda v: v in ("carried bundle", "GitHub"),
    "failed": lambda v: v == "PR head is not the reviewed commit",
    "pr": lambda v: _count(v, 10**9 - 1) and v > 0,
    "findings": lambda v: (
        isinstance(v, list)
        and len(v) <= 1000
        and all(
            isinstance(f, dict) and set(f) == {"severity"} and f["severity"] in SEVERITIES
            for f in v
        )
    ),
}
# What each step's record must carry (the helper's REQUIRED, plus when it was recorded).
REQUIRED = {
    "review": {"merge_base", "reviewed_at", "verdict", "findings", "source_id"},
    "fetch": {"main", "fetched_at", "via", "files"},
    "publish": {"pr", "pr_head", "source_id", "branch_id"},
}


class Unread(Exception):
    """A helper's answer that can't be taken whole."""


def _record(line: str) -> dict:
    try:
        r = json.loads(line)
    except (ValueError, RecursionError):
        raise Unread("not JSON") from None
    if not isinstance(r, dict) or not set(r) <= set(FIELDS):
        raise Unread("not a record")
    if not all(FIELDS[k](v) for k, v in r.items()):
        raise Unread("a bad value")
    if not {"step", "repo", "sha", "recorded_at"} <= set(r) or not REQUIRED[r["step"]] <= set(r):
        raise Unread("a field missing")
    # A review is recorded once it is finished, a fetch once it is done: a record saying it
    # finished later than it was recorded would slip past the read's cutoff (Codex's review of
    # f3cefb1: a future-dated review got credit).
    for when in ("reviewed_at", "fetched_at"):
        if when in r and r[when] > r["recorded_at"]:
            raise Unread("a contradiction")
    # A publish fails only when the PR's head isn't the reviewed commit; a record saying both
    # can't be read either way (Codex's review of 15f8677: it read as an ordinary publish).
    if "failed" in r and (r["step"] != "publish" or r["pr_head"] == r["sha"]):
        raise Unread("a contradiction")
    return r


def parse(reply: bytes) -> list[dict]:
    """The records of one whole answer. Raises Unread for anything else."""
    try:
        text = reply.decode("utf-8")
    except UnicodeDecodeError:
        raise Unread("not text") from None
    if not text.endswith("\n"):
        raise Unread("cut off")
    lines = text[:-1].split("\n")
    if len(lines) > MAX_RECORDS + 1:
        raise Unread("too many lines")
    try:
        end = json.loads(lines[-1])
    except (ValueError, RecursionError):
        raise Unread("no end line") from None
    if (
        not isinstance(end, dict)
        or set(end) != {"end", "journal", "records", "complete", "unreadable"}
        or end["end"] is not True
        or end["journal"] not in ("ok", "missing")
        or end["complete"] is not True
        or end["unreadable"] != 0
        or not _count(end["records"], MAX_RECORDS)
        or end["records"] != len(lines) - 1
    ):
        raise Unread("not a whole answer")
    return [_record(line) for line in lines[:-1]]


def ask(path, allowed: frozenset[int], deadline: float, clock=time.monotonic) -> list[dict]:
    """One helper's records, or Unread. Only a listener owned by an `allowed` account (root for
    systemd's socket activation, or the helper's own) is asked."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(max(0.1, min(TIMEOUT, deadline - clock())))
            conn.connect(str(path))
            if peer_uid(conn) not in allowed:
                raise Unread("not the helper")
            conn.sendall(REQUEST)
            reply = b""
            while True:
                left = deadline - clock()
                if left <= 0:
                    raise Unread("out of time")
                conn.settimeout(min(TIMEOUT, left))
                chunk = conn.recv(65536)
                if not chunk:
                    break
                reply += chunk
                if len(reply) > MAX_REPLY:
                    raise Unread("too large")
    except OSError:
        raise Unread("no answer") from None
    return parse(reply)


def read_all(
    sources,
    uid_of: Callable[[str], int | None],
    deadline: float,
    wall=time.time,
    stat=os.stat,
) -> list[dict] | None:
    """Every configured helper's records, or None if any helper's answer can't be taken whole:
    then no task gets any (a partial list could make a reviewed commit look unreviewed).
    Only records written before the first helper was asked: the helpers answer one after
    another, so a review and its publish written in between could show the publish without
    the review (Codex's review of 9d0e4e1). They are read at the next refresh."""
    start = wall()
    out: list[dict] = []
    seen: set[tuple[int, int]] = set()
    for source in sources:
        uid = uid_of(source.account)
        if uid is None or uid == 0:
            return None
        try:
            # Two names for one socket would read one journal twice and another never, as if
            # whole (Codex's review of 81103c7: "//run/x" and "/run/x" differ only as text).
            st = stat(source.socket_path)
            if (st.st_dev, st.st_ino) in seen:
                return None
            seen.add((st.st_dev, st.st_ino))
            out += ask(source.socket_path, frozenset({0, uid}), deadline)
        except (Unread, OSError):
            return None
    return [r for r in out if r["recorded_at"] < start]
