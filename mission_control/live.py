"""The screens on the fetcher's snapshot (phase A5b, issue #23): GitHub's data, read-only.

The fetcher (`mission_fetcher`, its own account) writes `snapshot.json` and `status.json` into a
folder only this app's account can read; this module reads them, never imports the fetcher and
never reaches the network. Everything in them is untrusted:

- each file is read without following a symlink anywhere on its path, only if it is a regular
  file, and only up to a size limit;
- a snapshot that can't be read, or whose shape is wrong, is refused whole (LiveError: the
  pages say the data can't be read), never shown in part as if it were whole;
- one item whose own data is wrongly shaped, or whose task the fetcher couldn't read (null), is
  shown as UNKNOWN, never as a guessed state;
- every state comes from the task model, judged at the moment the page is drawn (`as_of`: stale
  checks are judged then, not when the snapshot was written), with the stop switch's state;
- a failed refresh after the snapshot was written is said on every page, beside the age of the
  data, which is kept and shown (the last good snapshot).

The result has the demo's shape (`demo.Demo`), so every screen draws both alike; it carries no
command templates, so no command is ever offered from it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import stat
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import tasks
from .demo import Demo, DemoError, Entry, _events
from .stopper import peer_uid
from .tasks import Flag, State, TaskStatus

SNAPSHOT = "snapshot.json"
STATUS = "status.json"
VERSION = 1
MAX_SNAPSHOT = 2 * 1024 * 1024  # the fetcher keeps its snapshot under this, as written
MAX_STATUS = 64 * 1024
MAX_ITEMS = 2000
MAX_TITLE = 200
SKEW = timedelta(minutes=5)  # clock drift allowed between the fetcher and the web app
# A refresh still "running" this long after it started never finished (the fetcher gives one
# three minutes at most).
UNFINISHED = timedelta(minutes=5)
REPO = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}")
# A refresh's failure reason as the fetcher writes it (error codes joined by "+").
REASON = re.compile(r"[a-z0-9][a-z0-9+_-]{0,63}")
UNREADABLE_ITEM = "GitHub's data for this pull request couldn't be read, so its state isn't known."


class LiveError(DemoError):
    """The snapshot can't be read or is wrongly shaped: no page shows any of it. `stop` is the
    stop helper's answer, when it was asked, for Settings."""


def _open_folder(folder: Path) -> int:
    """A descriptor for the folder, following no symlink on its path (each part is opened from
    the one before with O_NOFOLLOW; the parts on the way are only passed through, O_PATH)."""
    parts = folder.parts
    if not parts or parts[0] != "/" or any(p in (".", "..") for p in parts[1:]):
        raise OSError("not a plain absolute path")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in parts[1:]:
            fd, parent = os.open(part, flags, dir_fd=fd), fd
            os.close(parent)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _written_by(info: os.stat_result, owner: int) -> bool:
    """Owned by `owner` and writable by nobody else (its group and others can't write)."""
    return info.st_uid == owner and not info.st_mode & 0o022


def read_file(folder: Path, name: str, limit: int, owner: int) -> bytes | None:
    """The file's bytes, or None when it doesn't exist. Raises OSError if it can't be opened or
    read, isn't a regular file, or it or its folder isn't owned by `owner` (the fetcher's
    account) alone, and LiveError if it is larger than `limit`. The start-up check vouches for
    the folder; each file is checked too, when it is read (Codex's review of 4f470ab). Opened
    without blocking, so a FIFO in its place can't hang a page."""
    folder_fd = _open_folder(folder)
    try:
        if not _written_by(os.fstat(folder_fd), owner):
            raise OSError("the folder isn't the fetcher's alone")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        try:
            fd = os.open(name, flags, dir_fd=folder_fd)
        except FileNotFoundError:
            return None
    finally:
        os.close(folder_fd)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        if not _written_by(info, owner):
            raise OSError("not written by the fetcher alone")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise LiveError(f"{name} is larger than {limit} bytes")
    return data


def _json(data: bytes, name: str) -> dict:
    try:
        value = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):  # Unicode and JSON errors are ValueErrors
        raise LiveError(f"{name} is not valid JSON") from None
    if not isinstance(value, dict):
        raise LiveError(f"{name} is not an object")
    return value


def _req(condition: bool, message: str) -> None:
    if not condition:
        raise LiveError(message)


def _time(value: Any, name: str) -> datetime:
    _req(isinstance(value, str), f"{name} must be a time")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise LiveError(f"{name} must be a time") from None
    _req(parsed.tzinfo is not None, f"{name} must include a time zone")
    try:
        return parsed.astimezone(UTC)
    except OverflowError:  # an offset that takes it past the calendar (Codex, 9f76868)
        raise LiveError(f"{name} must be a time") from None


def _slug(repo: str, number: int) -> str:
    """A task id for the page's address: the repository's name and the number, readable, and
    a short digest of the exact "owner/name#number", so two repositories whose names look
    alike never share an address, whatever order the snapshot lists them in (Codex's review
    of 8c3dcf8)."""
    digest = hashlib.sha256(f"{repo}#{number}".encode()).hexdigest()[:8]
    text = re.sub(r"[^a-z0-9]+", "-", repo.split("/", 1)[1].lower()).strip("-")
    return f"{text[:40].strip('-') or 'pr'}-{number}-{digest}"


def _unknown(reason: str) -> TaskStatus:
    return TaskStatus(State.UNKNOWN, frozenset({Flag.INVALID_INPUT}), (reason,))


def _key(raw: Any) -> tuple[str, int] | None:
    """The item's repository and number, if both are well formed."""
    item = raw if isinstance(raw, dict) else {}
    repo, number = item.get("repo"), item.get("number")
    known = (
        isinstance(repo, str)
        and bool(REPO.fullmatch(repo))
        and isinstance(number, int)
        and not isinstance(number, bool)
        and 0 < number < 10**9
    )
    return (repo, number) if known else None


def _entry(
    raw: Any, i: int, paused: bool, as_of: datetime, taken: set[str], repeated: set
) -> Entry:
    """One item as an entry. Its own bad data makes it UNKNOWN; it never fails the page."""
    item = raw if isinstance(raw, dict) else {}
    key = _key(raw)
    repo, number = key if key else (None, item.get("number"))
    title = item.get("title")
    task_id = _slug(repo, number) if key else f"unreadable-item-{i + 1}"
    if task_id in taken:
        task_id = f"duplicate-item-{i + 1}"  # a later copy: an address of its own
    taken.add(task_id)
    if not (isinstance(title, str) and 0 < len(title) <= MAX_TITLE and title.isprintable()):
        title = f"Pull request #{number}" if key else "Unreadable pull request"
    task = item.get("task")
    if not key:
        return Entry(task_id, title, None, _unknown(UNREADABLE_ITEM), None, None, None, ())
    if key in repeated:
        # The same pull request listed more than once: the snapshot contradicts itself, so no
        # copy is trusted, the first included, whatever the order (Codex's review of 04b7c3e).
        status = replace(_unknown("This pull request is listed more than once."), pr=number)
        return Entry(task_id, title, None, status, repo, None, None, ())
    if not isinstance(task, dict):
        # The fetcher couldn't read this pull request (null): UNKNOWN, an alert, with its link.
        status = replace(_unknown(UNREADABLE_ITEM), pr=number)
        return Entry(task_id, title, None, status, repo, None, None, ())
    judged = {**task, "paused": paused, "as_of": as_of.astimezone(UTC).isoformat()}
    status = tasks.derive(judged)
    try:
        parsed = tasks.parse(judged)
    except (tasks.InvalidInput, TypeError, ValueError, KeyError, AttributeError, OverflowError):
        parsed = None
    if parsed is None or parsed.repo != repo or parsed.pr is None or parsed.pr.number != number:
        # The task doesn't match its own item: nothing of it is trusted (not even its link).
        status = status if parsed is None else _unknown("This item's data contradicts itself.")
        return Entry(task_id, title, None, replace(status, pr=number), repo, None, None, ())
    issue = task["issue"]["number"] if isinstance(task.get("issue"), dict) else None
    return Entry(task_id, title, None, status, repo, issue, parsed.branch, _events(parsed))


def _when(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _kept_token(reason: Any) -> bool:
    """Whether a reason code says a GitHub token wasn't revoked: one of its "+"-joined parts is
    exactly token-not-revoked, in the fetcher's own alphabet; nothing else, however worded,
    counts (Codex's review of e268bb3)."""
    return (
        isinstance(reason, str)
        and bool(REASON.fullmatch(reason))
        and "token-not-revoked" in reason.split("+")
    )


def _notices(
    status_data: bytes | None, fetched_at: datetime, now: datetime, kept_token: bool = False
) -> tuple[str, ...]:
    """What the fetcher's status file says that the page must: a refresh that failed, a check
    that kept its token, or a refresh that started and never finished, after the data shown was
    fetched. Unreadable or malformed, it says so, never "all well"."""
    unread = (
        "The fetcher's status file can't be read, so whether a later refresh failed isn't known."
    )
    if status_data is None:
        return (
            "The fetcher's status file is missing, so whether a later refresh failed isn't known.",
        )
    # The latest attempt and the last refresh's outcome are read apart, so one that can't be
    # read never hides what the other says (Codex's review of e268bb3: a null last_refresh hid a
    # self-check's kept token).
    try:
        status = _json(status_data, STATUS)
    except LiveError:
        return (unread,)
    notices = []
    try:
        # The latest attempt, which may not have finished: a fetcher stopped mid-refresh leaves
        # "running" here and the previous outcome in last_refresh (Codex's review of d31c06e).
        current = status.get("result")
        _req(current in ("ok", "failed", "running", "selfcheck"), "result")
        attempt = (
            _time(status.get("attempt_at"), "attempt_at")
            if current in ("running", "failed")
            else None
        )
    except LiveError:
        # Never hides what last_refresh says (Codex's review of 4fc9805).
        current, attempt = None, None
        notices.append(unread)
    try:
        # Missing or null: the fetcher couldn't say how its last refresh went (it writes null
        # when it recovers from a malformed status file): never read as "all well" (Codex's
        # review of 9f76868).
        last = status.get("last_refresh")
        _req(isinstance(last, dict), "last_refresh")
        at = _time(last.get("at"), "last_refresh.at")
        result = last.get("result")
        _req(result in ("ok", "failed", "running", "selfcheck"), "last_refresh.result")
    except LiveError:
        last, at, result = None, None, None
        if unread not in notices:
            notices.append(unread)
    if result == "failed" and at > fetched_at:
        reason = last.get("reason")
        why = reason if isinstance(reason, str) and REASON.fullmatch(reason) else "unknown"
        notices.append(f"Couldn't refresh at {_when(at)} ({why}): showing the last good data.")
    elif (
        result == "ok"
        and at >= fetched_at
        and last.get("reason") == "token-not-revoked"
        # The refresh that wrote this snapshot (its own time, to the second) is said from the
        # snapshot itself: any other incident is said too (Codex's review of 4f470ab).
        and not (kept_token and at == fetched_at)
    ):
        # The data is good, but its GitHub token couldn't be revoked: it stays valid until it
        # expires, within the hour (Codex's review of 04b7c3e).
        notices.append(
            f"The refresh at {_when(at)} couldn't revoke its GitHub token: it stays valid until "
            "it expires, within the hour."
        )
    if (
        current == "failed"
        and attempt >= fetched_at
        and _kept_token(status.get("reason"))
        # A failed refresh is already said from last_refresh, which is this same attempt; a
        # GitHub self-check keeps the previous refresh there and its own failure only here
        # (Codex's review of 543f869).
        and not (result == "failed" and at == attempt)
    ):
        notices.append(
            f"A check at {_when(attempt)} couldn't revoke its GitHub token: it stays valid until "
            "it expires, within the hour."
        )
    # At or after the data's own time: a refresh writes its snapshot with its attempt's time,
    # so one that wrote the snapshot and then never recorded its result is said too (Codex's
    # review of 8c3dcf8).
    if current == "running" and attempt >= fetched_at and now - attempt > UNFINISHED:
        notices.append(
            f"A refresh started at {_when(attempt)} never finished: the data shown may not be "
            "the latest."
        )
    return tuple(notices)


def load(folder: Path, now: datetime, stop: StopState, owner: int) -> Demo:
    """The snapshot as the screens' data, judged at `now` with the stop switch's state."""
    # Not known is never "paused by the stop switch": the tasks show their own states, and
    # every page says the stop switch isn't known (Codex's review of 4d4a7c7).
    paused = stop.on and not stop.unreadable
    try:
        data = read_file(folder, SNAPSHOT, MAX_SNAPSHOT, owner)
    except OSError:
        raise LiveError("the snapshot can't be opened") from None
    _req(data is not None, "there is no snapshot yet")
    snapshot = _json(data, SNAPSHOT)
    _req(snapshot.get("version") == VERSION, "the snapshot's version isn't known")
    fetched_at = _time(snapshot.get("fetched_at"), "fetched_at")
    items = snapshot.get("items")
    _req(isinstance(items, list) and len(items) <= MAX_ITEMS, "items must be a list")
    truncated = snapshot.get("truncated")
    _req(
        isinstance(truncated, list)
        and all(isinstance(r, str) and REPO.fullmatch(r) for r in truncated),
        "truncated must list repositories",
    )
    try:
        status_data = read_file(folder, STATUS, MAX_STATUS, owner)
    except (OSError, LiveError):
        status_data = b"unreadable"
    kept_token = snapshot.get("token_revoked") is not True
    notices = list(_notices(status_data, fetched_at, now, kept_token))
    if kept_token:
        # The snapshot itself says its token outlived the refresh, whatever the status file
        # managed to record (Codex's review of 4d4a7c7).
        notices.append(
            f"The refresh at {_when(fetched_at)} couldn't revoke its GitHub token: it stays "
            "valid until it expires, within the hour."
        )
    if stop.unreadable:
        notices.append(
            "The stop helper didn't answer, so whether Billy is stopped isn't known. Tasks are "
            "shown in their own states."
        )
    if snapshot.get("billy_records") == "unavailable":
        # A5b, step 5: a helper didn't answer whole, so no task got any run records.
        notices.append(
            "Billy's run records couldn't be read at the last refresh, so no review is shown "
            "for any task: check the review commands' output before merging."
        )
    if fetched_at > now + SKEW:
        notices.append("The data is dated in the future: check the server's clock.")
    if truncated:
        notices.append(
            "Some pull requests may be missing for "
            + ", ".join(sorted(truncated))
            + " (more than one refresh can read, a list GitHub gave inconsistently, or data "
            "cut to fit), open ones included: check GitHub for anything not shown here."
        )
    taken: set[str] = set()
    counts = Counter(k for k in map(_key, items) if k is not None)
    repeated = {k for k, n in counts.items() if n > 1}
    entries = tuple(_entry(raw, i, paused, now, taken, repeated) for i, raw in enumerate(items))
    return Demo(
        refreshed_at=fetched_at,
        stop_switch_on=paused,
        stop_switch_known=not stop.unreadable,
        stop_switch_changed_at=stop.changed_at,
        templates=(),
        entries=entries,
        source="github",
        notices=tuple(notices),
        now=now,
    )


@dataclass(frozen=True)
class StopState:
    on: bool
    changed_at: datetime | None  # when the marker was set; None when off or not known
    unreadable: bool = False  # not known: said, and never shown as off


def stop_state(answer: tuple[bool, int | None] | None) -> StopState:
    """The stop switch as the stop helper itself reports it (`stopper.request_status`): the
    marker it sets, never a path a config names (owner's decision, 2026-12-01; Codex's review of
    8c3dcf8). No answer, or anything odd, is "not known", and said: never shown as off."""
    if answer is None:
        return StopState(True, None, unreadable=True)
    on, since = answer
    if not on:
        return StopState(False, None)
    try:
        return StopState(True, datetime.fromtimestamp(since, UTC) if since is not None else None)
    except (OverflowError, OSError, ValueError):
        return StopState(True, None)


REFRESH_REQUEST = b"REFRESH\n"  # the fetcher's one request (mission_fetcher.server.REQUEST)
STALE_AFTER = timedelta(minutes=5)  # a page with older data asks for a refresh (A5-1)
ASK_INTERVAL = 60.0  # seconds: the app asks at most once a minute on its own


def ask_refresh(path: Path, allowed: frozenset[int], timeout: float = 1.0) -> bool:
    """Ask the fetcher for a refresh, without waiting for it (it takes up to three minutes):
    connect to its socket, check the listener's account (the fetcher, or root for systemd's
    socket activation), send the one request, and hang up. True when the request was handed
    over. The fetcher keeps its own one-a-minute floor and records the outcome in its status
    file, which every page reads; nothing else is sent, and nothing comes back."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(path))
            if peer_uid(conn) not in allowed:
                return False
            conn.sendall(REFRESH_REQUEST)
    except OSError:
        return False
    return True


@dataclass
class Asker:
    """Asks the fetcher for a refresh at most once a minute on its own (opening a page); the
    Refresh button asks every time it is pressed (`force`), as the fetcher keeps its own
    floor."""

    ask: Callable[[], bool]
    clock: Callable[[], float] = time.monotonic
    last: float | None = None

    def due(self) -> bool:
        """Whether an ask on its own would be made now (none in the last minute)."""
        return self.last is None or self.clock() - self.last >= ASK_INTERVAL

    def __call__(self, force: bool = False) -> bool:
        now = self.clock()
        if not force and self.last is not None and now - self.last < ASK_INTERVAL:
            return False
        self.last = now
        return self.ask()


ASKED = "A refresh was asked for just now: reload in a minute for newer data."


def loader(
    folder: Path,
    owner: int,
    ask_stop: Callable[[], tuple[bool, int | None] | None],
    asker: Asker | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> Callable[[], Demo]:
    """A loader for make_app: the snapshot judged at each request's own moment, with the stop
    helper's own answer on the marker (`ask_stop`). With `asker`, a page whose data is more
    than five minutes old, or can't be read, asks the fetcher for a refresh without waiting
    for it (owner's decision A5-1): the page shows what is there now, and says so."""

    def load_now() -> Demo:
        now = clock().astimezone(UTC)
        stop = stop_state(ask_stop())
        try:
            data = load(folder, now, stop, owner)
        except LiveError as error:
            # The data is unreadable, but the stop helper did answer: Settings still shows it
            # (Codex's review of 84b8698).
            error.stop = stop
            if asker is not None:
                # Before the first refresh, or a broken snapshot: a new one may help. Whether
                # the ask was handed over is said on the page (Codex's review of 4fc9805); None
                # when none was due yet (asked less than a minute ago).
                error.asked = asker() if asker.due() else None
            raise
        if asker is not None and now - data.refreshed_at > STALE_AFTER and asker():
            data = replace(data, notices=(*data.notices, ASKED))
        return data

    return load_now
