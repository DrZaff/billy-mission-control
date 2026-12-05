"""The stop helper: the only thing that sets Billy's stop marker for Mission Control.

It runs as its own account, the one that owns the control folder (A4-pre in the main
repository), on a Unix socket that systemd hands it. It accepts exactly two requests, the bytes
`STOP\\n` and, read-only, `STATUS\\n` (is the marker set? phase A5b, owner's decision of
2026-12-01, so the pages show the marker the helper itself sets, never one a config names), and
only from the web app's account, checked through the operating system (SO_PEERCRED), not only
the socket's permissions. It takes no paths, arguments or commands.

It creates the marker atomically, without following symlinks, writes it to disk (the file and
its folder), and only then replies `stopped`. It has no code that removes or changes a marker:
the web app can ask for a stop but never clear one. Only the owner clears it, on the server.
"""

from __future__ import annotations

import os
import queue
import re
import socket
import stat
import struct
import threading
from collections.abc import Callable
from pathlib import Path

MARKER = "STOP"
REQUEST = b"STOP\n"
STATUS_REQUEST = b"STATUS\n"
STOPPED = b"stopped\n"
OFF = b"off\n"
REFUSED = b"refused\n"
FAILED = b"error\n"
TIMEOUT = 5.0
MAX_REQUEST = 16
LOG_BACKLOG = 100  # log lines held while the journal is stalled; later ones are dropped


def peer_uid(conn: socket.socket) -> int | None:
    """The account on the other end of a Unix socket, from the kernel, or None."""
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    except (OSError, AttributeError):
        return None
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid


def set_marker(control_dir: Path, owner: int) -> bool:
    """Create the marker, durably. True only if a regular marker file owned by `owner` now
    exists in a folder owned by `owner` that nobody else can write to."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        folder = os.open(control_dir, flags)
    except OSError:
        return False
    try:
        info = os.fstat(folder)
        if info.st_uid != owner or info.st_mode & 0o022:
            return False
        create = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(MARKER, create, 0o644, dir_fd=folder)
        except FileExistsError:
            # Already stopped: confirm it is a real marker, and write it (the file itself, then
            # the folder) to disk again, in case an earlier attempt failed before its fsync.
            # Check the type before opening, and never block on the open: a FIFO in the
            # marker's place would otherwise hang the helper until a writer appeared.
            before = os.stat(MARKER, dir_fd=folder, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode):
                return False
            nonblocking = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            fd = os.open(MARKER, nonblocking, dir_fd=folder)
            try:
                existing = os.fstat(fd)
                if not stat.S_ISREG(existing.st_mode) or existing.st_uid != owner:
                    return False
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(folder)
            return True
        try:
            os.fchmod(fd, 0o644)
            os.write(fd, b"Set by Mission Control's stop button.\n")
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(folder)
        return True
    except OSError:
        return False
    finally:
        os.close(folder)


def marker_state(control_dir: Path, owner: int) -> bytes:
    """The marker's state, read-only: `on <seconds since 1970>` (when it was set), `off` (the
    folder is the helper's own and holds no marker), or `error` for anything else, which the
    app shows as on, never as off. It opens nothing but its own folder, and reads nothing but
    the marker's metadata."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        folder = os.open(control_dir, flags)
    except OSError:
        return FAILED
    try:
        info = os.fstat(folder)
        if info.st_uid != owner or info.st_mode & 0o022:
            return FAILED
        try:
            marker = os.stat(MARKER, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            return OFF
        if not stat.S_ISREG(marker.st_mode) or marker.st_uid != owner:
            return FAILED
        return f"on {int(marker.st_mtime)}\n".encode()
    except OSError:
        return FAILED
    finally:
        os.close(folder)


def _read_request(conn: socket.socket) -> bytes:
    data = b""
    try:
        while len(data) < MAX_REQUEST and not data.endswith(b"\n"):
            chunk = conn.recv(MAX_REQUEST - len(data))
            if not chunk:
                break
            data += chunk
    except TimeoutError:
        pass  # an incomplete request is simply not a stop request
    return data


def handle(conn: socket.socket, control_dir: Path, owner: int, client_uid: int) -> str:
    """Serve one connection. Returns what happened, for the helper's own log line."""
    conn.settimeout(TIMEOUT)
    try:
        if peer_uid(conn) != client_uid:
            conn.sendall(REFUSED)
            return "refused: wrong account"
        request = _read_request(conn)
        if request == STATUS_REQUEST:
            conn.sendall(marker_state(control_dir, owner))
            return "status"
        if request != REQUEST:
            conn.sendall(REFUSED)
            return "refused: not a stop request"
        if set_marker(control_dir, owner):
            conn.sendall(STOPPED)
            return "stopped"
        conn.sendall(FAILED)
        return "error: the marker could not be set"
    except OSError:
        return "error: connection"


def _print_line(text: str) -> None:
    """Print one line, flushed at once. Under systemd, stdout is a pipe, and Python holds
    unflushed lines in a buffer: a stop could be done but not yet in the journal (A4c). A
    broken stdout is ignored: the marker is the record that matters."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        pass


class LineLog:
    """The helper's log. A call queues the line and returns at once; one writer thread prints
    the lines in order. The request loop never waits on the journal (Codex, A4c): if it stalls,
    up to `backlog` lines wait, newer ones are dropped, and stops are still answered."""

    def __init__(self, write: Callable[[str], None] = _print_line, backlog: int = LOG_BACKLOG):
        self._write = write
        self._lines: queue.Queue[str] = queue.Queue(maxsize=backlog)
        self._start = threading.Lock()
        self._writer: threading.Thread | None = None

    def __call__(self, text: str) -> None:
        with self._start:
            if self._writer is None:
                self._writer = threading.Thread(target=self._drain, daemon=True)
                self._writer.start()
        try:
            self._lines.put_nowait(text)
        except queue.Full:
            pass

    def _drain(self) -> None:
        while True:
            self._write(self._lines.get())


log_line = LineLog()


def serve(
    listener: socket.socket,
    control_dir: Path,
    owner: int,
    client_uid: int,
    log: Callable[[str], None] = log_line,
    once: bool = False,
) -> None:
    """Answer requests one at a time. Each connection has a short timeout, so a stuck client
    holds the helper for at most TIMEOUT seconds. The connection is closed before the log line
    is handed over: the app confirms a stop only at the end of the connection. With the default
    log, handing a line over never waits either (LineLog), so a stalled journal never holds
    back this confirmation or the next request (Codex, A4c)."""
    while True:
        conn, _ = listener.accept()
        with conn:
            result = handle(conn, control_dir, owner, client_uid)
        if result != "status":  # asked on every page: not worth a journal line each time
            log("stop helper: " + result)
        if once:
            return


def confirmers(helper_uid: int) -> frozenset[int]:
    """Who may own the listening socket a stop confirmation comes from: the stop helper, or root.
    With systemd socket activation, systemd (root) creates the listener and hands it to the
    helper, so the kernel reports root as the listener's account. That is safe because the
    start-up checks allow only root and the helper to own the folders above the stop socket:
    no other account can put a socket at that path."""
    return frozenset({0, helper_uid})


def _ask(path: Path, allowed: frozenset[int], request: bytes, timeout: float) -> bytes | None:
    """One request to the helper: its reply, or None if nothing answered, or what answered
    isn't the helper (its listener's account, checked by the kernel, isn't `allowed`)."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(path))
            if peer_uid(conn) not in allowed:
                return None
            conn.sendall(request)
            reply = b""
            while len(reply) < 32:
                chunk = conn.recv(32 - len(reply))
                if not chunk:
                    break
                reply += chunk
    except OSError:
        return None
    return reply


STATE = re.compile(rb"on ([0-9]{1,12})\n")


def request_status(
    path: Path, allowed: frozenset[int], timeout: float = 1.0
) -> tuple[bool, int | None] | None:
    """The web app's side of STATUS: (True, when it was set) or (False, None), or None when the
    state isn't known (no answer, an error, or anything unexpected), which the app shows as
    on. A short timeout: it is asked as a page is drawn."""
    reply = _ask(path, allowed, STATUS_REQUEST, timeout)
    if reply == OFF:
        return False, None
    match = STATE.fullmatch(reply or b"")
    return (True, int(match.group(1))) if match else None


def request_stop(path: Path, allowed: frozenset[int], timeout: float = TIMEOUT) -> bool:
    """The web app's side: ask the helper to stop. True only on `stopped` over a socket whose
    listener belongs to an `allowed` account (checked by the kernel), so nothing else that
    manages to listen at the socket's path can fake a confirmation."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(path))
            if peer_uid(conn) not in allowed:
                return False
            conn.sendall(REQUEST)
            reply = b""
            while len(reply) < 32:
                chunk = conn.recv(32 - len(reply))
                if not chunk:
                    break
                reply += chunk
    except OSError:
        return False
    return reply == STOPPED
