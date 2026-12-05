"""Phase A5b (issue #23), step 3: the screens on the fetcher's snapshot. Synthetic data only:
the snapshot is made by the fetcher from a fake GitHub, then read as the web app reads it."""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import socket
import tempfile
import threading
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from mission_control import checks, live, stopper, tasks, views
from mission_control.app import make_app
from mission_control.config import ConfigError, parse_app
from mission_control.demo import TASK_ID
from mission_control.tasks import Flag, State
from mission_fetcher import snapshot
from tests.fetcher_fixtures import NOW, REPO_A, Base, client, issue_node, pr_node

LATER = NOW + timedelta(minutes=7)
OFF = live.StopState(False, None)
MINE = os.getuid()  # the test files' owner: the fetcher here


def text_of(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


class Live(Base):
    def setUp(self):
        super().setUp()
        self.folder = self.base / "snapshot"
        self.snap = snapshot.refresh(self.cfg, client(self.fake), NOW)

    def write(self, name: str, data, raw: bytes | None = None) -> None:
        path = self.folder / name
        path.write_bytes(raw if raw is not None else json.dumps(data).encode())

    def load(self, now=LATER, stop=OFF, snap=None):
        self.write(live.SNAPSHOT, self.snap if snap is None else snap)
        return live.load(self.folder, now, stop, MINE)

    def status(self, result="failed", at=LATER - timedelta(minutes=1), reason="rate-limited"):
        return {
            "result": result,
            "attempt_at": at.isoformat(),
            "last_refresh": {"result": result, "reason": reason, "at": at.isoformat()},
        }

    def running(self, started):
        """A refresh under way (or stopped mid-way) after a good one before the data."""
        status = self.status(result="ok", at=NOW)
        status.update(result="running", attempt_at=started.isoformat())
        return status

    # ---------------------------------------------------------- the data

    def test_every_item_is_shown_as_the_model_judges_it_now(self):
        self.write(live.STATUS, self.status(result="ok"))
        data = self.load()
        self.assertEqual(data.source, "github")
        self.assertEqual(len(data.entries), len(self.snap["items"]))
        for entry, item in zip(data.entries, self.snap["items"], strict=True):
            judged = dict(item["task"], paused=False, as_of=LATER.isoformat())
            self.assertEqual(entry.status, tasks.derive(judged))
            self.assertEqual(entry.repo, item["repo"])
            self.assertTrue(TASK_ID.fullmatch(entry.id))
            self.assertIsNone(entry.risk)
        self.assertEqual(data.notices, ())
        self.assertIsNone(data.command(data.entries[0]))  # no commands from live data

    def test_the_banner_says_github_and_the_datas_age(self):
        data = self.load()
        page = text_of(views.home(data))
        self.assertIn("GitHub data as of 2026-11-24 12:00 UTC (7 minutes ago)", page)
        self.assertNotIn("Demo data", page)
        self.assertNotIn("risk:", page)

    def test_ages_in_words(self):
        for minutes, words in (
            (0, "just now"),
            (1, "1 minute ago"),
            (61, "1 hour ago"),
            (60 * 50, "2 days ago"),
        ):
            with self.subTest(minutes=minutes):
                self.assertEqual(views.age(NOW, NOW + timedelta(minutes=minutes)), words)

    def test_stale_checks_are_judged_when_the_page_is_drawn(self):
        node = pr_node(1, issue=issue_node(10))
        done = NOW - snapshot.CHECK_FRESH + timedelta(hours=1)
        for r in node["commits"]["nodes"][0]["commit"]["checkSuites"]["nodes"][0]["checkRuns"][
            "nodes"
        ]:
            r["completedAt"] = done.isoformat()
        self.fake.prs[REPO_A]["open"] = [node]
        self.snap = snapshot.refresh(self.cfg, client(self.fake), NOW)
        fresh = self.load(now=NOW + timedelta(minutes=30)).entries[0].status
        stale = self.load(now=NOW + timedelta(hours=2)).entries[0].status
        self.assertNotIn(Flag.CHECKS_EXPIRED, fresh.flags)
        self.assertIn(Flag.CHECKS_EXPIRED, stale.flags)

    def test_an_item_the_fetcher_couldnt_read_is_unknown_with_its_link(self):
        snap = copy.deepcopy(self.snap)
        snap["items"][0]["task"] = None
        entry = self.load(snap=snap).entries[0]
        self.assertEqual(entry.status.state, State.UNKNOWN)
        self.assertTrue(entry.status.needs_attention)
        self.assertEqual(views.section(entry.status), "alerts")
        number = snap["items"][0]["number"]
        self.assertEqual(views.github_link(entry)[0], f"https://github.com/{REPO_A}/pull/{number}")

    def test_an_items_own_bad_data_is_unknown_and_the_rest_still_shows(self):
        for bad in (
            None,
            7,
            {"repo": "not a repo", "number": 1},
            {"repo": REPO_A, "number": True},
            {"repo": REPO_A, "number": -1},
        ):
            with self.subTest(bad=bad):
                snap = copy.deepcopy(self.snap)
                snap["items"].insert(0, bad)
                data = self.load(snap=snap)
                self.assertEqual(data.entries[0].status.state, State.UNKNOWN)
                self.assertIsNone(views.github_link(data.entries[0]))
                self.assertEqual(len(data.entries), len(snap["items"]))

    def test_a_task_that_contradicts_its_item_is_unknown(self):
        for key, value in (("number", 999), ("repo", "example-owner/other")):
            with self.subTest(key=key):
                snap = copy.deepcopy(self.snap)
                snap["items"][0][key] = value
                entry = self.load(snap=snap).entries[0]
                self.assertEqual(entry.status.state, State.UNKNOWN)
                self.assertEqual(entry.events, ())

    def test_a_task_the_model_rejects_is_unknown(self):
        snap = copy.deepcopy(self.snap)
        snap["items"][0]["task"]["pull_request"]["head_sha"] = "not a sha"
        entry = self.load(snap=snap).entries[0]
        self.assertEqual(entry.status.state, State.UNKNOWN)

    def test_a_bad_title_is_replaced_never_shown(self):
        for title in ("", "x" * 201, "line\nbreak", 7):
            with self.subTest(title=title):
                snap = copy.deepcopy(self.snap)
                snap["items"][0]["title"] = title
                entry = self.load(snap=snap).entries[0]
                self.assertTrue(entry.title.startswith("Pull request #"))

    def test_ids_are_unique_and_fit_the_address(self):
        snap = copy.deepcopy(self.snap)
        snap["items"].append(copy.deepcopy(snap["items"][0]))
        entries = self.load(snap=snap).entries
        ids = [e.id for e in entries]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(TASK_ID.fullmatch(i) for i in ids))
        self.assertTrue(all(len(i) <= 64 for i in ids))
        # The same pull request twice contradicts itself: every copy is UNKNOWN, the first
        # included, whatever the order (Codex's review of 04b7c3e).
        self.assertEqual(entries[-1].status.state, State.UNKNOWN)
        self.assertEqual(entries[0].status.state, State.UNKNOWN)
        self.assertNotEqual(entries[1].status.state, State.UNKNOWN)

    def test_look_alike_repositories_never_share_an_address(self):
        # Codex's review of 8c3dcf8: "a-b/c" and "a/b-c" had the same address, and which one
        # got it depended on the order.
        first, second = live._slug("ex-a/b", 1), live._slug("ex/a-b", 1)
        self.assertNotEqual(first, second)
        self.assertEqual(live._slug("ex-a/b", 1), first)  # the same every time
        long_name = live._slug("example-owner/" + "x" * 100, 999_999_999)
        self.assertTrue(TASK_ID.fullmatch(long_name))

    # ---------------------------------------------------------- the snapshot itself

    def test_a_snapshot_that_cant_be_read_whole_is_refused(self):
        cases = {
            "missing": None,
            "not json": b"{",
            "not an object": b"[]",
            "too large": b" " * (live.MAX_SNAPSHOT + 1),
            "no version": json.dumps({**self.snap, "version": 2}).encode(),
            "bad time": json.dumps({**self.snap, "fetched_at": "noon"}).encode(),
            "naive time": json.dumps({**self.snap, "fetched_at": "2026-11-24T12:00:00"}).encode(),
            "past the calendar": json.dumps(
                {**self.snap, "fetched_at": "9999-12-31T23:59:59-23:59"}
            ).encode(),
            "items": json.dumps({**self.snap, "items": {}}).encode(),
            "truncated": json.dumps({**self.snap, "truncated": ["../x"]}).encode(),
        }
        for name, raw in cases.items():
            with self.subTest(name=name):
                path = self.folder / live.SNAPSHOT
                path.unlink(missing_ok=True)
                if raw is not None:
                    path.write_bytes(raw)
                with self.assertRaises(live.LiveError):
                    live.load(self.folder, LATER, OFF, MINE)

    def test_never_through_a_symlink_or_into_a_fifo(self):
        real = self.base / "elsewhere.json"
        real.write_text(json.dumps(self.snap))
        os.symlink(real, self.folder / live.SNAPSHOT)
        with self.assertRaises(live.LiveError):
            live.load(self.folder, LATER, OFF, MINE)
        os.unlink(self.folder / live.SNAPSHOT)
        os.mkfifo(self.folder / live.SNAPSHOT)
        with self.assertRaises(live.LiveError):
            live.load(self.folder, LATER, OFF, MINE)  # returns at once: opened without blocking
        os.unlink(self.folder / live.SNAPSHOT)
        self.write(live.SNAPSHOT, self.snap)
        linked = self.base / "linked"
        os.symlink(self.folder, linked)
        with self.assertRaises(live.LiveError):
            live.load(linked, LATER, OFF, MINE)  # a symlink on the folder's own path
        with self.assertRaises(live.LiveError):
            live.load(Path("relative"), LATER, OFF, MINE)

    def test_only_files_the_fetcher_alone_wrote_are_read(self):
        # Codex's review of 4f470ab: the start-up check vouched for the folder, but any file
        # in it was read.
        self.write(live.SNAPSHOT, self.snap)
        with self.assertRaises(live.LiveError):
            live.load(self.folder, LATER, OFF, MINE + 1)  # another account's file
        os.chmod(self.folder / live.SNAPSHOT, 0o664)
        with self.assertRaises(live.LiveError):
            live.load(self.folder, LATER, OFF, MINE)  # its group can write it
        os.chmod(self.folder / live.SNAPSHOT, 0o644)
        os.chmod(self.folder, 0o770)
        with self.assertRaises(live.LiveError):
            live.load(self.folder, LATER, OFF, MINE)  # the folder's group can write in it
        os.chmod(self.folder, 0o750)
        self.write(live.STATUS, self.status(result="ok"))
        os.chmod(self.folder / live.STATUS, 0o666)
        self.assertIn("can't be read", live.load(self.folder, LATER, OFF, MINE).notices[0])

    def test_left_out_pull_requests_and_future_dates_are_said(self):
        snap = {**self.snap, "truncated": [REPO_A]}
        said = " ".join(self.load(snap=snap).notices)
        self.assertIn(REPO_A, said)
        # Not only older ones: open pull requests may be missing too (Codex's review of 543f869).
        self.assertIn("open ones included", said)
        self.assertNotIn("older", said)
        early = self.load(now=NOW - timedelta(hours=1))
        self.assertIn("future", " ".join(early.notices))
        self.assertNotIn("(", text_of(views.home(early)).split("GitHub data as of")[1][:30])

    # ---------------------------------------------------------- the fetcher's status

    def test_a_refresh_that_failed_after_the_data_is_said_on_every_page(self):
        self.write(live.STATUS, self.status())
        data = self.load()
        self.assertEqual(
            data.notices,
            (
                "Couldn't refresh at 2026-11-24 12:06 UTC (rate-limited): showing the last good "
                "data.",
            ),
        )
        for page in (views.home(data), views.task_list(data), views.usage(data)):
            self.assertIn("Couldn&#x27;t refresh", page)
        self.assertEqual(len(data.entries), len(self.snap["items"]))  # the last good data

    def test_no_notice_for_success_or_a_failure_before_the_data(self):
        for status in (
            self.status(result="ok"),
            self.status(at=NOW - timedelta(minutes=1)),
            self.status(at=NOW),
        ):
            with self.subTest(status=status):
                self.write(live.STATUS, status)
                self.assertEqual(self.load().notices, ())

    def test_a_refresh_that_never_finished_is_said(self):
        # Codex's review of d31c06e: a fetcher stopped mid-refresh left "running" on top and the
        # previous good outcome in last_refresh.
        self.write(live.STATUS, self.running(NOW + timedelta(minutes=1)))
        self.assertEqual(
            self.load(now=NOW + timedelta(minutes=10)).notices,
            (
                "A refresh started at 2026-11-24 12:01 UTC never finished: the data shown may not "
                "be the latest.",
            ),
        )
        self.assertEqual(self.load(now=NOW + timedelta(minutes=3)).notices, ())  # under way
        # It wrote the snapshot, then never recorded its result (Codex's review of 8c3dcf8).
        self.write(live.STATUS, self.running(NOW))
        self.assertIn("never finished", self.load(now=NOW + timedelta(minutes=10)).notices[0])
        self.write(live.STATUS, self.running(NOW - timedelta(minutes=1)))  # before the data
        self.assertEqual(self.load(now=NOW + timedelta(minutes=30)).notices, ())
        bad = self.running(NOW)
        bad["attempt_at"] = "noon"
        self.write(live.STATUS, bad)
        self.assertIn("can't be read", self.load().notices[0])

    def test_a_token_that_wasnt_revoked_is_said(self):
        # Codex's review of 04b7c3e: a good refresh whose token outlived it read as all well.
        status = self.status(result="ok", at=NOW, reason="token-not-revoked")
        self.write(live.STATUS, status)
        self.assertIn("couldn't revoke its GitHub token", self.load().notices[0])
        status = self.status(result="ok", at=NOW - timedelta(hours=1), reason="token-not-revoked")
        self.write(live.STATUS, status)
        self.assertEqual(self.load().notices, ())  # an older refresh's: not this data's

    def test_a_snapshot_whose_token_wasnt_revoked_says_so_once(self):
        # Codex's review of 4d4a7c7: the status file may not have recorded it.
        self.write(live.STATUS, self.status(result="ok", at=NOW))
        snap = {**self.snap, "token_revoked": False}
        notices = self.load(snap=snap).notices
        self.assertEqual(len(notices), 1)
        self.assertIn("couldn't revoke its GitHub token", notices[0])
        self.write(live.STATUS, self.status(result="ok", at=NOW, reason="token-not-revoked"))
        self.assertEqual(len(self.load(snap=snap).notices), 1)  # said once
        # Another incident in the same minute is still said (Codex's review of 4f470ab).
        same_minute = self.status(
            result="ok", at=NOW + timedelta(seconds=30), reason="token-not-revoked"
        )
        self.write(live.STATUS, same_minute)
        self.assertEqual(len(self.load(snap=snap).notices), 2)
        # A newer incident is still said beside it (Codex's review of 84b8698).
        newer = self.status(
            result="ok", at=LATER - timedelta(minutes=1), reason="token-not-revoked"
        )
        self.write(live.STATUS, newer)
        self.assertEqual(len(self.load(snap=snap).notices), 2)
        self.assertTrue(self.snap["token_revoked"])
        self.write(live.STATUS, self.status(result="ok", at=NOW))
        self.assertEqual(self.load().notices, ())

    def test_a_self_check_that_kept_its_token_is_said(self):
        # Codex's review of 543f869: a self-check's failure is only in the top-level fields;
        # last_refresh keeps the previous, good refresh.
        status = self.status(result="ok", at=NOW)
        status.update(
            result="failed",
            reason="selfcheck-failed+token-not-revoked",
            attempt_at=(LATER - timedelta(minutes=1)).isoformat(),
        )
        self.write(live.STATUS, status)
        notices = self.load().notices
        self.assertEqual(len(notices), 1)
        self.assertIn("A check at 2026-11-24 12:06 UTC couldn't revoke", notices[0])
        # A failed refresh that kept its token is said once, from last_refresh.
        failed = self.status(reason="rate-limited+token-not-revoked")
        failed["reason"] = "rate-limited+token-not-revoked"
        self.write(live.STATUS, failed)
        self.assertEqual(len(self.load().notices), 1)

    def test_a_kept_token_is_said_even_with_last_refresh_unknown(self):
        # Codex's review of e268bb3: a null last_refresh hid the self-check's warning.
        status = {
            "result": "failed",
            "reason": "selfcheck-failed+token-not-revoked",
            "attempt_at": (LATER - timedelta(minutes=1)).isoformat(),
            "last_refresh": None,
        }
        self.write(live.STATUS, status)
        notices = " ".join(self.load().notices)
        self.assertIn("can't be read", notices)
        self.assertIn("couldn't revoke its GitHub token", notices)

    def test_a_malformed_latest_attempt_never_hides_a_failed_refresh(self):
        # Codex's review of 4fc9805.
        status = self.status()
        status["result"] = "odd"
        self.write(live.STATUS, status)
        notices = " ".join(self.load().notices)
        self.assertIn("can't be read", notices)
        self.assertIn("Couldn't refresh at", notices)

    def test_only_the_exact_reason_code_says_a_token_was_kept(self):
        # Codex's review of e268bb3: a substring of malformed data was taken for the warning.
        for reason in (
            "xtoken-not-revokedx",
            ["token-not-revoked"],
            "Token-Not-Revoked",
            "token-not-revoked\n",
        ):
            with self.subTest(reason=reason):
                status = self.status(result="ok", at=NOW)
                status.update(
                    result="failed",
                    reason=reason,
                    attempt_at=(LATER - timedelta(minutes=1)).isoformat(),
                )
                self.write(live.STATUS, status)
                self.assertEqual(self.load().notices, ())

    def test_an_odd_reason_is_never_shown(self):
        self.write(live.STATUS, self.status(reason="<script>"))
        self.assertIn("(unknown)", self.load().notices[0])

    def test_a_missing_or_unreadable_status_is_said(self):
        self.assertIn("missing", self.load().notices[0])
        for raw in (
            b"{",
            b"[]",
            # Null or missing: the fetcher couldn't say how its last refresh went (9f76868).
            json.dumps({"last_refresh": None, "result": "failed"}).encode(),
            json.dumps({"result": "failed"}).encode(),
            # A time whose offset takes it past the calendar (Codex's review of 9f76868).
            json.dumps(
                {"last_refresh": {"result": "failed", "at": "0001-01-01T00:00:00+01:00"}}
            ).encode(),
            json.dumps({"last_refresh": {"result": "odd"}}).encode(),
            json.dumps({"last_refresh": 7}).encode(),
        ):
            with self.subTest(raw=raw):
                self.write(live.STATUS, None, raw=raw)
                self.assertIn("can't be read", self.load().notices[0])

    # ---------------------------------------------------------- the stop switch

    def test_the_stop_helpers_answer_pauses_every_task_and_shows_since_when(self):
        set_at = datetime(2026, 11, 24, 11, 0, tzinfo=UTC)
        self.assertEqual(live.stop_state((False, None)), OFF)
        state = live.stop_state((True, int(set_at.timestamp())))
        self.assertEqual(state, live.StopState(True, set_at))
        data = self.load(stop=state)
        self.assertTrue(data.stop_switch_on)
        for entry in data.entries:
            if entry.status.would_be is not None:
                self.assertEqual(entry.status.state, State.PAUSED)
        self.assertIn("since 2026-11-24 11:00 UTC", text_of(views.settings(data)))

    def test_no_answer_from_the_stop_helper_is_not_known_never_off(self):
        state = live.stop_state(None)
        self.assertEqual(state, live.StopState(True, None, unreadable=True))
        data = self.load(stop=state)
        self.assertIn("whether Billy is stopped isn't known", " ".join(data.notices))
        # Never claimed as "no new runs start": it isn't known (Codex's review of 04b7c3e),
        # and no task says the stop switch paused it (Codex's review of 4d4a7c7).
        page = text_of(views.settings(data))
        self.assertIn("Stop switch: not known", page)
        self.assertNotIn("no new runs start", page)
        self.assertFalse(data.stop_switch_on)
        for entry in data.entries:
            self.assertNotEqual(entry.status.state, State.PAUSED)
            self.assertNotIn("Stop switch is on", " ".join(entry.status.reasons))
        self.assertNotIn("Paused by the stop switch", text_of(views.home(data)))
        self.assertEqual(live.stop_state((True, 10**20)), live.StopState(True, None))

    # ---------------------------------------------------------- the pages

    def test_the_stop_button_stays_on_settings_when_the_data_cant_be_read(self):
        # Codex's review of 9f76868: before the first refresh, the stop form was gone.
        from types import SimpleNamespace

        from mission_control.app import route

        def broken():
            raise live.LiveError("there is no snapshot yet")

        status, _, body = route("/settings", broken, SimpleNamespace(token="tok"))
        self.assertEqual(status, "200 OK")
        page = body.decode()
        self.assertIn('action="/stop"', page)
        self.assertIn("t be read just now", page)
        status, _, _ = route("/", broken, SimpleNamespace(token="tok"))
        self.assertNotEqual(status, "200 OK")
        # With the stop helper's answer, Settings still shows it (Codex's review of 84b8698).
        self.write(live.SNAPSHOT, None, raw=b"{")
        stop = live.loader(self.folder, MINE, lambda: (True, 1_700_000_000), clock=lambda: LATER)
        _, _, body = route("/settings", stop, SimpleNamespace(token="tok"))
        page = text_of(body.decode())
        self.assertIn("Stop switch: ON: no new runs start (since 2023-11-14", page)
        self.assertIn('action="/stop"', body.decode())

    def test_every_page_draws_from_the_live_data(self):
        self.write(live.SNAPSHOT, self.snap)
        app = make_app(live.loader(self.folder, MINE, lambda: (False, None), clock=lambda: LATER))
        data = live.load(self.folder, LATER, OFF, MINE)
        paths = ["/", "/tasks", "/usage", "/settings", *(f"/tasks/{e.id}" for e in data.entries)]
        for path in paths:
            with self.subTest(path=path):
                status, body = call(app, path)
                self.assertEqual(status, "200 OK")
                self.assertIn("GitHub data as of", body)

    def test_no_snapshot_is_data_unavailable_never_a_guess(self):
        app = make_app(live.loader(self.folder, MINE, lambda: (False, None), clock=lambda: LATER))
        status, body = call(app, "/")
        self.assertNotEqual(status, "200 OK")
        self.assertIn("could not be read", body)


def call(app, path: str) -> tuple[str, str]:
    from wsgiref.util import setup_testing_defaults

    environ: dict = {"PATH_INFO": path, "REQUEST_METHOD": "GET"}
    setup_testing_defaults(environ)
    seen = {}

    def start_response(status, headers, exc_info=None):
        seen["status"] = status

    body = b"".join(app(environ, start_response)).decode()
    return seen["status"], body


LIVE = {
    "snapshot_dir": "/example/data/snapshot",
    "fetcher_account": "example-fetcher",
    "fetcher_socket": "/example/run/fetch.sock",
}


class LiveConfig(unittest.TestCase):
    """The switch-over is a config change: the snapshot folder and the fetcher's account, or
    neither (the demo, as before)."""

    def text(self, **over) -> str:
        from tests.test_service import app_config_text

        return app_config_text(Path("/example/base"), **over)

    def test_without_the_keys_the_demo_stays(self):
        cfg = parse_app(self.text())
        self.assertIsNone(cfg.snapshot_dir)
        self.assertIsNone(cfg.fetcher_account)

    def test_with_them_the_snapshot_is_read(self):
        cfg = parse_app(self.text(**LIVE))
        self.assertEqual(cfg.snapshot_dir, Path("/example/data/snapshot"))
        self.assertEqual(cfg.fetcher_account, "example-fetcher")

    def test_one_alone_a_bad_value_or_a_marker_path_is_refused(self):
        for over in (
            {"snapshot_dir": "/example/data/snapshot"},
            {"fetcher_account": "example-fetcher"},
            {**LIVE, "snapshot_dir": "relative"},
            {**LIVE, "snapshot_dir": "/example/../x"},
            {**LIVE, "snapshot_dir": 7},
            {**LIVE, "fetcher_account": "root"},
            {**LIVE, "fetcher_account": "Not An Account"},
            # The stop state comes from the stop helper itself, never a configured path
            # (owner's decision, 2026-12-01; Codex's review of 8c3dcf8).
            {**LIVE, "stop_marker": "/example/control/STOP"},
        ):
            with self.subTest(over=over), self.assertRaises(ConfigError):
                parse_app(self.text(**over))


class LiveChecks(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(dir=Path.home()))
        os.chmod(self.base, 0o755)
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.folder = self.base / "snapshot"
        self.folder.mkdir(mode=0o750)
        self.cfg = parse_app(LiveConfig().text(**{**LIVE, "snapshot_dir": str(self.folder)}))
        self.mine = os.getuid()  # owns the test folders: the fetcher here

    def found(self, uid: int, fetcher: int | None) -> checks.Check:
        return checks.snapshot_checks(self.cfg, uid, fetcher)[0]

    def test_a_folder_owned_by_the_fetcher_passes(self):
        if self.mine == 0:
            self.skipTest("run as root: every folder here is root's")
        self.assertTrue(self.found(self.mine + 1000, self.mine).ok)

    def test_only_the_configured_fetcher_may_own_it(self):
        # Codex's review of 84b8698: any other owner was taken for the fetcher.
        other = self.mine + 1000
        self.assertIn("must be owned", self.found(other, self.mine + 2000).detail)
        self.assertIn("fetcher account", self.found(other, None).detail)  # no such account
        self.assertIn("fetcher account", self.found(self.mine, self.mine).detail)  # the app's
        self.assertIn("fetcher account", self.found(other, 0).detail)  # root

    def test_the_folder_must_be_real_readable_and_not_writable_by_others(self):
        fetcher, app = self.mine or 4321, self.mine + 1000
        if self.mine:
            os.chmod(self.folder, 0o770)
            self.assertIn("write", self.found(app, fetcher).detail)
        shutil.rmtree(self.folder)
        os.symlink(self.base, self.folder)
        self.assertIn("symlink", self.found(app, fetcher).detail)
        os.unlink(self.folder)
        self.assertIn("missing", self.found(app, fetcher).detail)

    def test_the_checks_run_only_with_the_live_keys(self):
        plain = parse_app(LiveConfig().text())
        names = [c.name for c in checks.app_checks(plain, self.base / "x", uid=self.mine)]
        self.assertNotIn("snapshot folder", names)
        names = [c.name for c in checks.app_checks(self.cfg, self.base / "x", uid=self.mine)]
        self.assertIn("snapshot folder", names)


class StopStatus(unittest.TestCase):
    """The stop helper's read-only STATUS answer (owner's decision, 2026-12-01)."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.control = self.base / "control"
        self.control.mkdir(mode=0o755)
        self.marker = self.control / stopper.MARKER

    def test_off_on_and_since_when(self):
        uid = os.getuid()
        self.assertEqual(stopper.marker_state(self.control, uid), stopper.OFF)
        self.marker.write_text("")
        os.utime(self.marker, (1_700_000_000, 1_700_000_000))
        self.assertEqual(stopper.marker_state(self.control, uid), b"on 1700000000\n")

    def test_anything_odd_is_an_error_never_off(self):
        uid = os.getuid()
        self.assertEqual(stopper.marker_state(self.base / "gone", uid), stopper.FAILED)
        self.assertEqual(stopper.marker_state(self.control, uid + 1), stopper.FAILED)  # not its own
        os.chmod(self.control, 0o777)
        self.assertEqual(stopper.marker_state(self.control, uid), stopper.FAILED)
        os.chmod(self.control, 0o755)
        self.marker.mkdir()
        self.assertEqual(stopper.marker_state(self.control, uid), stopper.FAILED)
        self.marker.rmdir()
        os.symlink(self.base, self.marker)
        self.assertEqual(stopper.marker_state(self.control, uid), stopper.FAILED)

    def serve_once(self, client_uid=None) -> Path:
        path = self.base / "stop.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        listener.listen(1)
        self.addCleanup(listener.close)
        self.lines: list[str] = []
        uid = os.getuid()
        thread = threading.Thread(
            target=stopper.serve,
            args=(listener, self.control, uid, uid if client_uid is None else client_uid),
            kwargs={"log": self.lines.append, "once": True},
            daemon=True,
        )
        thread.start()
        self.addCleanup(thread.join, 5)
        return path

    def test_end_to_end_and_read_only(self):
        uid = os.getuid()
        path = self.serve_once()
        self.assertEqual(stopper.request_status(path, frozenset({uid})), (False, None))
        self.assertFalse(self.marker.exists())  # asking never stops
        self.marker.write_text("")
        os.utime(self.marker, (1_700_000_000, 1_700_000_000))
        path.unlink()
        path = self.serve_once()
        self.assertEqual(stopper.request_status(path, frozenset({uid})), (True, 1_700_000_000))

    def test_only_the_helper_and_only_for_the_web_app(self):
        uid = os.getuid()
        path = self.serve_once()
        self.assertIsNone(stopper.request_status(path, frozenset({uid + 1})))  # not the helper
        path.unlink()
        path = self.serve_once(client_uid=uid + 1)  # we aren't the web app's account
        self.assertIsNone(stopper.request_status(path, frozenset({uid})))
        self.assertIsNone(stopper.request_status(self.base / "gone.sock", frozenset({uid})))

    def test_odd_replies_are_not_known(self):
        for reply in (b"", b"on\n", b"on x\n", b"off", b"maybe\n", b"on 1\nextra"):
            with self.subTest(reply=reply), mock.patch.object(stopper, "_ask", return_value=reply):
                self.assertIsNone(stopper.request_status(Path("/x"), frozenset()))
