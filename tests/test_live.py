"""Phase A5b (issue #23), step 3: the screens on the fetcher's snapshot. Synthetic data only:
the snapshot is made by the fetcher from a fake GitHub, then read as the web app reads it."""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from mission_control import checks, live, tasks, views
from mission_control.app import make_app
from mission_control.config import ConfigError, parse_app
from mission_control.demo import TASK_ID
from mission_control.tasks import Flag, State
from mission_fetcher import snapshot
from tests.fetcher_fixtures import NOW, REPO_A, Base, client, issue_node, pr_node

LATER = NOW + timedelta(minutes=7)
OFF = live.StopState(False, None)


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
        return live.load(self.folder, now, stop)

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
        ids = [e.id for e in self.load(snap=snap).entries]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(TASK_ID.fullmatch(i) for i in ids))
        self.assertTrue(all(len(i) <= 64 for i in ids))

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
                    live.load(self.folder, LATER, OFF)

    def test_never_through_a_symlink_or_into_a_fifo(self):
        real = self.base / "elsewhere.json"
        real.write_text(json.dumps(self.snap))
        os.symlink(real, self.folder / live.SNAPSHOT)
        with self.assertRaises(live.LiveError):
            live.load(self.folder, LATER, OFF)
        os.unlink(self.folder / live.SNAPSHOT)
        os.mkfifo(self.folder / live.SNAPSHOT)
        with self.assertRaises(live.LiveError):
            live.load(self.folder, LATER, OFF)  # returns at once: opened without blocking
        os.unlink(self.folder / live.SNAPSHOT)
        self.write(live.SNAPSHOT, self.snap)
        linked = self.base / "linked"
        os.symlink(self.folder, linked)
        with self.assertRaises(live.LiveError):
            live.load(linked, LATER, OFF)  # a symlink on the folder's own path
        with self.assertRaises(live.LiveError):
            live.load(Path("relative"), LATER, OFF)

    def test_left_out_pull_requests_and_future_dates_are_said(self):
        snap = {**self.snap, "truncated": [REPO_A]}
        self.assertIn(REPO_A, " ".join(self.load(snap=snap).notices))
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
                "A refresh started at 2026-11-24 12:01 UTC never finished: showing the last good "
                "data.",
            ),
        )
        self.assertEqual(self.load(now=NOW + timedelta(minutes=3)).notices, ())  # under way
        self.write(live.STATUS, self.running(NOW - timedelta(minutes=1)))  # before the data
        self.assertEqual(self.load(now=NOW + timedelta(minutes=30)).notices, ())
        bad = self.running(NOW)
        bad["attempt_at"] = "noon"
        self.write(live.STATUS, bad)
        self.assertIn("can't be read", self.load().notices[0])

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

    def test_the_stop_marker_pauses_every_task_and_shows_since_when(self):
        marker = self.base / "STOP"
        self.assertEqual(live.stop_marker(marker), OFF)
        marker.write_text("")
        set_at = datetime(2026, 11, 24, 11, 0, tzinfo=UTC)
        os.utime(marker, (set_at.timestamp(), set_at.timestamp()))
        state = live.stop_marker(marker)
        self.assertEqual(state, live.StopState(True, set_at))
        data = self.load(stop=state)
        self.assertTrue(data.stop_switch_on)
        for entry in data.entries:
            if entry.status.would_be is not None:
                self.assertEqual(entry.status.state, State.PAUSED)
        self.assertIn("since 2026-11-24 11:00 UTC", text_of(views.settings(data)))

    def test_a_marker_that_cant_be_read_is_shown_as_on_never_off(self):
        marker = self.base / "STOP"
        marker.mkdir()
        self.assertEqual(live.stop_marker(marker), live.StopState(True, None, unreadable=True))
        marker.rmdir()
        os.symlink(self.base / "nowhere", marker)
        state = live.stop_marker(marker)
        self.assertTrue(state.on and state.unreadable)
        data = self.load(stop=state)
        self.assertIn("stop switch", " ".join(data.notices))

    def test_a_missing_marker_folder_is_never_off(self):
        # Codex's review of 9f76868: only a missing marker in a present folder is "off".
        for path in (self.base / "gone" / "STOP", self.base / "file" / "STOP"):
            with self.subTest(path=path):
                (self.base / "file").write_text("")
                self.assertEqual(live.stop_marker(path), live.StopState(True, None, True))
        linked = self.base / "linked"
        os.symlink(self.base, linked)
        self.assertTrue(live.stop_marker(linked / "STOP").unreadable)  # a symlink on its path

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

    def test_every_page_draws_from_the_live_data(self):
        self.write(live.SNAPSHOT, self.snap)
        app = make_app(live.loader(self.folder, self.base / "STOP", clock=lambda: LATER))
        data = live.load(self.folder, LATER, OFF)
        paths = ["/", "/tasks", "/usage", "/settings", *(f"/tasks/{e.id}" for e in data.entries)]
        for path in paths:
            with self.subTest(path=path):
                status, body = call(app, path)
                self.assertEqual(status, "200 OK")
                self.assertIn("GitHub data as of", body)

    def test_no_snapshot_is_data_unavailable_never_a_guess(self):
        app = make_app(live.loader(self.folder, self.base / "STOP", clock=lambda: LATER))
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


class LiveConfig(unittest.TestCase):
    """The switch-over is a config change: both keys, or neither (the demo, as before)."""

    def text(self, **over) -> str:
        from tests.test_service import app_config_text

        return app_config_text(Path("/example/base"), **over)

    def test_neither_key_keeps_the_demo(self):
        cfg = parse_app(self.text())
        self.assertIsNone(cfg.snapshot_dir)
        self.assertIsNone(cfg.stop_marker)

    def test_both_keys_read_the_snapshot(self):
        cfg = parse_app(
            self.text(snapshot_dir="/example/data/snapshot", stop_marker="/example/control/STOP")
        )
        self.assertEqual(cfg.snapshot_dir, Path("/example/data/snapshot"))
        self.assertEqual(cfg.stop_marker, Path("/example/control/STOP"))

    def test_one_key_alone_or_a_bad_path_is_refused(self):
        for over in (
            {"snapshot_dir": "/example/data/snapshot"},
            {"stop_marker": "/example/control/STOP"},
            {"snapshot_dir": "relative", "stop_marker": "/example/control/STOP"},
            {"snapshot_dir": "/example/../x", "stop_marker": "/example/control/STOP"},
            {"snapshot_dir": 7, "stop_marker": "/example/control/STOP"},
            # Named as the stop helper names its marker, or refused (Codex's review of d31c06e).
            {"snapshot_dir": "/example/data/snapshot", "stop_marker": "/example/control/stop"},
            {"snapshot_dir": "/example/data/snapshot", "stop_marker": "/example/control"},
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
        self.cfg = parse_app(
            LiveConfig().text(snapshot_dir=str(self.folder), stop_marker=str(self.base / "STOP"))
        )

    def found(self, uid: int) -> checks.Check:
        return checks.snapshot_checks(self.cfg, uid, None)[0]

    def test_a_folder_owned_by_another_account_passes(self):
        # Owned by whoever runs the tests; the web app is "another" account here.
        mine = os.getuid()
        if mine == 0:
            self.skipTest("run as root: every folder here is root's")
        self.assertTrue(self.found(mine + 1000).ok)

    def test_the_folder_must_be_real_readable_and_not_the_apps_own(self):
        mine = os.getuid()
        self.assertIn("fetcher", self.found(mine).detail)  # the web app's own folder
        os.chmod(self.folder, 0o770 if mine else 0o750)
        if mine:
            self.assertIn("write", self.found(mine + 1000).detail)
        shutil.rmtree(self.folder)
        os.symlink(self.base, self.folder)
        self.assertIn("symlink", self.found(mine + 1000).detail)
        os.unlink(self.folder)
        self.assertIn("missing", self.found(mine + 1000).detail)

    def test_the_markers_folder_may_not_be_shared_and_sticky(self):
        # Codex's review of 9f76868: another account could create the marker there.
        shared = self.base / "shared"
        shared.mkdir()
        os.chmod(shared, 0o1777)
        cfg = parse_app(
            LiveConfig().text(snapshot_dir=str(self.folder), stop_marker=str(shared / "STOP"))
        )
        marker = checks.snapshot_checks(cfg, os.getuid(), os.getuid())[3]
        self.assertFalse(marker.ok)

    def test_the_markers_folder_must_be_the_stop_helpers_own(self):
        # Codex's review of d31c06e: an independent path could show "off" after a stop.
        control = self.base / "control"
        control.mkdir(mode=0o755)
        cfg = parse_app(
            LiveConfig().text(snapshot_dir=str(self.folder), stop_marker=str(control / "STOP"))
        )
        mine = os.getuid()
        self.assertTrue(checks.snapshot_checks(cfg, mine + 1000, mine)[1].ok)
        self.assertFalse(checks.snapshot_checks(cfg, mine, mine + 1000)[1].ok)
        self.assertFalse(checks.snapshot_checks(cfg, mine, None)[1].ok)

    def test_the_checks_run_only_with_the_live_keys(self):
        plain = parse_app(LiveConfig().text())
        names = [c.name for c in checks.app_checks(plain, self.base / "x", uid=os.getuid())]
        self.assertNotIn("snapshot folder", names)
        names = [c.name for c in checks.app_checks(self.cfg, self.base / "x", uid=os.getuid())]
        self.assertIn("snapshot folder", names)
