"""Phase A5b (issue #23), step 4: refresh on demand. The Refresh button (POST /refresh, checked
exactly as the stop is) and a page whose data is more than five minutes old ask the fetcher
for a refresh, without waiting for it. Synthetic data only."""

from __future__ import annotations

import os
import socket
import threading
import unittest
from datetime import timedelta
from pathlib import Path

from mission_control import live
from mission_control.app import Service, make_app
from mission_control.config import parse_app
from mission_control.events import Events
from mission_fetcher import snapshot
from tests import test_service
from tests.fetcher_fixtures import NOW, Base, client
from tests.test_live import MINE
from tests.test_service import ORIGIN, OWNER, app_config_text, signed_in, tmpdir


class AskRefresh(unittest.TestCase):
    def setUp(self):
        self.base = tmpdir(self)

    def listen(self) -> tuple[Path, list[bytes]]:
        path = self.base / "fetch.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        listener.listen(1)
        self.addCleanup(listener.close)
        got: list[bytes] = []

        def accept():
            conn, _ = listener.accept()
            with conn:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(64)
                    if not chunk:
                        break
                    data += chunk
                got.append(data)

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        return path, got

    def test_it_hands_over_the_one_request_and_hangs_up(self):
        path, got = self.listen()
        self.assertTrue(live.ask_refresh(path, frozenset({MINE})))
        threading.Event().wait(0.2)
        self.assertEqual(got, [b"REFRESH\n"])

    def test_only_to_the_fetcher(self):
        path, got = self.listen()
        self.assertFalse(live.ask_refresh(path, frozenset({MINE + 1})))  # someone else listens
        self.assertFalse(live.ask_refresh(self.base / "gone.sock", frozenset({MINE})))


class FetcherLog(unittest.TestCase):
    def test_a_refresh_whose_caller_hung_up_is_logged_as_done(self):
        # Codex's review of 4fc9805: the app hangs up at once, and the fetcher logged its
        # finished refresh as a connection error.
        from types import SimpleNamespace

        from mission_fetcher import server

        a, b = socket.socketpair()
        self.addCleanup(a.close)
        b.sendall(server.REQUEST)
        b.close()
        refresher = SimpleNamespace(run=lambda: server.OK)
        result = server.handle(a, refresher, os.getuid())
        self.assertEqual(result, "refresh: ok (reply not sent)")


class AskerFloor(unittest.TestCase):
    def test_at_most_once_a_minute_unless_pressed(self):
        t = [100.0]
        asks = []
        asker = live.Asker(lambda: asks.append(1) or True, clock=lambda: t[0])
        self.assertTrue(asker())
        self.assertFalse(asker())  # opening another page a moment later asks nothing
        self.assertTrue(asker(force=True))  # the button always asks; the fetcher keeps a floor
        t[0] += 61
        self.assertTrue(asker())
        self.assertEqual(len(asks), 3)


class PageOpen(Base):
    """A page whose data is more than five minutes old asks for a refresh (A5-1)."""

    def setUp(self):
        super().setUp()
        self.folder = self.base / "snapshot"
        (self.folder / live.SNAPSHOT).write_text(
            __import__("json").dumps(snapshot.refresh(self.cfg, client(self.fake), NOW))
        )
        self.asks = 0

    def ask(self) -> bool:
        self.asks += 1
        return True

    def load(self, minutes: float, folder: Path | None = None):
        asker = live.Asker(self.ask, clock=lambda: 0.0)
        return live.loader(
            folder or self.folder,
            MINE,
            lambda: (False, None),
            asker,
            clock=lambda: NOW + timedelta(minutes=minutes),
        )

    def test_old_data_asks_and_says_so(self):
        data = self.load(6)()
        self.assertEqual(self.asks, 1)
        self.assertIn(live.ASKED, data.notices)
        self.assertEqual(len(data.entries), 3)  # the page shows what is there now

    def test_fresh_data_asks_nothing(self):
        data = self.load(4)()
        self.assertEqual(self.asks, 0)
        self.assertNotIn(live.ASKED, data.notices)

    def test_once_a_minute_however_many_pages(self):
        load = self.load(6)
        load(), load(), load()
        self.assertEqual(self.asks, 1)
        self.assertNotIn(live.ASKED, load().notices)

    def test_the_button_is_on_home_only_with_github_data(self):
        from mission_control import views
        from mission_control.demo import load_file

        page = views.home(self.load(4)(), refresh_token="tok")
        self.assertIn('action="/refresh"', page)
        self.assertNotIn('action="/refresh"', views.home(load_file(), refresh_token="tok"))

    def test_no_data_yet_asks_too_and_says_whether_it_was_handed_over(self):
        # Codex's review of 4fc9805: the unavailable page didn't say.
        from mission_control import views

        empty = self.base / "empty"
        empty.mkdir(mode=0o750)
        load = self.load(0, empty)
        with self.assertRaises(live.LiveError) as caught:
            load()
        self.assertEqual(self.asks, 1)
        self.assertIs(caught.exception.asked, True)
        self.assertIn("A refresh was asked for", views.unavailable(True))
        with self.assertRaises(live.LiveError) as again:
            load()  # within the minute: none asked, none claimed
        self.assertIsNone(again.exception.asked)
        self.assertEqual(self.asks, 1)
        self.assertIn("couldn't be handed to the fetcher", views.unavailable(False))
        self.assertNotIn("answer", views.unavailable(False))  # it never waits for one
        self.assertNotIn("refresh", views.unavailable(None))


class RefreshButton(unittest.TestCase):
    """POST /refresh: checked exactly as the stop is; it only asks."""

    # Borrowed, not inherited: inheriting would run the stop's own tests again here.
    call = test_service.ServiceMode.call
    logged = test_service.ServiceMode.logged

    def setUp(self):
        self.base = tmpdir(self)
        self.cfg = parse_app(app_config_text(self.base))
        self.events = Events(self.base / "events.db")
        self.events.initialise()
        self.asked: list[bool] = []
        self.answer = True
        self.service = Service(
            config=self.cfg,
            events=self.events,
            stop=lambda: True,
            auth=signed_in(self.base),
            token="test-token",
            refresh=self.fake_refresh,
        )
        self.app = make_app(service=self.service)

    def fake_refresh(self) -> bool:
        self.asked.append(True)
        return self.answer

    def post(self, token="test-token", **over):
        body = f"token={token}".encode()
        headers = {
            "HTTP_ORIGIN": ORIGIN,
            "HTTP_SEC_FETCH_SITE": "same-origin",
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
            "CONTENT_LENGTH": str(len(body)),
        }
        headers.update(over)
        for key in [k for k, v in headers.items() if v is None]:
            del headers[key]
        login = headers.pop("login", OWNER)
        return self.call("/refresh", "POST", login=login, body=body, **headers)

    def test_a_valid_press_asks_once(self):
        status, _, body = self.post()
        self.assertEqual(status, "200 OK")
        self.assertIn("Refresh asked", body)
        self.assertEqual(self.asked, [True])
        record = self.logged()[-1]
        self.assertEqual((record["kind"], record["result"]), ("refresh", "asked"))

    def test_no_answer_from_the_fetcher_is_said(self):
        self.answer = False
        status, _, body = self.post()
        self.assertEqual(status, "503 Service Unavailable")
        self.assertIn("couldn", body)
        self.assertEqual(self.logged()[-1]["result"], "failed")

    def test_every_check_of_the_stop_applies(self):
        for over in (
            {"token": "wrong"},
            {"HTTP_ORIGIN": "https://elsewhere.example"},
            {"HTTP_ORIGIN": None},
            {"HTTP_SEC_FETCH_SITE": "cross-site"},
            {"CONTENT_TYPE": "text/plain"},
            {"login": "someone@example.com"},
        ):
            with self.subTest(over=over):
                status, _, _ = self.post(**over)
                self.assertIn(status.split()[0], ("403",), over)
        self.assertEqual(self.asked, [])

    def test_only_post(self):
        status, headers, _ = self.call("/refresh")
        self.assertEqual(status, "405 Method Not Allowed")
        self.assertEqual(headers["Allow"], "POST")
        self.assertEqual(self.asked, [])

    def test_without_a_fetcher_there_is_no_refresh_route(self):
        self.service.refresh = None
        self.assertEqual(self.post()[0], "405 Method Not Allowed")  # read-only, as before
        self.assertEqual(self.asked, [])


if __name__ == "__main__":
    unittest.main()
