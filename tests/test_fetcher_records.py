"""Billy's run records in the fetcher (A5b, step 5; website issue #228): the helper's answer is
taken only whole, reviews count for a pull request only by its own commits, publishes only by
its number, and anything short of that leaves every task's runs "not read"."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from mission_control import live, tasks
from mission_fetcher import config as fconfig
from mission_fetcher import records, snapshot
from tests.fetcher_fixtures import (
    BASE,
    NOW,
    REPO_A,
    REPO_B,
    SHA1,
    Base,
    client,
    config_data,
    issue_node,
    pr_node,
)

AT = int(NOW.timestamp()) - 3600
OLD = "d" * 40
NAME_A = REPO_A.split("/")[1]
NAME_B = REPO_B.split("/")[1]


def bid(name: str) -> str:
    """A branch as the records helper shares it: its SHA-256."""
    return hashlib.sha256(name.encode()).hexdigest()


def review(
    sha=SHA1, repo=NAME_A, verdict="no_blocking_findings", findings=(), branch="claude/task-1"
):
    return {
        "step": "review",
        "repo": repo,
        "sha": sha,
        "merge_base": "e" * 40,
        "reviewed_at": AT,
        "verdict": verdict,
        "findings": [{"severity": s} for s in findings],
        "source_id": bid(branch),
        "recorded_at": AT,
    }


def publish(pr=1, sha=SHA1, repo=NAME_A, source=None, branch=None):
    return {
        "step": "publish",
        "repo": repo,
        "sha": sha,
        "pr": pr,
        "pr_head": sha,
        "source_id": bid(source or f"claude/task-{pr}"),
        "branch_id": bid(branch or f"claude/task-{pr}"),
        "recorded_at": AT + 60,
    }


def fetch(repo=NAME_A):
    return {
        "step": "fetch",
        "repo": repo,
        "sha": SHA1,
        "main": "f" * 40,
        "fetched_at": AT,
        "via": "GitHub",
        "files": 3,
        "recorded_at": AT,
    }


def runs_of(*args):
    """The runs alone, for a full list (partial lists are checked where they matter)."""
    runs, partial, unsure = snapshot._runs(*args)
    if partial or unsure:
        raise AssertionError("a partial list where a full one was expected")
    return runs


def reply(recs, **end) -> bytes:
    tail = {"end": True, "journal": "ok", "records": len(recs), "complete": True, "unreadable": 0}
    tail.update(end)
    lines = [json.dumps(r, sort_keys=True) for r in recs] + [json.dumps(tail, sort_keys=True)]
    return ("\n".join(lines) + "\n").encode()


def fake_stat(path):
    """Each helper's socket its own file, as on disk; "//x" and "/x" one."""
    return os.stat_result(
        (0, hash(os.path.normpath(str(path)).lstrip("/")), 1, 0, 0, 0, 0, 0, 0, 0)
    )


class Parse(unittest.TestCase):
    def test_a_whole_answer_is_taken(self):
        recs = [review(), publish(), fetch()]
        self.assertEqual(records.parse(reply(recs)), recs)
        self.assertEqual(records.parse(reply([], journal="missing")), [])

    def test_anything_short_of_whole_is_refused(self):
        good = reply([review()])
        cases = {
            "cut off": good[:-1],
            "no end line": reply([review()]).rsplit(b"\n", 2)[0] + b"\n",
            "count off": reply([review()], records=2),
            "untrusted journal": reply([review()], journal="untrusted"),
            "incomplete": reply([review()], complete=False),
            "unreadable": reply([review()], unreadable=1),
            "extra end key": reply([review()], note="x"),
            "not text": b"\xff\n",
            "empty": b"",
        }
        for label, data in cases.items():
            with self.subTest(label), self.assertRaises(records.Unread):
                records.parse(data)

    def test_every_record_is_checked(self):
        bad = {
            "unknown field": dict(review(), summary="free text"),
            "bad sha": dict(review(), sha="A" * 40),
            "bad verdict": dict(review(), verdict="maybe"),
            "owner in repo": dict(review(), repo=REPO_A),
            "finding words": dict(review(), findings=[{"severity": "note", "text": "x"}]),
            "no recorded_at": {k: v for k, v in review().items() if k != "recorded_at"},
            "review without verdict": {k: v for k, v in review().items() if k != "verdict"},
            "publish without pr": {k: v for k, v in publish().items() if k != "pr"},
            "pr zero": dict(publish(), pr=0),
            "pr bool": dict(publish(), pr=True),
            "unknown step": dict(review(), step="build"),
            "review without its branch": {k: v for k, v in review().items() if k != "source_id"},
            "publish without the pr's branch": {
                k: v for k, v in publish().items() if k != "branch_id"
            },
            "a branch name, not its hash": dict(review(), source_id="claude/task-1"),
            # Codex's review of 15f8677: failed, yet the PR's head is the reviewed commit.
            "failed at the reviewed head": dict(
                publish(), failed="PR head is not the reviewed commit"
            ),
            "a failed review": dict(review(), failed="PR head is not the reviewed commit"),
            # Codex's review of f3cefb1: finished after it was recorded.
            "a review from the future": dict(review(), reviewed_at=AT + 10**6),
            "a fetch from the future": dict(fetch(), fetched_at=AT + 10**6),
        }
        for label, rec in bad.items():
            with self.subTest(label), self.assertRaises(records.Unread):
                records.parse(reply([rec]))


class Ask(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        self.path = self.dir / "helper.sock"

    def serve(self, answer: bytes):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.path))
        server.listen(1)
        self.addCleanup(server.close)
        got = []

        def run():
            conn, _ = server.accept()
            with conn:
                got.append(conn.recv(100))
                try:
                    conn.sendall(answer)
                except OSError:
                    pass  # the fetcher hung up first

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return got, thread

    def test_the_helper_is_asked_once_and_its_answer_read(self):
        got, thread = self.serve(reply([review()]))
        recs = records.ask(self.path, frozenset({0, os.getuid()}), time.monotonic() + 5)
        thread.join(5)
        self.assertEqual(got, [records.REQUEST])
        self.assertEqual(recs, [review()])

    def test_a_listener_of_another_account_is_never_asked(self):
        got, thread = self.serve(reply([review()]))
        with self.assertRaises(records.Unread):
            records.ask(self.path, frozenset({os.getuid() + 1}), time.monotonic() + 5)
        thread.join(5)
        self.assertEqual(got, [b""])  # hung up before sending anything

    def test_only_records_from_before_the_first_helper_was_asked_are_taken(self):
        # Codex's review of 9d0e4e1: a review and its publish written between two helpers'
        # answers showed the publish alone, so the PR read as published before review.
        a = fconfig.RecordsSource("agent", Path("/a"))
        b = fconfig.RecordsSource("pub", Path("/b"))
        uids = {"agent": 1001, "pub": 1002}
        late = AT + 3600
        answers = {
            Path("/a"): [review()],
            Path("/b"): [publish(), dict(publish(pr=2), recorded_at=late)],
        }
        with mock.patch.object(records, "ask", lambda path, allowed, deadline: answers[path]):
            got = records.read_all((a, b), uids.get, 0, wall=lambda: late, stat=fake_stat)
        self.assertEqual(got, [review(), publish()])

    def test_one_socket_under_two_names_is_unread(self):
        # Codex's review of 81103c7: "//r/a.sock" and "/r/a.sock" are one socket, so one
        # journal was read twice and the other never, as if whole.
        a = fconfig.RecordsSource("agent", Path("/r/a.sock"))
        b = fconfig.RecordsSource("pub", Path("//r/a.sock"))
        uids = {"agent": 1001, "pub": 1002}
        with mock.patch.object(records, "ask", lambda path, allowed, deadline: [review()]):
            self.assertIsNone(records.read_all((a, b), uids.get, 0, stat=fake_stat))

    def test_no_listener_is_unread(self):
        with self.assertRaises(records.Unread):
            records.ask(self.path, frozenset({0}), time.monotonic() + 5)

    def test_read_all_takes_every_helper_or_none(self):
        a = fconfig.RecordsSource("agent", Path("/a"))
        b = fconfig.RecordsSource("pub", Path("/b"))
        uids = {"agent": 1001, "pub": 1002}
        answers = {Path("/a"): [review()], Path("/b"): [publish()]}

        def fake_ask(path, allowed, deadline):
            self.assertIn(0, allowed)
            return answers[path]

        with mock.patch.object(records, "ask", fake_ask):
            self.assertEqual(
                records.read_all((a, b), uids.get, 0, stat=fake_stat), [review(), publish()]
            )
            self.assertIsNone(
                records.read_all((a, b), {"agent": 1001}.get, 0, stat=fake_stat)
            )  # unknown
            self.assertIsNone(
                records.read_all((a,), {"agent": 0}.get, 0, stat=fake_stat)
            )  # never root's

        def failing(path, allowed, deadline):
            if path == Path("/b"):
                raise records.Unread("no answer")
            return answers[path]

        with mock.patch.object(records, "ask", failing):
            self.assertIsNone(records.read_all((a, b), uids.get, 0, stat=fake_stat))


class Config(unittest.TestCase):
    def parse(self, value):
        data = config_data(Path("/srv"), records=value)
        return fconfig.parse_fetcher(json.dumps(data))

    def test_helpers_are_optional_and_checked(self):
        self.assertEqual(fconfig.parse_fetcher(json.dumps(config_data(Path("/srv")))).records, ())
        cfg = self.parse([{"account": "agent", "socket": "/run/r/agent.sock"}])
        self.assertEqual(cfg.records, (fconfig.RecordsSource("agent", Path("/run/r/agent.sock")),))
        bad = {
            "own account": [{"account": "fetcher-account", "socket": "/run/r/a.sock"}],
            "twice": [{"account": "agent", "socket": "/run/r/a.sock"}] * 2,
            "too many": [{"account": f"a{i}", "socket": f"/run/r/{i}.sock"} for i in range(5)],
            "extra key": [{"account": "agent", "socket": "/run/r/a.sock", "x": 1}],
            "relative": [{"account": "agent", "socket": "a.sock"}],
            "not a list": {"account": "agent", "socket": "/run/r/a.sock"},
            "one socket twice": [
                {"account": "agent", "socket": "/run/r/a.sock"},
                {"account": "pub", "socket": "/run/r/a.sock"},
            ],
        }
        for label, value in bad.items():
            with self.subTest(label), self.assertRaises(fconfig.ConfigError):
                self.parse(value)


class Runs(Base):
    def setUp(self):
        super().setUp()
        data = config_data(self.base, records=[{"account": "agent", "socket": "/run/r/a.sock"}])
        self.cfg = fconfig.parse_fetcher(json.dumps(data))
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(OLD, SHA1))]

    def refresh(self, recs, uid=1001):
        with (
            mock.patch.object(snapshot, "read_all", return_value=recs) as asked,
            mock.patch.object(snapshot, "_uid_of", return_value=uid),
        ):
            snap = snapshot.refresh(self.cfg, client(self.fake), NOW)
        self.asked = asked
        return snap

    def item(self, snap, number=1, repo=REPO_A):
        return next(i for i in snap["items"] if i["id"] == f"{repo}#{number}")

    def state(self, item):
        return tasks.derive(dict(item["task"], paused=False, as_of=NOW.isoformat()))

    def test_a_reviewed_and_published_pr_awaits_the_owner(self):
        snap = self.refresh([review(), publish()])
        self.assertEqual(snap["billy_records"], "read")
        item = self.item(snap)
        runs = item["task"]["runs"]
        self.assertEqual([r["step"] for r in runs], ["review", "publish"])
        self.assertEqual(runs[0]["repo"], REPO_A)
        self.assertEqual(runs[0]["branch"], item["task"]["branch"]["name"])
        self.assertEqual(runs[0]["at"], datetime.fromtimestamp(AT, UTC).isoformat())
        self.assertEqual(runs[1]["pr"], 1)
        state = self.state(item)
        self.assertEqual(state.state, tasks.State.AWAITING_OWNER)
        self.assertNotIn(tasks.Flag.RUNS_UNVERIFIED, state.flags)
        self.assertEqual(state.reviewed_sha, SHA1)

    def test_findings_keep_only_their_severity_words(self):
        item = self.item(self.refresh([review(verdict="changes_needed", findings=["blocking"])]))
        self.assertEqual(item["task"]["runs"][0]["findings"], [{"severity": "blocking"}])
        self.assertEqual(self.state(item).state, tasks.State.CHANGES_NEEDED)

    def test_an_earlier_commits_review_counts_but_not_for_the_head(self):
        state = self.state(self.item(self.refresh([review(sha=OLD)])))
        self.assertIn(tasks.Flag.STALE_REVIEW, state.flags)
        self.assertIsNone(state.reviewed_sha)

    def test_a_head_moved_after_publishing_is_unsafe(self):
        state = self.state(self.item(self.refresh([review(sha=OLD), publish(sha=OLD)])))
        self.assertEqual(state.state, tasks.State.UNSAFE)
        self.assertIn(tasks.Flag.HEAD_MISMATCH, state.flags)

    def test_records_match_only_their_own_repository_and_pr(self):
        # A review of the same commit in another repository, a publish of another number:
        # neither is this pull request's, so its runs stay "not read".
        snap = self.refresh([review(repo=NAME_B, branch="claude/task-3"), publish(pr=2), fetch()])
        item = self.item(snap)
        self.assertIsNone(item["task"]["runs"])
        self.assertIn(tasks.Flag.RUNS_UNVERIFIED, self.state(item).flags)
        # The review in its own repository counts there, for its branch.
        other = self.item(snap, 3, REPO_B)["task"]["runs"]
        self.assertEqual([(r["step"], r["repo"]) for r in other], [("review", REPO_B)])

    def test_a_review_of_another_branch_never_counts(self):
        item = self.item(self.refresh([review(branch="claude/task-2")]))
        self.assertIsNone(item["task"]["runs"])

    def test_reviews_count_by_branch_so_a_rebase_keeps_the_fix_round_hold(self):
        # Codex's review of 65920f7: by commit alone, rebasing or squashing away failed
        # commits dropped the owner's fix-round hold. The branch's failed reviews still count.
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        failed = [
            review(sha=sha, verdict="changes_needed", findings=["blocking"])
            for sha in (OLD, "9" * 40)
        ]
        state = self.state(self.item(self.refresh([*failed, review(), publish()])))
        self.assertIn(tasks.Flag.FIX_ROUNDS_EXHAUSTED, state.flags)
        # Another branch's failures never count.
        others = [dict(r, source_id=bid("claude/other")) for r in failed]
        state = self.state(self.item(self.refresh([*others, review(), publish()])))
        self.assertNotIn(tasks.Flag.FIX_ROUNDS_EXHAUSTED, state.flags)
        self.assertEqual(state.state, tasks.State.AWAITING_OWNER)

    def test_reviews_of_the_branch_billy_published_from_count(self):
        # Billy reviews a claude/... branch and publishes the same commit on a new agent/...
        # branch, the pull request's own: reviews of the source branch are its reviews.
        node = pr_node(1, issue=issue_node(10))
        node["headRefName"] = "agent/task-1-aaaaaaa"
        self.fake.prs[REPO_A]["open"] = [node]
        recs = [review(), publish(source="claude/task-1", branch="agent/task-1-aaaaaaa")]
        item = self.item(self.refresh(recs))
        self.assertEqual([r["step"] for r in item["task"]["runs"]], ["review", "publish"])
        self.assertEqual(item["task"]["runs"][0]["branch"], "agent/task-1-aaaaaaa")
        self.assertEqual(self.state(item).state, tasks.State.AWAITING_OWNER)
        # A publish naming another branch than the pull request's: not whole.
        recs = [review(), publish(source="claude/task-1", branch="agent/elsewhere")]
        self.assertIsNone(self.item(self.refresh(recs))["task"]["runs"])

    HISTORIES = {
        "head missing": {"totalCount": 1, "nodes": [{"commit": {"oid": OLD}}]},
        "partial": {"totalCount": 2, "nodes": [{"commit": {"oid": SHA1}}]},
        "too many": {
            "totalCount": snapshot.MAX_HISTORY + 1,
            "nodes": [{"commit": {"oid": f"{i:040x}"}} for i in range(snapshot.MAX_HISTORY)]
            + [{"commit": {"oid": SHA1}}],
        },
        "bad oid": {
            "totalCount": 2,
            "nodes": [{"commit": {"oid": "x"}}, {"commit": {"oid": SHA1}}],
        },
        "missing": None,
    }

    def with_history(self, history, **kw):
        node = pr_node(1, issue=issue_node(10), **kw)
        node["history"] = history
        self.fake.prs[REPO_A]["open"] = [node]

    def test_without_its_commits_no_review_is_credited(self):
        # The pull request's commits aren't known, so neither is the base its reviews must be
        # of (Codex's review of c0c3e59): not read, unless a publish shows the head moved.
        for label, history in self.HISTORIES.items():
            with self.subTest(label):
                self.with_history(history)
                for recs in ([review()], [review(), review(sha=OLD), publish()]):
                    item = self.item(self.refresh(recs))
                    self.assertIsNone(item["task"]["runs"])
                    self.assertIn(tasks.Flag.RUNS_UNVERIFIED, self.state(item).flags)

    def test_a_moved_head_is_seen_without_the_prs_commits(self):
        # Codex's review of 0b9c03e: an incomplete history hid a published PR's moved head.
        for label, history in self.HISTORIES.items():
            with self.subTest(label):
                self.with_history(history)
                state = self.state(self.item(self.refresh([review(sha=OLD), publish(sha=OLD)])))
                self.assertEqual(state.state, tasks.State.UNSAFE)
                self.assertIn(tasks.Flag.HEAD_MISMATCH, state.flags)

    def test_records_never_cross_owners_or_ambiguous_names(self):
        # Codex's review of 0b9c03e: records carry no owner, so a name two configured
        # repositories share, or a repository of another owner, gets none.
        repos = config_data(self.base)["repos"]
        twin = {**repos, "someone-else/site": repos[REPO_A]}
        other = {"someone-else/site": repos[REPO_A], REPO_B: repos[REPO_B]}
        for label, value in (("twin", twin), ("other owner", other)):
            with self.subTest(label):
                data = config_data(
                    self.base,
                    repos=value,
                    records=[{"account": "agent", "socket": "/run/r/a.sock"}],
                )
                cfg = fconfig.parse_fetcher(json.dumps(data))
                got = runs_of(
                    "someone-else/site",
                    cfg,
                    1,
                    SHA1,
                    {"name": "claude/task-1", "head": SHA1},
                    (frozenset({SHA1}), BASE),
                    [review(), publish()],
                )
                self.assertIsNone(got)
                if label == "twin":
                    self.assertIsNone(
                        runs_of(
                            REPO_A,
                            cfg,
                            1,
                            SHA1,
                            {"name": "claude/task-1", "head": SHA1},
                            (frozenset({SHA1}), BASE),
                            [review(), publish()],
                        )
                    )

    def test_with_no_branch_only_a_moved_head_is_given(self):
        # A publish alone would read as "published before review"; a moved head is still seen,
        # as one publish marked partial.
        cfg = self.cfg
        recs = [review(), publish()]
        self.assertIsNone(runs_of(REPO_A, cfg, 1, SHA1, None, (frozenset({SHA1}), BASE), recs))
        moved, partial, _unsure = snapshot._runs(
            REPO_A, cfg, 1, SHA1, None, (None, None), [review(sha=OLD), publish(sha=OLD)]
        )
        self.assertTrue(partial)
        self.assertEqual([(r["step"], r["sha"]) for r in moved], [("publish", OLD)])
        item = self.item(self.refresh([review(sha=OLD), publish(sha=OLD)]))
        task = dict(item["task"], branch=None, runs=moved, runs_partial=True)
        state = self.state({"task": task})
        self.assertEqual(state.state, tasks.State.UNSAFE)
        self.assertIn(tasks.Flag.HEAD_MISMATCH, state.flags)
        self.assertIn(tasks.Flag.RUNS_UNVERIFIED, state.flags)

    def test_a_merged_pr_whose_head_moved_after_publishing_is_unsafe(self):
        # Codex's review of 8f8ff48: a later passing review of the merged head hid it.
        merged_at = datetime.fromtimestamp(AT + 600, UTC).isoformat()
        self.fake.prs[REPO_A]["open"] = []
        self.fake.prs[REPO_A]["closed"] = [
            pr_node(
                1,
                state="MERGED",
                merged=True,
                closed_at=merged_at,
                issue=issue_node(10),
                history=(OLD, SHA1),
            )
        ]
        item = self.item(self.refresh([review(sha=OLD), publish(sha=OLD), review()]))
        state = self.state(item)
        self.assertEqual(state.state, tasks.State.UNSAFE)
        self.assertIn(tasks.Flag.HEAD_MISMATCH, state.flags)
        # Merged at the published commit: no such warning.
        self.fake.prs[REPO_A]["closed"] = [
            pr_node(1, state="MERGED", merged=True, closed_at=merged_at, issue=issue_node(10))
        ]
        state = self.state(self.item(self.refresh([review(), publish()])))
        self.assertNotIn(tasks.Flag.HEAD_MISMATCH, state.flags)

    def test_names_are_compared_ignoring_case(self):
        # Codex's review of 8f8ff48: GitHub's repository names ignore case.
        repos = config_data(self.base)["repos"]
        twin = {**repos, "someone-else/SITE": repos[REPO_A]}
        data = config_data(
            self.base, repos=twin, records=[{"account": "agent", "socket": "/run/r/a.sock"}]
        )
        cfg = fconfig.parse_fetcher(json.dumps(data))
        branch = {"name": "claude/task-1", "head": SHA1}
        recs = [review(), publish()]
        self.assertIsNone(runs_of(REPO_A, cfg, 1, SHA1, branch, (frozenset({SHA1}), BASE), recs))
        upper = config_data(
            self.base,
            repos={"Example-Owner/Site": repos[REPO_A]},
            records=[{"account": "agent", "socket": "/run/r/a.sock"}],
        )
        cfg = fconfig.parse_fetcher(json.dumps(upper))
        got = runs_of("Example-Owner/Site", cfg, 1, SHA1, branch, (frozenset({SHA1}), BASE), recs)
        self.assertEqual([r["step"] for r in got], ["review", "publish"])

    def test_too_many_records_for_one_pr_make_it_unreadable(self):
        recs = [review() for _ in range(snapshot.MAX_BILLY_RUNS)]
        self.assertEqual(len(self.item(self.refresh(recs))["task"]["runs"]), len(recs))
        # Codex's reviews of 248f62b: a cut list hid a failed head, or the fix-round hold.
        failed = review(verdict="changes_needed", findings=["blocking"])
        self.assertIsNone(self.item(self.refresh([*recs, failed]))["task"])

    def test_records_are_set_to_not_read_before_any_item_is_left_out(self):
        # Codex's review of 8f8ff48: copies of the records crowded whole pull requests out.
        self.fake.prs[REPO_A]["open"] = [
            pr_node(1, issue=issue_node(10)),
            pr_node(2, issue=issue_node(11)),
        ]
        recs = [
            review(findings=["note"], branch=f"claude/task-{n}") for n in (1, 2) for _ in range(30)
        ]
        full = self.refresh(recs)
        size = len(snapshot.encode(dict(full, token_revoked=False)))
        with mock.patch.object(snapshot, "MAX_SNAPSHOT", size - 100):
            snap = self.refresh(recs)
        self.assertEqual(snap["truncated"], [])
        self.assertEqual(len(snap["items"]), len(full["items"]))
        runs = [i["task"]["runs"] for i in snap["items"] if i["repo"] == REPO_A]
        self.assertIn(None, runs)  # one pull request's records set to "not read"
        self.assertTrue(any(runs))  # the other's kept: only what was needed

    def merged(self, history=(OLD, SHA1)):
        merged_at = datetime.fromtimestamp(AT + 600, UTC).isoformat()
        self.fake.prs[REPO_A]["open"] = []
        self.fake.prs[REPO_A]["closed"] = [
            pr_node(
                1,
                state="MERGED",
                merged=True,
                closed_at=merged_at,
                issue=issue_node(10),
                history=history,
            )
        ]

    def test_the_cap_never_hides_a_moved_head(self):
        # Codex's reviews of d902c5b and 8abe247: past the cap, a known mismatch is kept, as
        # one publish marked partial, which claims nothing of reviews.
        self.merged()
        many = [review(sha=OLD) for _ in range(snapshot.MAX_BILLY_RUNS)]
        for recs in ([*many, publish(sha=OLD), review()], [*many, publish(sha=OLD)]):
            item = self.item(self.refresh(recs))
            self.assertTrue(item["task"]["runs_partial"])
            runs = item["task"]["runs"]
            self.assertEqual([(r["step"], r["sha"]) for r in runs], [("publish", OLD)])
            state = self.state(item)
            self.assertEqual(state.state, tasks.State.UNSAFE)
            self.assertIn(tasks.Flag.HEAD_MISMATCH, state.flags)
            self.assertIn(tasks.Flag.RUNS_UNVERIFIED, state.flags)
            self.assertNotIn(tasks.Flag.MERGED_UNREVIEWED, state.flags)  # never claimed
            self.assertIsNone(state.reviewed_sha)
        # No moved head: past the cap the pull request is unreadable, an alert (Codex's reviews
        # of 248f62b: no part of the records can stand for the rest).
        item = self.item(self.refresh([review() for _ in range(snapshot.MAX_BILLY_RUNS + 1)]))
        self.assertIsNone(item["task"])

    def test_a_failed_publish_never_reads_as_published(self):
        # Codex's review of d902c5b: the publisher saw another head and refused; GitHub later
        # showing the reviewed commit must not make it look ready.
        failed = dict(publish(), pr_head=OLD, failed="PR head is not the reviewed commit")
        for label, head in (("now the reviewed commit", SHA1), ("still the other", OLD)):
            with self.subTest(label):
                self.fake.prs[REPO_A]["open"] = [
                    pr_node(1, issue=issue_node(10), head=head, history=(OLD, SHA1))
                ]
                item = self.item(self.refresh([review(), failed]))
                state = self.state(item)
                self.assertEqual(state.state, tasks.State.UNSAFE)
                self.assertIn(tasks.Flag.HEAD_MISMATCH, state.flags)

    def test_with_no_branch_a_merge_is_never_called_reviewed_or_unreviewed(self):
        # Codex's review of 8abe247: partial runs are not read, so a merge with only a later
        # publish (after the merge, so ignored) is neither reviewed nor unreviewed.
        self.merged()
        item = self.item(self.refresh([publish(sha=OLD)]))
        moved, partial, _unsure = snapshot._runs(
            REPO_A, self.cfg, 1, SHA1, None, (None, None), [publish(sha=OLD)]
        )
        late = [dict(moved[0], at=datetime.fromtimestamp(AT + 7200, UTC).isoformat())]
        for runs in (moved, late):
            task = dict(item["task"], branch=None, runs=runs, runs_partial=partial)
            state = self.state({"task": task})
            self.assertIn(tasks.Flag.RUNS_UNVERIFIED, state.flags)
            self.assertNotIn(tasks.Flag.MERGED_UNREVIEWED, state.flags)
            self.assertIsNone(state.reviewed_sha)
        self.assertEqual(self.state({"task": dict(task, runs=moved)}).state, tasks.State.UNSAFE)

    def test_partial_runs_must_be_publishes(self):
        item = self.item(self.refresh([review(), publish()]))
        with self.assertRaises(tasks.InvalidInput):
            tasks.parse(dict(item["task"], runs_partial=True))
        with self.assertRaises(tasks.InvalidInput):
            tasks.parse(dict(item["task"], runs=None, runs_partial=True))
        with self.assertRaises(tasks.InvalidInput):
            tasks.parse(dict(item["task"], runs_partial="yes"))

    def test_the_helpers_have_their_own_share_of_the_time(self):
        # Codex's review of d902c5b: a slow helper used the whole refresh's time.
        before = time.monotonic()
        snap = self.refresh([review()])
        deadline = self.asked.call_args.args[2]
        self.assertLessEqual(deadline, time.monotonic() + snapshot.RECORDS_DEADLINE)
        self.assertGreaterEqual(deadline, before)
        self.assertEqual(snap["billy_records"], "read")

    def test_an_unsafe_items_records_are_shortened_before_it_is_left_out(self):
        # Codex's review of 8abe247: an unsafe item's records crowded the item itself out.
        self.fake.prs[REPO_A]["open"] = [
            pr_node(1, issue=issue_node(10), history=(OLD, SHA1)),
        ]
        recs = [review(sha=OLD, findings=["note"]) for _ in range(30)] + [publish(sha=OLD)]
        full = self.refresh(recs)
        self.assertEqual(self.state(self.item(full)).state, tasks.State.UNSAFE)
        size = len(snapshot.encode(dict(full, token_revoked=False)))
        with mock.patch.object(snapshot, "MAX_SNAPSHOT", size - 100):
            snap = self.refresh(recs)
        self.assertEqual(snap["truncated"], [])
        item = self.item(snap)
        self.assertTrue(item["task"]["runs_partial"])
        self.assertEqual(len(item["task"]["runs"]), 1)
        state = self.state(item)
        self.assertEqual(state.state, tasks.State.UNSAFE)
        self.assertIn(tasks.Flag.HEAD_MISMATCH, state.flags)

    def test_shortening_never_makes_an_unsafe_item_calm(self):
        # Codex's review of 8828254: a merge whose published head never passed review is
        # unsafe only by its reviews; shortened, it read as calm.
        self.merged(history=(SHA1,))
        recs = [review(verdict="changes_needed", findings=["blocking"]) for _ in range(30)]
        recs.append(publish())
        full = self.refresh(recs)
        self.assertEqual(self.state(self.item(full)).state, tasks.State.UNSAFE)
        size = len(snapshot.encode(dict(full, token_revoked=False)))
        with mock.patch.object(snapshot, "MAX_SNAPSHOT", size - 100):
            snap = self.refresh(recs)
        shown = [i for i in snap["items"] if i["id"] == f"{REPO_A}#1"]
        if shown:
            self.assertEqual(self.state(shown[0]).state, tasks.State.UNSAFE)
        else:
            self.assertIn(REPO_A, snap["truncated"])  # left out, and said

    def test_a_fork_gets_no_records(self):
        # Codex's review of 8828254: a review of a commit a fork shares made its list complete.
        node = pr_node(1, issue=issue_node(10))
        node["isCrossRepository"] = True
        self.fake.prs[REPO_A]["open"] = [node]
        item = self.item(self.refresh([review(), publish()]))
        self.assertIsNone(item["task"]["runs"])

    def test_a_merge_around_the_read_is_only_partial(self):
        # Codex's review of 8828254: a review written between the records' read and the merge
        # could be missing, so the list isn't complete through the merge.
        for minutes, complete in ((-30, True), (-2, False), (3, False)):
            with self.subTest(minutes=minutes):
                at = (NOW + timedelta(minutes=minutes)).isoformat()
                self.fake.prs[REPO_A]["open"] = []
                self.fake.prs[REPO_A]["closed"] = [
                    pr_node(1, state="MERGED", merged=True, closed_at=at, issue=issue_node(10))
                ]
                item = self.item(self.refresh([review(), publish()]))
                if complete:
                    self.assertEqual(len(item["task"]["runs"]), 2)
                else:
                    self.assertIsNone(item["task"]["runs"])
                    self.assertIn(tasks.Flag.RUNS_UNVERIFIED, self.state(item).flags)
                # A moved head is still shown.
                item = self.item(self.refresh([review(sha=OLD), publish(sha=OLD)]))
                self.assertIn(tasks.Flag.HEAD_MISMATCH, self.state(item).flags)

    def test_a_review_of_another_base_is_never_credited(self):
        # Codex's review of c0c3e59: a retargeted pull request's diff isn't the one reviewed.
        for label, parents in (
            ("retargeted", {"totalCount": 1, "nodes": [{"oid": "1" * 40}]}),
            ("a merge in the branch", {"totalCount": 2, "nodes": [{"oid": BASE}, {"oid": SHA1}]}),
            ("not known", None),
        ):
            with self.subTest(label):
                node = pr_node(1, issue=issue_node(10), history=(OLD, SHA1))
                node["history"]["nodes"][0]["commit"]["parents"] = parents
                self.fake.prs[REPO_A]["open"] = [node]
                item = self.item(self.refresh([review(), publish()]))
                self.assertIsNone(item["task"]["runs"])
                state = self.state(item)
                self.assertIn(tasks.Flag.RUNS_UNVERIFIED, state.flags)
                self.assertIsNone(state.reviewed_sha)
                # A moved head is still shown.
                item = self.item(self.refresh([review(sha=OLD), publish(sha=OLD)]))
                self.assertIn(tasks.Flag.HEAD_MISMATCH, self.state(item).flags)
        # The same base: credited.
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(OLD, SHA1))]
        self.assertEqual(self.state(self.item(self.refresh([review()]))).reviewed_sha, SHA1)

    def test_records_from_after_a_merge_never_put_it_on_billys_path(self):
        # Codex's review of c0c3e59: a later record made the list "known", then the model
        # dropped it and called the merge unreviewed.
        self.merged(history=(SHA1,))
        late = AT + 7200
        for recs in (
            [dict(review(), reviewed_at=late, recorded_at=late)],
            [dict(publish(), recorded_at=late)],
        ):
            item = self.item(self.refresh(recs))
            self.assertIsNone(item["task"]["runs"])
            self.assertNotIn(tasks.Flag.MERGED_UNREVIEWED, self.state(item).flags)
        # Records from before the merge still count, the later ones left out.
        recs = [review(), publish(), dict(review(sha=OLD), reviewed_at=late, recorded_at=late)]
        item = self.item(self.refresh(recs))
        self.assertEqual([r["step"] for r in item["task"]["runs"]], ["review", "publish"])

    def test_without_the_commits_the_heads_review_is_never_credited(self):
        # Codex's review of 6a4fbb8: with the commits unreadable, the base a review must be of
        # isn't known, so a review of the head and its publish claim nothing.
        self.with_history(None)
        item = self.item(self.refresh([review(), publish()]))
        self.assertIsNone(item["task"]["runs"])
        state = self.state(item)
        self.assertNotIn(tasks.Flag.PR_BEFORE_REVIEW, state.flags)
        self.assertNotIn(tasks.Flag.REVIEW_MISSING, state.flags)
        self.assertIsNone(state.reviewed_sha)

    def test_without_the_commits_a_publish_alone_claims_nothing(self):
        # Codex's review of 671007a: with the commits unreadable, a publish of the head and no
        # review read as "published before review", though a review may not be tied to it.
        self.with_history(None)
        item = self.item(self.refresh([publish()]))
        self.assertIsNone(item["task"]["runs"])
        state = self.state(item)
        self.assertIn(tasks.Flag.RUNS_UNVERIFIED, state.flags)
        self.assertNotIn(tasks.Flag.PR_BEFORE_REVIEW, state.flags)
        # A moved head is still shown.
        item = self.item(self.refresh([review(sha=OLD), publish(sha=OLD)]))
        self.assertIn(tasks.Flag.HEAD_MISMATCH, self.state(item).flags)

    def test_shortening_never_drops_the_fix_round_hold(self):
        # Codex's review of 671007a: an item awaiting the owner after too many failed rounds
        # isn't unsafe, so its records were set to "not read", and the hold went with them.
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        failed = [
            review(sha=f"{n:040x}", verdict="changes_needed", findings=["blocking"] * 40)
            for n in range(1, 30)
        ]
        recs = [*failed, review(), publish()]
        full = self.refresh(recs)
        state = self.state(self.item(full))
        self.assertIn(tasks.Flag.FIX_ROUNDS_EXHAUSTED, state.flags)
        self.assertNotEqual(state.state, tasks.State.UNSAFE)
        size = len(snapshot.encode(dict(full, token_revoked=False)))
        with mock.patch.object(snapshot, "MAX_SNAPSHOT", size - 100):
            snap = self.refresh(recs)
        shown = [i for i in snap["items"] if i["id"] == f"{REPO_A}#1"]
        if shown:
            self.assertIn(tasks.Flag.FIX_ROUNDS_EXHAUSTED, self.state(shown[0]).flags)
        else:
            self.assertIn(REPO_A, snap["truncated"])  # left out, and said

    def test_shortening_never_hides_a_failed_review(self):
        # Codex's review of 8540a6d: a head whose review found blocking problems needs the
        # owner only by its state, which became "built" once its records were "not read".
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        recs = [review(verdict="changes_needed", findings=["blocking"]) for _ in range(30)]
        full = self.refresh(recs)
        self.assertEqual(self.state(self.item(full)).state, tasks.State.CHANGES_NEEDED)
        size = len(snapshot.encode(dict(full, token_revoked=False)))
        with mock.patch.object(snapshot, "MAX_SNAPSHOT", size - 100):
            snap = self.refresh(recs)
        shown = [i for i in snap["items"] if i["id"] == f"{REPO_A}#1"]
        if shown:
            self.assertEqual(self.state(shown[0]).state, tasks.State.CHANGES_NEEDED)
        else:
            self.assertIn(REPO_A, snap["truncated"])  # left out, and said

    def test_a_review_is_credited_only_on_one_unbroken_chain_of_commits(self):
        # Codex's review of 8540a6d: one parent each didn't make the commits one chain, so
        # the base read off the first could be another diff's.
        def chain(oids, parents):
            return {
                "totalCount": len(oids),
                "nodes": [
                    {"commit": {"oid": o, "parents": {"totalCount": 1, "nodes": [{"oid": p}]}}}
                    for o, p in zip(oids, parents, strict=True)
                ],
            }

        for label, history in (
            ("a commit twice", chain((OLD, OLD, SHA1), (BASE, OLD, OLD))),
            ("head not last", chain((SHA1, OLD), (BASE, SHA1))),
            ("a broken link", chain((OLD, SHA1), (BASE, "1" * 40))),
            ("the base among them", chain((OLD, SHA1), (SHA1, OLD))),
        ):
            with self.subTest(label):
                self.with_history(history)
                item = self.item(self.refresh([review(), publish()]))
                self.assertIsNone(item["task"]["runs"])
                self.assertIn(tasks.Flag.RUNS_UNVERIFIED, self.state(item).flags)
        # One unbroken chain: credited.
        self.with_history(chain((OLD, SHA1), (BASE, OLD)))
        self.assertEqual(self.state(self.item(self.refresh([review()]))).reviewed_sha, SHA1)

    def test_a_publish_in_the_merges_own_second_counts(self):
        # Codex's review of 15f8677: GitHub's merge time is whole seconds, the records'
        # fractions; a moved head published within the merge's second was dropped.
        self.merged(history=(SHA1,))
        merged = AT + 600
        recs = [review(sha=OLD), dict(publish(sha=OLD), recorded_at=merged + 0.5)]
        item = self.item(self.refresh(recs))
        self.assertIn(tasks.Flag.HEAD_MISMATCH, self.state(item).flags)
        # The next second is after the merge.
        recs = [review(sha=OLD), dict(publish(sha=OLD), recorded_at=merged + 1)]
        item = self.item(self.refresh(recs))
        self.assertNotIn(tasks.Flag.HEAD_MISMATCH, self.state(item).flags)

    def test_an_earlier_use_of_the_branch_name_claims_nothing(self):
        # Codex's review of 9d0e4e1: a review from a deleted and recreated branch's earlier
        # pull request made a merge that never went through Billy read as unreviewed.
        self.merged(history=(SHA1,))
        item = self.item(self.refresh([review(sha=OLD)]))
        self.assertIsNone(item["task"]["runs"])
        state = self.state(item)
        self.assertIn(tasks.Flag.RUNS_UNVERIFIED, state.flags)
        self.assertNotIn(tasks.Flag.MERGED_UNREVIEWED, state.flags)
        self.assertNotEqual(state.state, tasks.State.UNSAFE)
        # Reviews of its own commits still count without a publish.
        item = self.item(self.refresh([review()]))
        self.assertEqual([r["sha"] for r in item["task"]["runs"]], [SHA1])

    def test_an_unrelated_review_never_hides_the_heads_failed_one(self):
        # Codex's review of 2aa4cc5: with no publish, one review of a commit outside the pull
        # request set the whole list to "not read", hiding a failed review of the head.
        failed = review(verdict="changes_needed", findings=["blocking"])
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        state = self.state(self.item(self.refresh([review(sha=OLD), failed])))
        self.assertEqual(state.state, tasks.State.CHANGES_NEEDED)
        self.merged(history=(SHA1,))
        state = self.state(self.item(self.refresh([review(sha=OLD), failed])))
        self.assertEqual(state.state, tasks.State.UNSAFE)
        # A failure outside it, with the pull request on Billy's path: it may have been a fix
        # round, so the owner's hold isn't known either way (Codex's review of 248f62b). The
        # pull request is unreadable, an alert: never a go-ahead (Codex's review of 2aa4cc5),
        # never calm beside a failed head (Codex's review of 7978326).
        self.fake.prs[REPO_A]["closed"] = []
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        old_failed = review(sha=OLD, verdict="changes_needed", findings=["blocking"])
        for recs in ([old_failed, review()], [old_failed, review(), failed], [old_failed, failed]):
            self.assertIsNone(self.item(self.refresh(recs))["task"])
        # Off Billy's path (nothing of its own): not read, never an alert (Codex's review of
        # 9d0e4e1).
        item = self.item(self.refresh([old_failed]))
        self.assertIsNone(item["task"]["runs"])
        self.assertNotEqual(self.state(item).state, tasks.State.UNSAFE)

    def test_a_review_of_the_head_on_another_base_never_hides_a_failure_on_this_one(self):
        # Codex's review of 7978326: one review of the head on another base set every review
        # to "not read", hiding the merged diff's failed review.
        self.merged(history=(SHA1,))
        elsewhere = dict(review(), merge_base="1" * 40)
        failed = review(verdict="changes_needed", findings=["blocking"])
        state = self.state(self.item(self.refresh([elsewhere, failed, publish()])))
        self.assertEqual(state.state, tasks.State.UNSAFE)
        # Without a failure on this base, nothing is claimed either way.
        item = self.item(self.refresh([elsewhere, publish()]))
        self.assertIsNone(item["task"]["runs"])
        # A failure on another base may have been a fix round: unreadable, an alert, even beside
        # a pass on this one (Codex's review of 248f62b).
        failed_elsewhere = dict(failed, merge_base="1" * 40)
        self.assertIsNone(self.item(self.refresh([failed_elsewhere, review(), publish()]))["task"])

    def test_a_list_missing_records_never_shows_a_go_ahead(self):
        # Codex's review of 248f62b: a failed review of the head from before the owner's
        # authorisation kept a list missing records, and the model, leaving that failure out,
        # credited a passing review of the head.
        before = datetime(2026, 11, 19, tzinfo=UTC).timestamp()
        early = dict(
            review(verdict="changes_needed", findings=["blocking"]),
            reviewed_at=before,
            recorded_at=before,
        )
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        item = self.item(self.refresh([early, review(), review(sha=OLD)]))
        self.assertIsNone(item["task"]["runs"])
        self.assertIsNone(self.state(item).reviewed_sha)
        # The same, all of it this pull request's: the passing review counts.
        state = self.state(self.item(self.refresh([early, review()])))
        self.assertEqual(state.reviewed_sha, SHA1)

    def test_a_publish_from_another_branch_never_hides_a_failed_head(self):
        # Codex's review of f3cefb1: a publish naming another branch set the whole list aside.
        failed = review(verdict="changes_needed", findings=["blocking"])
        stray = publish(branch="agent/elsewhere")
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        state = self.state(self.item(self.refresh([failed, stray])))
        self.assertEqual(state.state, tasks.State.CHANGES_NEEDED)
        # Codex's review of 16c3e67: its source branch's reviews are never this pull request's.
        stray_from = publish(source="claude/other", branch="agent/elsewhere")
        other_failed = dict(failed, source_id=bid("claude/other"))
        item = self.item(self.refresh([review(), other_failed, stray_from]))
        self.assertIsNone(item["task"]["runs"])  # its pass alone: no go-ahead, so not read
        self.assertNotIn(tasks.Flag.CONFLICTING_RECORDS, self.state(item).flags)
        # A pass beside it is no go-ahead: not read.
        item = self.item(self.refresh([review(), stray]))
        self.assertIsNone(item["task"]["runs"])
        self.assertIsNone(self.state(item).reviewed_sha)

    def test_an_earlier_pull_requests_reviews_on_a_reused_branch_never_count(self):
        # Codex's review of 81103c7: a publish tied the source branch, and with it the
        # failures of an earlier pull request published from the same name, which used up
        # this one's fix rounds.
        early = AT - 600
        failed = [
            dict(
                review(sha=sha, verdict="changes_needed", findings=["blocking"]),
                reviewed_at=early,
                recorded_at=early,
            )
            for sha in (OLD, "9" * 40)
        ]
        earlier_pr = dict(
            publish(pr=7, sha="9" * 40, source="claude/task-1", branch="agent/earlier"),
            recorded_at=AT - 300,
        )
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        state = self.state(self.item(self.refresh([*failed, earlier_pr, review(), publish()])))
        self.assertNotIn(tasks.Flag.FIX_ROUNDS_EXHAUSTED, state.flags)
        self.assertEqual(state.reviewed_sha, SHA1)
        # Without the earlier publish, they are this branch's own rounds (65920f7).
        state = self.state(self.item(self.refresh([*failed, review(), publish()])))
        self.assertIn(tasks.Flag.FIX_ROUNDS_EXHAUSTED, state.flags)

    def test_later_work_on_the_branch_is_never_a_published_pull_requests(self):
        # Codex's review of 5f77cc1: reviews after this pull request's publish, of commits not
        # in it and published nowhere yet, were taken as its fix rounds.
        later = AT + 120
        failed = [
            dict(
                review(sha=sha, verdict="changes_needed", findings=["blocking"]),
                reviewed_at=later,
                recorded_at=later,
            )
            for sha in (OLD, "9" * 40)
        ]
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        state = self.state(self.item(self.refresh([review(), publish(), *failed])))
        self.assertNotIn(tasks.Flag.FIX_ROUNDS_EXHAUSTED, state.flags)
        self.assertEqual(state.reviewed_sha, SHA1)
        # A later review of its own commit is still its own, even with another pull request
        # published from the branch after it (Codex's review of 9c59a59).
        refail = dict(failed[0], sha=SHA1)
        next_pr = dict(
            publish(pr=2, sha=OLD, source="claude/task-1", branch="agent/next"),
            recorded_at=later + 60,
        )
        for recs in ([review(), publish(), refail], [review(), publish(), refail, next_pr]):
            state = self.state(self.item(self.refresh(recs)))
            self.assertIsNone(state.reviewed_sha)
            self.assertNotEqual(state.state, tasks.State.AWAITING_OWNER)

    def test_a_re_review_of_another_pull_requests_head_is_never_this_ones(self):
        # Codex's review of 43e2281: a failed re-review of an earlier published pull request's
        # head counted for the next one published from the same branch.
        refail_at = AT + 120
        earlier = dict(
            publish(pr=7, sha=OLD, source="claude/task-1", branch="agent/earlier"),
            recorded_at=AT - 300,
        )
        refail = dict(
            review(sha=OLD, verdict="changes_needed", findings=["blocking"]),
            reviewed_at=refail_at,
            recorded_at=refail_at,
        )
        other = dict(
            review(sha="9" * 40, verdict="changes_needed", findings=["blocking"]),
            reviewed_at=refail_at,
            recorded_at=refail_at,
        )
        ours = dict(publish(), recorded_at=refail_at + 60)
        mine = dict(review(), reviewed_at=refail_at + 30, recorded_at=refail_at + 30)
        self.fake.prs[REPO_A]["open"] = [pr_node(1, issue=issue_node(10), history=(SHA1,))]
        state = self.state(self.item(self.refresh([earlier, refail, other, mine, ours])))
        self.assertNotIn(tasks.Flag.FIX_ROUNDS_EXHAUSTED, state.flags)
        self.assertEqual(state.reviewed_sha, SHA1)
        # Codex's review of fed389a: a failed publish only saw another head; that commit isn't
        # one it published, so its reviews stay this pull request's rounds.
        failed_elsewhere = dict(
            publish(pr=7, sha=OLD, source="claude/elsewhere", branch="agent/earlier"),
            pr_head="9" * 40,
            failed="PR head is not the reviewed commit",
            recorded_at=AT - 300,
        )
        second = dict(other, sha="8" * 40)
        recs = [failed_elsewhere, other, second, mine, ours]
        state = self.state(self.item(self.refresh(recs)))
        self.assertIn(tasks.Flag.FIX_ROUNDS_EXHAUSTED, state.flags)

    def test_the_commits_are_asked_for_only_when_records_were_read(self):
        # Codex's review of 6a4fbb8: every refresh asked for 100 commits per pull request.
        def asked(recs):
            self.fake.queries.clear()
            self.refresh(recs)
            details = [q for q in self.fake.queries if "pullRequest(number:" in q]
            self.assertTrue(details)
            return any("history: commits(" in q for q in details)

        self.assertTrue(asked([review()]))
        self.assertFalse(asked(None))  # unavailable
        self.cfg = fconfig.parse_fetcher(json.dumps(config_data(self.base)))
        self.assertFalse(asked([review()]))  # not configured

    def test_shortening_never_drops_one_of_an_unsafe_items_warnings(self):
        # Codex's review of 65920f7: a merge with a moved head and an unreviewed merged commit
        # stayed unsafe when shortened, but lost the second warning.
        self.merged(history=(SHA1,))
        recs = [review(verdict="changes_needed", findings=["blocking"]) for _ in range(30)]
        recs.append(publish(sha=OLD))
        full = self.refresh(recs)
        flags = self.state(self.item(full)).flags
        self.assertIn(tasks.Flag.HEAD_MISMATCH, flags)
        self.assertIn(tasks.Flag.MERGED_UNREVIEWED, flags)
        size = len(snapshot.encode(dict(full, token_revoked=False)))
        with mock.patch.object(snapshot, "MAX_SNAPSHOT", size - 100):
            snap = self.refresh(recs)
        shown = [i for i in snap["items"] if i["id"] == f"{REPO_A}#1"]
        if shown:
            self.assertIn(tasks.Flag.MERGED_UNREVIEWED, self.state(shown[0]).flags)
        else:
            self.assertIn(REPO_A, snap["truncated"])  # left out, and said

    def test_findings_are_kept_one_per_severity(self):
        many = ["note"] * 500 + ["blocking"] * 300 + ["should_fix"] * 200
        item = self.item(self.refresh([review(verdict="changes_needed", findings=many)]))
        self.assertEqual(
            item["task"]["runs"][0]["findings"],
            [{"severity": "blocking"}, {"severity": "should_fix"}, {"severity": "note"}],
        )
        item = self.item(self.refresh([review(findings=["note"] * 900)]))
        self.assertEqual(item["task"]["runs"][0]["findings"], [{"severity": "note"}])
        self.assertEqual(self.state(item).state, tasks.State.AWAITING_OWNER)

    def test_unreadable_records_are_said_and_claim_nothing(self):
        snap = self.refresh(None)
        self.assertEqual(snap["billy_records"], "unavailable")
        for item in snap["items"]:
            self.assertIsNone(item["task"]["runs"])

    def test_no_helpers_configured_asks_nothing(self):
        self.cfg = fconfig.parse_fetcher(json.dumps(config_data(self.base)))
        snap = self.refresh([review()])
        self.asked.assert_not_called()
        self.assertEqual(snap["billy_records"], "not configured")
        self.assertIsNone(self.item(snap)["task"]["runs"])


class Notice(Base):
    def test_unavailable_records_are_said_on_every_page(self):
        folder = self.base / "snapshot"
        snap = snapshot.refresh(self.cfg, client(self.fake), NOW)
        stop = live.StopState(False, None)
        for value, said in (("unavailable", True), ("read", False), ("not configured", False)):
            with self.subTest(value):
                (folder / live.SNAPSHOT).write_text(json.dumps(dict(snap, billy_records=value)))
                notices = live.load(folder, NOW, stop, os.getuid()).notices
                self.assertEqual(any("run records" in n for n in notices), said)


if __name__ == "__main__":
    unittest.main()
