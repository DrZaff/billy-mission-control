# Billy Mission Control

An owner-only, read-only, phone-first cockpit for the owner of the AI Medicine Collective's agent team. It shows what agents are working on, what is waiting for the owner, and each task's path from issue to reviewed commit to merged pull request. It never approves, merges or publishes anything: those stay on GitHub, with the owner.

**This repository is public; the cockpit is not.** The code is open, but Mission Control will run only on the owner's agent server, reachable over Tailscale with a passkey (phase A4). This repository never holds data, credentials, or details of that machine (names, addresses, configuration). Its `main` branch is protected by an enforced ruleset.

**Status: phase A4b, passkey sign-in, in supervised testing only.** The A3 screens (on made-up demo data) run as a service behind Tailscale Serve (A4a): the owner's exact Tailscale login, one write action (a stop button that asks a separate stop helper to set Billy's stop marker), an append-only events log, and start-up checks that fail closed. A4b adds the second sign-in layer: every page now also needs a passkey session (the owner's iPhone, or a backup security key), with passkeys added and removed only from a shell on the server. The owner's acceptance tests (A4c) come before routine use. No real data, no outbound network calls from the app, nothing deployed by an agent. Phase A5a, in review, adds the fetcher (below): a separate, read-only process that reads GitHub for the app; the screens read its snapshot once the app's config names `snapshot_dir` (the fetcher's snapshot folder), `fetcher_account` (its only allowed owner) and `fetcher_socket` (where to ask for a refresh), and ask the stop helper whether Billy is stopped; without them they show the demo, as before (A5b). A Refresh button on Home (POST `/refresh`, checked as the stop is) and any page whose data is more than five minutes old ask the fetcher for a refresh, without waiting for it.

- [Design: `docs/agents/mission-control.md`](https://github.com/DrZaff/ai-medicine-collective/blob/main/docs/agents/mission-control.md)
- [Build plan: `docs/agents/mission-control-plan.md`](https://github.com/DrZaff/ai-medicine-collective/blob/main/docs/agents/mission-control-plan.md) (A1 is issue [#200](https://github.com/DrZaff/ai-medicine-collective/issues/200))

How agents work in this repository: [AGENTS.md](AGENTS.md). The owner's GitHub settings: [docs/owner-settings.md](docs/owner-settings.md).

## Stack

**Python 3.12, standard library only** (WSGI, `wsgiref`, `unittest`), with server-rendered HTML, apart from one pinned library for passkey sign-in, `fido2`, and its dependency `cryptography`, which the fetcher also uses to sign the GitHub App's token.

- **Small and maintainable on the Dell:**
  - Ubuntu 24.04 ships Python 3.12.
  - Apart from those two pinned libraries, nothing to install, update or patch.
  - Billy's existing tools are Python too.
- **A small attack surface:** no JavaScript framework, no build step, no package tree. The page is plain HTML under a strict Content Security Policy that allows nothing to load.
- **Easy to test:** a WSGI app is a plain function, so tests call it directly with no server and no network.
- **One development tool,** [ruff](https://docs.astral.sh/ruff/), for lint and formatting. It's pinned by version and file hash in `requirements-dev.txt`.

## Develop

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt

.venv/bin/python dev.py lint    # ruff check, ruff format --check, credential scan
python3 -m pip install --require-hashes -r requirements.txt   # passkey sign-in's one library (pinned by hash)
python3 dev.py test             # unit tests
python3 tools/audit_deps.py     # known vulnerabilities in the pinned requirements (CI runs it too)

python3 -m mission_control      # local preview at http://127.0.0.1:8765/ (loopback only)
```

The preview server refuses any address but IPv4 loopback (`127.0.0.1` or `localhost`), so it can't be reached from another machine.

### The service (phase A4a; installed by the owner, never by an agent)

```sh
python3 -m mission_control serve --config FILE                 # the web app, from its systemd socket unit
python3 -m mission_control stopper --config FILE               # the stop helper, from its own socket unit
python3 -m mission_control selfcheck app|stopper --config FILE  # every start-up check, PASS or FAIL
python3 -m mission_control export-events --config FILE --since YYYY-MM-DD --out NEW_FILE
python3 -m mission_control passkey enroll|list|revoke ID|reset --config FILE   # server shell only
```

The config files live only on the server; `config.example.json` and `stopper.example.json` show their shape with placeholder paths. `serve` and `stopper` refuse to start unless every check passes, and accept only a socket that systemd hands them (no TCP port).

### The fetcher (phase A5a; installed by the owner, never by an agent)

```sh
python3 -m mission_fetcher serve --config FILE                # from its own systemd socket unit
python3 -m mission_fetcher selfcheck [--github] --config FILE # start-up checks; --github checks the App too
# (--github counts as that minute's one GitHub attempt: wait a minute before fetch-now)
python3 -m mission_fetcher fetch-now --config FILE            # one refresh, for installing
```

The only part with network access: its own package and account, the only one that can read the read-only GitHub App's key. It reads `api.github.com` only, checks on every refresh that the App is still read-only and limited to the configured repositories, and writes a snapshot that only the web app's account can read. Each item says when its passing checks stop being fresh (`checks_fresh_until`, also in the item's task); the task model then counts none of its passes, calmly ("stale: re-run CI"), while a failure still fails, and a reader must say when it judges the task (`as_of`) or gets UNKNOWN. An open pull request also says whether GitHub reports merge conflicts (`mergeable`: `conflicting`, `mergeable`, or null when not known). Each pull request also names its author when GitHub says it was a person (`author`; null for a bot, an app or a deleted account). The web app will ask it to refresh over a local socket (phase A5b), at most once a minute, and never imports it. With `records` in its config (A5b, step 5), each refresh also asks Billy's run-record helpers (one per account that writes records, each over its own Unix socket, answering only the fetcher) for their records, taken only whole: records name a repository without its owner, so they count only for the owner's repository of that name, and only if no other configured repository shares it; a publish counts by the pull request's number, and a review by branch: the helpers share each branch only as its SHA-256, and a review counts if it was of the pull request's branch or of the branch Billy published it from, so a branch's failed reviews count toward the owner's fix-round hold even after a rebase or squash. Billy publishes each reviewed commit as a new pull request, so a review belongs to the first pull request published from its branch after it: reviews before another pull request's publish from the same branch name are that one's, and never count here; once a pull request is published, a later review of a commit not in it is later work, not its own; a review of one of its own commits is always its own, and a review of the commit another pull request published (the reviewed commit, never a head a failed publish only saw) is always that one's. The helpers' sockets are checked to be distinct files, not just distinct names. A branch name can be used again, so a review of a commit no longer in the pull request counts only once a publish ties the branch to this pull request; without one it is left out, as is a review of the head made on another base. More than 200 records for one pull request, or a failed review left out of one on Billy's path (it may have been a fix round, so the owner's hold isn't known), give only a moved head's publish, or else show the pull request as unreadable (an alert). A list missing records otherwise (a passing review left out, a publish of this pull request from another branch, or a merge too close to the read) is shown only if the task model, given it, then needs the owner without crediting a review of the head or claiming one missing (a merged head with a failed review is still called unreviewed); otherwise the runs stay "not read". Only records written before the first helper was asked are taken, so a review and its publish written between two helpers' answers wait for the next refresh. The current base comes from the pull request's commits (at most 100, as one unbroken chain). Where a whole list can't be given (no branch name, the base not known, or a snapshot too large), a pull request whose head moved off a published commit gets just that publish record, marked `runs_partial`, which the task model uses to call it unsafe and for nothing else. A pull request no record names keeps its runs "not read", so one that never went through Billy is never called unreviewed; if any helper's answer isn't whole, no task gets any, and every page says so (`billy_records` in the snapshot: `read`, `unavailable` or `not configured`). `fetcher.example.json` shows its config's shape.

CI (`.github/workflows/ci.yml`) runs the same two commands, as the **lint** and **test** checks, on every pull request.

## Layout

| Path | What |
| --- | --- |
| `mission_control/app.py` | The WSGI app: routes, read-only method handling, security headers; in service mode, the owner check, the stop POST and event logging |
| `mission_control/__main__.py` | The loopback-only development server, and the service commands (`serve`, `stopper`, `selfcheck`, `export-events`) |
| `mission_control/service.py` | The Unix-socket server: systemd socket activation, kernel-checked callers, the trusted Tailscale login, header limits |
| `mission_control/stopper.py` | The stop helper: two fixed requests (`STOP`, and the read-only `STATUS`), one caller, an atomic and durable marker, no way to remove it |
| `mission_control/events.py` | The append-only events log (SQLite) and its JSON Lines export |
| `mission_control/auth/` | Passkey sign-in (A4b): one-time enrollment codes, challenges, sessions, local-only recovery; `passkeys.py` is the only file that uses python-fido2 |
| `mission_control/static/passkey.js` | The site's only script, on the sign-in and enrollment pages only |
| `requirements.txt` | The runtime requirements (python-fido2 and what it needs), every file pinned by hash |
| `mission_control/config.py`, `checks.py` | The server config's shape, and the start-up checks that fail closed |
| `config.example.json`, `stopper.example.json` | The configs' shape, with placeholder paths |
| `mission_control/views.py` | The screens: server-rendered HTML, every state and flag in words, everything escaped |
| `mission_control/demo.py`, `demo.json` | Demo 0: synthetic tasks and the placeholder command templates, validated on load |
| `mission_control/live.py` | The screens on the fetcher's snapshot (A5b): read without symlinks, size-capped, every item judged by the task model when the page is drawn, with the data's age, a failed refresh and the stop helper's answer on the marker shown |
| `mission_control/static/app.css` | The one stylesheet: one column on phones, light and dark |
| `mission_fetcher/` | The fetcher (A5a): `github.py`, the only module that talks to the network (api.github.com only); `snapshot.py`, GitHub's answers into the task model's input; `records.py`, Billy's run records from their helpers; `server.py`, the refresh socket; `checks.py`, its start-up checks |
| `fetcher.example.json` | The fetcher's config shape, with placeholder paths |
| `mission_control/tasks.py` | The task-state model (A2): pure functions deriving a task's state from GitHub-shaped data and Billy's run records. Since A5b: stale passes, a merge-conflict state, and a clinical PR a clinician opened and merged themselves counting as approved |
| `tests/fixtures/tasks/` | Synthetic task examples with their expected states, for the model's tests |
| `tests/` | App, screens, service, server, credential scanner and repository-policy tests |
| `tools/check_secrets.py` | Fails on credential-shaped text in any file |
| `tools/audit_deps.py` | Fails if a pinned requirement has a known vulnerability (PyPI's advisory data) |
| `dev.py` | The `lint` and `test` commands |
| `.github/workflows/ci.yml` | CI: read-only permissions, no secrets, actions pinned to commits |
| `.github/CODEOWNERS` | Every path belongs to the owner |
| `docs/owner-settings.md` | The `main` ruleset and repository settings only the owner can set |
