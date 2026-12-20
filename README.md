# Hunting Bad Guys

```text
    __  ____  ___   _____________   ________
   / / / / / / / | / /_  __/  _/ | / / ____/
  / /_/ / / / /  |/ / / /  / //  |/ / / __
 / __  / /_/ / /|  / / / _/ // /|  / /_/ /
/_/ /_/\____/_/ |_/ /_/ /___/_/ |_/\____/
    ____  ___    ____     ________  ____  _______
   / __ )/   |  / __ \   / ____/ / / /\ \/ / ___/
  / __  / /| | / / / /  / / __/ / / /  \  /\__ \
 / /_/ / ___ |/ /_/ /  / /_/ / /_/ /   / /___/ /
/_____/_/  |_/_____/   \____/\____/   /_//____/
```

**From a suspicious domain to the infrastructure behind it, on your own server.**

- **One paste, the whole picture.** A single scan collects DNS, WHOIS, the
  redirect chain, TLS and certificate transparency, exposed files, a
  screenshot, GeoIP, BGP and optional Tor-routed service probes.
- **Pivot the way an analyst thinks.** A query language over everything you
  have scanned finds every sibling of a server, a certificate, a file hash or a
  page template, and the case graph draws how they connect.
- **Files do not stay opaque.** APK, IPA, PE, ELF, PDF and scripts are
  analysed statically, decompiled with radare2, Ghidra and JADX, and mined for
  65 kinds of indicators.
- **Analyst agents on the model you choose.** Optional AI agents investigate a
  case, triage a result, reverse a file, read the graph, draft the report and
  write detections, on Claude, OpenAI or a model you host. Every answer is kept.
- **Built to touch hostile content.** SSRF guard on every outbound request,
  sandboxed traffic capture, Tor routing that sticks to a result, per-user
  isolation and a non-root container.
- **Ready for a team.** Cases, shared reports, alerts, SSO, a versioned API and
  STIX, MISP, CSV and JSON export, started with one `docker compose up -d`.

![The assistant investigating a case: tool steps, then a ranked assessment](docs/assistant-case-investigation.png)

*The assistant working a case next to the scan results (demo data).*

Self-hosted threat intelligence platform for investigating suspicious domains and IP addresses.
Paste a list of targets and get DNS, WHOIS, HTTP redirect chains, TLS details,
certificate transparency, root-file fingerprints, screenshots, GeoIP, BGP/ASN
data, extracted IOCs, static file analysis (APK, IPA, PE, ELF, PDF, scripts),
disassembly, network-traffic capture and Tor-routed host probes, all queryable
with a small query language and organised into cases, reports and alerts.

[![Version](https://img.shields.io/badge/version-1.5.3-blue)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-informational)](pyproject.toml)

## Contents

- [Features](#features)
- [Files page](#files-page)
- [Desktop app](#desktop-app)
- [Quick start (Docker)](#quick-start-docker)
- [Configuration](#configuration)
- [Single sign-on](#single-sign-on)
- [Branding and themes](#branding-and-themes)
- [Deploying on a VPS](#deploying-on-a-vps)
- [Local development](#local-development)
- [Updating](#updating)
- [Teams, roles and review](#teams-roles-and-review)
- [AI assistant](#ai-assistant)
- [Integrations (OpenCTI, MISP, SIEM, scripts)](#integrations-opencti-misp-siem-scripts)
- [Query language](#query-language)
- [Security](#security)
- [Versioning and changelog](#versioning-and-changelog)
- [Hall of fame](#hall-of-fame)
- [Disclaimer](#disclaimer)
- [License](#license)

## Features

| Area | What you get |
|---|---|
| Domain scan | DNS (A/AAAA/MX/TXT/NS/CNAME/SOA), WHOIS, HTTP chain with per-hop headers and TLS, certificate transparency, root files with SHA-1 and MinHash, crawled files, screenshot with perceptual hash, GeoIP per address |
| IP scan | ASN and prefix (RDAP, BGPView, Hurricane Electric), GeoIP, optional Tor-routed service and OS probe (nmap with `--reason`) |
| Extraction | EFI: 65 IOC patterns (credentials, wallets, messaging handles, paste sites, tunnels). EFA: static analysis of APK, IPA, PE, ELF, PDF, Office, scripts; radare2 and Ghidra decompilation; Detect-It-Easy; JADX; .NET deobfuscation (de4dot, .NET Reactor Slayer) and C# decompilation (ILSpy); Go symbol recovery (GoReSym); PyInstaller unpacking and Python decompilation (pyinstxtractor-ng, uncompyle6, pycdc); Java decompilation of JAR, WAR, AAR, DEX and class files (JADX); Office and RTF documents (oletools: macros, links, embedded objects); JavaScript deobfuscation (webcrack, js-beautify) |
| Files page | Import a sample without scanning anything: drop a file or a password-protected zip (`infected` by default), analyse it with every tool and the reverse agent on one page, reopen earlier imports, and link an import to a scanned domain, a case or a folder. Nothing imported is executed or published |
| Dynamic | Network-traffic capture in a sandboxed browser where cross-origin requests are recorded and blocked; live browsing of a site as pictures, with capture of the text a page copies to the clipboard (ClickFix commands) |
| Workflow | Folders, cases, team-shared CTI reports with markdown and STIX export, relationship graph, dashboard, alert rules with email notifications, public blog |
| Teams | Teams with per-member roles, eleven permissions and custom roles, team cases, a review step before publishing, one editor at a time, an activity log, read-only API keys |
| AI assistant | Optional agents that investigate a case, triage a result, reverse a file, read the graph, draft the report and write detections, on Claude, OpenAI or a self-hosted model. Every answer is stored |
| Feeds | Public result feed with pHash similarity search, authenticated team feed, optional nightly import of OpenPhish, URLhaus, ThreatFox, PhishStats, ransomware.live and more |
| Access | Local accounts with invite codes, OpenID Connect single sign-on, admin console with logs, account management (create, rename, reset passwords, roles), changelog and system info |

Every instance carries its own how-to documentation at `/docs` (the **Docs**
button in the app): one recipe per task, with screenshots.

## Public and Internal: scans and files

Two pages list what was analysed, each with a **Scans / Files** switch above
the search bar:

- **Public** (`/public`, no login): every scan not marked private, and under
  *Files* every file analysed on a public scan plus every import someone chose
  to share.
- **Internal** (`/internal`, login required, the former Team scan page): your
  scans and those filed in the cases of your teams, private ones included, and
  under *Files* all their files, private imports included. Each file carries a
  Private or Public tag, with a Visibility filter and the `visibility` query
  field. Without a session the page is not served: the address leads to the
  login page.

The Files view has the same layout as the scan feed, with filters made for files (type,
origin, Go / .NET / PyInstaller / Java, UPX and packers, macros, embedded
objects, hidden addresses, installers) and the query language over every field
of a file: `file_type == "pe" AND entropy >= 7.2`,
`go.module contains "stealer"`, `office.auto_exec.keyword == "AutoOpen"`,
`installer.files.name endswith ".exe"`. Clicking a file name opens its whole
analysis on a page of its own. Nothing can be downloaded or run from there.

The query language also compares numbers (`>`, `>=`, `<`, `<=`), accepts
`true` and `false`, and real lists after `in`. On the scan pages the same file
fields are written with the `efa.` prefix (`efa.go.module`).

![Public files: filters made for files on the left, one card per file with its tags on the right](docs/public-files.png)

*Public files: installers unpacked into their members, each analysed as a file of its own (harmless sample data).*

## Files page

Analyse a sample you already have, without scanning anything. The **Files**
button (top bar, before **API**) opens a workspace where the import, the
analysis, the assistant and the earlier imports all sit on one page.

![The Files page: import form and earlier imports on the left, the analysis of the selected import on the right](docs/files-page.png)

*An imported script: Detect-It-Easy names the obfuscator and the JS view shows the cleaned script with the address it was hiding (harmless sample data).*

- **Import**: drop any file, or a zip of samples. A password-protected zip is
  opened with the password you give (`infected` by default) and each file
  inside is analysed, 25 at most. A 7z is imported as it is and opened with
  the Unpack view; RAR must be repacked.
- **Analyse**: the same file view as a file found on a scanned site. Strings,
  hex and Detect-It-Easy for every file; disassembly and pseudo-code for
  executables; JADX for APK, JAR, WAR, AAR, DEX and class files; ILSpy with
  de4dot and .NET Reactor Slayer for .NET; GoReSym for Go programs; pyinstxtractor-ng with uncompyle6
  and pycdc for PyInstaller programs and `.pyc` files; oletools for Office
  and RTF documents; webcrack and js-beautify for obfuscated JavaScript;
  7-Zip, innoextract and msiextract to take apart NSIS, Inno Setup and MSI
  installers, CAB, self-extracting programs and archives, whose files are
  then analysed in turn.
- **Share**: an import is private (you find it under Internal, Files). Tick
  *Share on Public*, or use the Private / Public switch of an import, to list
  it with its analysis in the files of the Public page.
- **Ask**: the AI button of a file hands it to the reverse agent, which reads
  the decompiled code, macros and cleaned scripts. The AI button next to the
  case of an import does it for every file of that case, one after the other
  (20 files per batch, `HUNTER_LLM_BATCH_MAX_FILES`); a later question on the
  case is given the opening of each file answer as an earlier reading to
  verify.
- **Come back**: every import stays in the list on the left with what was
  already decompiled; filter it by name, hash or domain.
- **Link to a project**: name the domain a sample came from and, when that
  domain was scanned, the files join its File Analysis in the app (marked
  IMPORTED, kept on rescan). Otherwise file the import in a case, at import
  time or later, and it shows in that case and in its graph.

Nothing imported is executed, and an import is private: it never reaches the
public feed and cannot be made public. Documents and archives are parsed in
separate restricted processes. The JavaScript deobfuscator never runs a script
as a program; to recover hidden strings it may evaluate the obfuscator's own
decoder inside an isolated V8 instance with no file, network or process
access, which `HUNTER_JSDEOBF_SANDBOX=false` turns off.

## Desktop app

The easiest way to install: download the installer for your system from the
[latest release](https://github.com/indestiny0xff/HuntingBadGuys/releases/latest).

| System | File |
|---|---|
| Windows | `HuntingBadGuys-<version>-win-x64.exe` |
| Linux (Debian, Ubuntu) | `HuntingBadGuys-<version>-linux-amd64.deb` |
| macOS | `HuntingBadGuys-<version>-mac-arm64.dmg` (Apple Silicon) or `-mac-x64.dmg` (Intel) |

At first start the app asks one question:

- **Run a server on this computer.** The app checks that Docker is installed
  and running, asks who may connect (only this computer, people on your
  network, or the internet with your domain name), then downloads and starts
  everything. It ends on a screen with the address to share, the administrator
  password it generated and an invite code for teammates. Afterwards a
  dashboard starts, stops, updates and backs up the server.
- **Connect to a server.** Paste the address a teammate gave you. Nothing else
  to install.

Either way the platform opens in its own window and you sign in as usual.

Installing:

- **Windows.** The installer asks where to install and whether it is for you or
  for every user, then offers three options: a desktop shortcut, a Start menu
  entry, and adding the `huntingbadguys` command to PATH so the app starts from
  a terminal. The choices are remembered for the next update, and the
  uninstaller (Settings, Apps) removes all three.
- **Linux.** `sudo apt install ./HuntingBadGuys-<version>-linux-amd64.deb` adds
  the app to the applications menu and installs the `huntingbadguys` command.
  At first start the app offers to put a shortcut on the desktop.
- **macOS.** Open the `.dmg` and drag the app to Applications.

Uninstalling: each release also carries an uninstall script per system
(`HuntingBadGuys-uninstall-windows.cmd`, `-linux.sh`, `-mac.command`). It asks
before each step, then removes the server the app installed and its data
(optional), the app itself, and the app's settings folder. On Windows
double-click it; on Linux and macOS run it with `sh <file>`. Set
`HBG_DRY_RUN=1` to only print what would be removed. The usual ways also work
for the app alone: Settings > Apps on Windows, `sudo apt remove
hunting-bad-guys-desktop` on Linux, dragging the app to the Trash on macOS;
those leave a server and its data in Docker untouched.

Advanced settings (optional): before installing a server, or later from the
dashboard, "Advanced settings" lists every server setting with its
explanation: outbound proxy (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`), single
sign-on, email, AI assistant, scan limits, resources, and any extra
`HUNTER_*` variable. For example `HUNTER_MAX_BINARY_MB` (100 by default) is the
largest executable or app package downloaded for file analysis and reversing.
Saving restarts the server. Access, ports, passwords and
the image stay managed by the app.

Good to know:

- **Server mode needs Docker**: [Docker Desktop](https://docs.docker.com/desktop/)
  on Windows and macOS, [Docker Engine](https://docs.docker.com/engine/install/)
  on Linux. The first start downloads an image of about 4.7 GB.
- **The installers are not code-signed.** Windows shows a SmartScreen notice:
  choose "More info", then "Run anyway". On macOS, right-click the app and
  choose Open the first time (or run `xattr -cr "/Applications/Hunting Bad Guys.app"`).
- **Apple Silicon**: connecting to a server is native. Running a server works
  through Docker's Intel emulation and is slower.
- **"People on my network" uses plain HTTP** inside that network. For a server
  reachable from the internet choose the domain option, which sets up HTTPS.
- Closing the desktop app does not stop the server: teammates keep working.
  Stop it from the dashboard or the tray icon.
- The desktop app keeps the server's files in its own data folder and never
  touches a server installed with Docker Compose by hand.

## Quick start (Docker)

Requirements: Docker Engine 24+ with the Compose plugin, 4 GB RAM (8 GB recommended
for binary analysis), outbound internet access.

```bash
git clone https://github.com/indestiny0xff/HuntingBadGuys.git
cd HuntingBadGuys
cp .env.example .env
```

Edit `.env` and set the values marked `CHANGE_ME` (secret key, admin password,
database password). For a local install keep `SITE_ADDRESS=http://localhost`;
for a server set it to your domain and `ACME_EMAIL` for Let's Encrypt. Then:

```bash
docker compose up -d
docker compose logs -f app   # first start downloads the GeoIP database
```

Open `http://localhost` (or your domain) and sign in with the bootstrap admin.
Its username is `HUNTER_ADMIN_USER` (default `admin`); unless you set
`HUNTER_ADMIN_PASSWORD`, a random password was generated on first start:

```bash
docker compose logs app | grep -A 3 "Initial admin password"
# or
docker compose exec app cat /data/initial-admin-password.txt
```

Change it right away in the Accounts tab of the admin console at `/admin`;
the saved copy is deleted when you do.

The first build compiles the Ghidra decompiler plugin and takes 10 to 20 minutes;
later builds use the cache.

The proxy publishes ports 80 and 443 by default, which Let's Encrypt needs on
a server. On a workstation those ports are often taken, so pick uncommon ones
in `.env`: `HTTP_PORT=8457`, `HTTPS_PORT=8458`, keep
`SITE_ADDRESS=http://localhost` and set `HUNTER_PUBLIC_URL=http://localhost:8457`;
the site is then served on `http://localhost:8457`. Any free port works.

Behind a corporate proxy, set `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` in
`.env` before building. The same values are used for the image build (apt,
curl, uv) and by the running containers (scans, GeoIP download, SSO discovery,
Let's Encrypt). Keep `localhost,127.0.0.1,app,db` in `NO_PROXY`. Tor and the
nmap host probes cannot use an HTTP proxy, so set `HUNTER_TOR_ENABLED=false`
and `HUNTER_HIG_ENABLED=false` if the proxy is the only route out.

Windows (PowerShell) and macOS use the same commands; `cp` is `Copy-Item` on
PowerShell:

```powershell
Copy-Item .env.example .env
docker compose up -d
```

## Configuration

Everything is configured through `.env`. The complete, commented list lives in
[`.env.example`](.env.example). The most important variables:

| Variable | Purpose |
|---|---|
| `SITE_ADDRESS`, `ACME_EMAIL` | Address served by Caddy. A domain enables automatic HTTPS |
| `HUNTER_PUBLIC_URL` | Public base URL used in links, emails and the SSO redirect |
| `HUNTER_JWT_SECRET` | Signs session cookies. Required in production |
| `HUNTER_ADMIN_USER`, `HUNTER_ADMIN_PASSWORD` | Bootstrap admin account; empty password = random, shown once in the log |
| `HUNTER_INVITE_CODE` | Required for self-registration; empty disables it |
| `HUNTER_ACCESS_REQUEST_EMAIL` | Inbox for the "request access" form (needs SMTP) |
| `HUNTER_OIDC_*` | Single sign-on, see below |
| `POSTGRES_PASSWORD` | Database password (the DSN is built automatically) |
| `HUNTER_SMTP_*` | Outbound email for alerts and access requests |
| `HUNTER_ALLOW_PRIVATE_TARGETS` | Keep `false`; `true` disables the SSRF guard |
| `HUNTER_HIG_ENABLED`, `HUNTER_TOR_ENABLED` | Host probes and Tor inside the container |
| `HUNTER_FEED_INGEST` | Nightly import of public threat feeds |
| `HUNTER_IAM_*`, `HUNTER_REVIEW_REQUIRED` | Default role, report sharing and mandatory review, see [Teams, roles and review](#teams-roles-and-review) |
| `HUNTER_LLM_*` | AI assistant: provider, key, model, see [AI assistant](#ai-assistant) |
| `APP_CPUS`, `APP_MEMORY` | Container resource limits |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | Outbound proxy for the build and the containers (optional) |

Generate secrets with:

```bash
python -c "import secrets; print(secrets.token_hex(32))"      # HUNTER_JWT_SECRET
python -c "import secrets; print(secrets.token_urlsafe(32))"  # HUNTER_INVITE_CODE
```

## Single sign-on

Any OpenID Connect provider works (Google, Microsoft Entra ID, Okta, Keycloak,
Authentik, Zitadel). Register a confidential web client with the redirect URI
`https://your-domain/auth/sso/callback`, then set:

```ini
HUNTER_OIDC_ISSUER=https://accounts.google.com
HUNTER_OIDC_CLIENT_ID=...
HUNTER_OIDC_CLIENT_SECRET=...
HUNTER_OIDC_ALLOWED_DOMAINS=example.com     # optional
HUNTER_OIDC_ONLY=false                      # true hides the password form
```

A "Sign in with SSO" button appears on the login pages. Accounts are created on
first login (`HUNTER_OIDC_AUTO_CREATE`), keyed by the provider's stable subject
claim; usernames derive from `preferred_username` or the email local part. Grant
admin rights by listing the resulting username in `HUNTER_ADMIN_USERNAMES`.

## Branding and themes

```ini
HUNTER_APP_NAME=Acme Threat Lab   # page titles, headers, emails, reports
HUNTER_THEME=blue                 # black (default), purple, red, green, blue
```

Both apply everywhere without rebuilding the image; restart the `app` service
after changing them.

## Deploying on a VPS

A 4 vCPU / 8 GB VPS running Ubuntu 24.04 or Debian 12 is a good baseline. Point
your domain's A record at the server, then as root:

```bash
curl -fsSL https://raw.githubusercontent.com/indestiny0xff/HuntingBadGuys/main/scripts/vps_setup.sh | bash
cd /opt/huntingbadguys
cp .env.example .env && nano .env     # SITE_ADDRESS=hunt.example.com, ACME_EMAIL, secrets
docker compose up -d
```

The setup script installs Docker, opens ports 22/80/443 with UFW, enables
fail2ban and unattended security upgrades, and clones the repository. Caddy
obtains and renews the certificate. Harden SSH (key-only authentication, no
root login) before exposing the server.

Operations:

```bash
docker compose logs -f app              # logs
bash scripts/backup.sh                  # database + data volume to backups/
bash scripts/restore.sh backups/<file>  # restore a dump
docker compose pull && docker compose build --pull && docker compose up -d   # upgrade
```

## Local development

The project uses [uv](https://docs.astral.sh/uv/) for dependencies and
[ruff](https://docs.astral.sh/ruff/) for linting and formatting. Python 3.12+.

Linux and macOS:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
uv sync                              # creates .venv with locked dependencies
uv run playwright install chromium   # browser for screenshots
cp .env.example .env                 # set HUNTER_PRODUCTION=false for local use
uv run uvicorn app.main:app --reload
```

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
uv sync
uv run playwright install chromium
Copy-Item .env.example .env
uv run uvicorn app.main:app --reload
```

Without a database (`HUNTER_DB_DSN` empty) results live in memory and are lost
on restart, which is fine for development. To use PostgreSQL locally, start
only the database: `docker compose up -d db` and set
`HUNTER_DB_DSN=postgresql://hunter:<password>@localhost:5432/hunter`.

Binary analysis tools (radare2, JADX, Detect-It-Easy, ILSpy, de4dot,
.NET Reactor Slayer, GoReSym, pyinstxtractor-ng, uncompyle6, pycdc, webcrack, 7-Zip,
innoextract, msitools, nmap, Tor)
are only installed in the Docker image; the corresponding features report "not
available" when running outside it.

Checks:

```bash
uv run ruff check .        # lint
uv run ruff format .       # format
uv run pytest -q           # tests (no network access needed)
uv run pre-commit install  # optional: run lint, format and secret scanning on commit
```

A `Makefile` wraps these for Linux and macOS (`make install`, `make dev`,
`make check`, `make up`).

## Updating

Dependencies are pinned for reproducible builds: Python packages in `uv.lock`
and the analysis tools as build arguments in the `Dockerfile`. To move every
pin to the latest release:

```bash
uv run python scripts/update_deps.py --check   # show what is outdated
uv run python scripts/update_deps.py           # apply
uv run pytest -q
docker compose build --pull && docker compose up -d
```

The script keeps the Playwright Python package and the Playwright base image on
the same version, and updates radare2, JADX, Detect-It-Easy, the Temurin JRE
ILSpy, GoReSym, pyinstxtractor-ng, uncompyle6 and webcrack. de4dot, .NET Reactor Slayer and pycdc
are built from a pinned commit in the Dockerfile and are updated by hand.
Commit the changed `pyproject.toml`, `uv.lock`, `Dockerfile` and `.env.example`.

## Threat feed ingestion

The public feed can be filled automatically from public phishing and ransomware
sources (OpenPhish, URLhaus, ThreatFox, PhishStats, PhishHunt, ransomware.live,
ransomlook, ransomwatch). `scripts/ingest_feeds.py` pulls the feeds, creates
one folder per source and one case per group, and submits every target as a
public scan through the API. Two ways to run it:

Built in (recommended): set in `.env` and restart the app container. The
entrypoint then runs the import every night at 00:00 UTC using the bootstrap
admin account.

```ini
HUNTER_FEED_INGEST=true
HUNTER_FEED_INGEST_FEEDS=openphish urlhaus threatfox        # any subset of the sources above
HUNTER_FEED_EXCLUDE_USERNAMES=admin                         # keep bulk scans out of the Internal feed
```

Host cron (if you prefer your own schedule). The script talks to the API, so it
needs an account; `ingest` here is a dedicated account created in the admin
console:

```bash
crontab -e
# every day at 02:00, log to backups/ingest.log
0 2 * * * cd /opt/huntingbadguys && docker compose exec -T app python scripts/ingest_feeds.py -u ingest -p 'CHANGE_ME' --base-url http://127.0.0.1:8000 --feeds openphish urlhaus threatfox >> backups/ingest.log 2>&1
```

Useful flags: `--test-feeds` checks connectivity without scanning, `--dry-run`
prints what would be submitted, `--phishunt-key KEY` enables the PhishHunt feed.
A full run can take hours because every target is scanned.

## Using the API

Every feature is available as a versioned JSON API under `/api/v1`, authenticated
with per-user API keys. Create a key in the app (user menu, **API** button): it is
shown once, stored hashed, and can be revoked at any time. Administrators can
revoke any account's keys from the admin console. Send it as a bearer token or
in `X-API-Key`:

```bash
BASE=https://hunt.example.com
KEY=hbg_...

# scan domains and IPs (hostnames in IP mode are resolved first)
curl -s -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \\
  -d '{"targets":["example.com","phish.site/login"],"screenshot":true}' $BASE/api/v1/analyse/domain
curl -s -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \\
  -d '{"targets":["1.1.1.1","example.com"]}' $BASE/api/v1/analyse/ip

# query your results with the query language
curl -s -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \\
  -d '{"query":"final_status == 200 AND dns.A exists"}' $BASE/api/v1/query

# who am I
curl -s -H "Authorization: Bearer $KEY" $BASE/api/v1/auth/me
```

Python:

```python
import httpx

api = httpx.Client(
    base_url="https://hunt.example.com/api/v1",
    headers={"Authorization": "Bearer hbg_..."},
    timeout=300,
)
results = api.post("/analyse/domain", json={"targets": ["example.com"]}).json()
print(results[0]["final_status"], results[0]["dns"]["A"])
```

Main endpoints (prefix `/api/v1`; the web app uses the same paths without the
prefix and a session cookie):

| Endpoint | Purpose |
|---|---|
| `GET /auth/me` | The authenticated account |
| `GET/POST/DELETE /auth/api-keys` | Manage your API keys (the secret is returned once on creation) |
| `POST /auth/login`, `POST /auth/logout`, `POST /auth/password` | Session management for the web app |
| `POST /analyse/domain`, `POST /analyse/ip` | Run scans (`is_private`, `case_id`, per-module toggles in the body) |
| `POST /analyse/ip/hig`, `GET /analyse/ip/hig?target=` | Start and poll a host probe |
| `POST /query` | Query language over your results (`ids`, `case_id` optional) |
| `GET /store`, `PATCH /store/{id}`, `DELETE /store/{id}` | List, update (privacy, case) and delete results |
| `GET/POST/DELETE /folders`, `GET/POST/PATCH/DELETE /cases` | Organisation |
| `GET /cases/{id}/graph`, `GET /cases/{id}/report`, `PUT /cases/{id}/report` | Graph data and team-shared reports |
| `GET /cases/{id}/export?format=json\|csv\|stix\|misp` | Indicator export for OpenCTI, MISP, SIEM |
| `POST /results/{id}/efi`, `POST /results/{id}/efa`, `POST /results/{id}/nt` | IOC extraction, file analysis, traffic capture |
| `POST /results/{id}/efa/{go,java,dotnet,python,office,js}?path=` | Reversing tools on one file: GoReSym, JADX, .NET, Python, document analysis, script deobfuscation |
| `POST /results/{id}/efa/extract?path=` | Unpack an installer or an archive (`password` optional in the body) |
| `GET /results/{id}/efa-entry?path=` | The full analysis of one file (strings, hex, decompiled code) |
| `GET/POST/DELETE /alerts`, `POST /alerts/{id}/test`, `GET /notifications` | Alert rules |
| `GET /public/results`, `GET /public/results/{id}`, `POST /public/query` | Public feed of scans (no login) |
| `GET /public/files/list`, `GET /public/files/entry`, `POST /public/files/query` | Public feed of files (no login) |
| `POST /files/upload`, `GET /files/list`, `DELETE /files/{id}` | Import a file (multipart: `file`, optional `password`, `domain`, `case_id`, `public`), list and delete imports |
| `POST /files/{id}/share` | List an import in the public files (`{"public": true}`) or take it off |
| `GET /feed/results`, `GET /feed/results/{id}`, `POST /feed/query` | Internal feed of scans (login) |
| `GET /feed/files/list`, `GET /feed/files/entry`, `POST /feed/files/query` | Internal feed of files, private ones included (login) |
| `GET /api/blog/posts`, `POST /api/blog/posts` | Blog |
| `GET /admin/api/users`, `POST /admin/api/users`, `PATCH /admin/api/users/{id}` | Account management (admin) |
| `DELETE /admin/api/users/{id}/api-keys` | Revoke all keys of an account (admin) |

The complete, always-current reference is built into the application: any
signed-in user can open `/api/docs` (interactive Swagger UI generated from the
code, also linked from the API keys panel and the admin console) and
`/api/openapi.json` for the OpenAPI schema, which includes the security
schemes for client generators. Request and response shapes are the pydantic
models in `app/models.py`. Rate limits apply per client IP (120 requests per
minute, 20 per minute on `/auth/*`).

## Teams, roles and review

Accounts work alone by default. An administrator can group them into teams in
the admin console (**Access** tab) and decide what each member may do.

**How access is decided**

- A **case** is personal (its creator only) or belongs to a **team**. Choose the
  owner when creating a case, or move it later. Results, the graph, the report
  and agent runs follow the case, whoever scanned them.
- A **role** is a set of permissions. Each member has one role per team, and
  every account has a personal role for its own cases.
- Administrators hold every permission everywhere.

| Permission | Allows | Viewer | Analyst | Lead |
|---|---|:-:|:-:|:-:|
| `case.view` | Read cases, results, files, graph, dashboard | x | x | x |
| `export` | Export indicators, download reports | x | x | x |
| `case.write` | Create, rename, move, delete cases and results |  | x | x |
| `report.write` | Edit the case report |  | x | x |
| `report.review` | Review a report and approve it |  | x | x |
| `report.publish` | Publish or unpublish on the public blog |  |  | x |
| `alert.manage` | Create and delete alert rules |  | x | x |
| `scan.run` | Scan, extract indicators, analyse and disassemble files, browse a site live |  | x | x |
| `probe.run` | Host probes (active port and service scanning) |  | x | x |
| `llm.run` | Start AI agent runs |  | x | x |
| `team.manage` | Add or remove members, assign roles |  |  | x |

Custom roles are created in the same tab by ticking permissions. A team lead
can manage the members of its team from the app (**Teams**) and can never
grant more than it holds.

**Feeds**

- **Internal** is the team feed: your own scans and files and everything filed
  in the cases of your teams, private ones included. Administrators see
  everything.
- **Public** is every scan not marked private, from any team, with their
  files and the imports people shared.
- Until the first team is created the instance behaves as one team: every
  non-private scan is in everyone's Internal feed.

**Working together**

- **Coworking** lists the cases of your teams with their report, review and
  lock state, and opens the case, its report or its activity.
- **Review before publishing.** In the report editor, **Review** asks chosen
  reviewers to approve the report. Each approves or requests changes with a
  comment; publishing is blocked until all have approved, and editing the
  report afterwards dismisses the approvals. `HUNTER_REVIEW_REQUIRED=true`
  makes a review mandatory for every publication.
- **One editor at a time.** Opening a report for editing takes the case. Anyone
  else sees who is editing and since when, and gets a read-only view until the
  case is free. A lock that is not renewed expires after 90 seconds, and
  whoever manages the team can take one that was left behind.
- **Activity log.** Case and report changes, scans filed in a case, reviews,
  publications, agent runs and team or role changes are recorded with who and
  when: per case in Coworking, instance-wide in the admin console.
- **Read-only API keys.** A key created with the read scope can view and export
  but never scan, edit or delete.

Settings: `HUNTER_IAM_DEFAULT_ROLE` (personal role of accounts without one,
default `lead`, which keeps every capability on their own cases),
`HUNTER_IAM_SHARED_REPORTS` (default `false`; `true` lets every account open
every case report, as before teams existed) and `HUNTER_REVIEW_REQUIRED`.

## AI assistant

The assistant is optional. It runs agents over the evidence the platform has
already collected and stored; it never scans anything itself. Each agent has
the profile of a senior threat intelligence analyst and one job:

| Agent | Works on | What it does |
|---|---|---|
| Investigate case | case | Reads every result, ranks the clues, states hypotheses with confidence and lists the next pivots |
| Triage result | result | Verdict on one domain or IP with the evidence behind it |
| Reverse file | analysed file | Walks strings, headers and decompiled functions (radare2, JADX) and reports behaviour, configuration and indicators |
| Read the graph | case graph | Clusters, hubs, bridges and outliers of the relationship graph |
| Draft report | publication | Publication-ready sections you insert into the editor |
| Write detections | case, result, file | YARA, Sigma, Suricata rules and hunting queries |
| Explain | anything | Explains the selected item or answers a question about it |

Use the **Assistant** button in the header, or the **AI** button on a case, a
result card, an analysed file, the graph, a graph node and the publication
editor. Runs execute in the background and are stored with their question,
steps, answer, model and token counts, so they can be reopened under
**Saved runs**, added to the publication or downloaded. Below an answer,
**Ask a follow-up** continues the same analysis: the agent receives its earlier
answer and the same evidence, so you can ask why, how sure it is, or what to
block first without restating the case.

### Connecting a model

Two ways, which can be combined:

- **Team key** (administrator): admin console, **Assistant** tab, or
  `HUNTER_LLM_PROVIDER`, `HUNTER_LLM_API_KEY`, `HUNTER_LLM_MODEL` in `.env`.
  Every account uses it.
- **Personal key** (any analyst): Assistant, **Settings**. It overrides the
  team key for that account. Disable with `HUNTER_LLM_ALLOW_USER_KEYS=false`.

Supported providers: `anthropic` (Claude, default model `claude-opus-5-5`),
`openai`, `openrouter` (any model it routes to, DeepSeek and Kimi included),
`deepseek`, `moonshot` (Kimi), and `openai_compatible` for any other server
that speaks the OpenAI chat completions API (Ollama, vLLM, LM Studio, Mistral).
Any account can use the hosted presets with its own key; a custom endpoint can
only be configured by an administrator:

```bash
HUNTER_LLM_PROVIDER=openai_compatible
HUNTER_LLM_BASE_URL=http://ollama:11434/v1
HUNTER_LLM_MODEL=llama3.3
```

Once a key is entered, **Load models** asks the provider which models that key
can use and turns the model field into a picker (Anthropic, OpenAI and
OpenAI-compatible servers through their `/models` endpoint), so nothing has to
be typed from memory. A name can still be entered by hand.

Provider keys are encrypted at rest with a key derived from
`HUNTER_JWT_SECRET` and are never returned by the API. Changing that secret
makes stored keys unreadable: enter them again.

### What is sent to the provider

Nothing leaves the server until someone starts a run. A run sends a bounded
digest of the selected evidence: targets, DNS, WHOIS, headers, certificates,
file strings, decompiled code, extracted indicators and the report notes.
Screenshots and raw file bytes are never sent. To keep evidence in house,
point the assistant at a model you host, or set `HUNTER_LLM_ENABLED=false`.

Scanned content is written by the people under investigation, so agents
receive it as marked, untrusted evidence, can only call tools over the results
of the account that started the run, and their answers are rendered as
sanitised markdown. Those tools read; the one exception lets the reverse agent
start, on the file it was given, the same static analysis tools as the buttons
of the file view (decompilers, unpackers, document and script analysis). No
agent can reach the network, write what it chooses, or run a sample.

### Custom agents

An agent is a markdown file: front matter, then the system prompt. Built-in
profiles are in [`app/llm/agents/`](app/llm/agents); `AGENTS.md` there is the
analyst profile shared by all of them. Add your own, or override a built-in by
name, with a file in `<data dir>/agents/` (the `/data` volume):

```markdown
---
name: brand-abuse
label: Brand abuse review
description: Checks a result against our brand-abuse takedown criteria.
scopes: result, case
tools: get_result_section, query_results
---
You review phishing infrastructure that imitates our brand. Decide whether
the evidence meets the registrar takedown criteria and list what is missing.
```

`scopes` is any of `case`, `result`, `file`, `graph`, `report`, `node`;
`tools` is `all`, `none` or a list of `list_results`, `get_result_section`,
`query_results`, `get_file_analysis`, `list_functions`, `get_function`,
`find_hidden_strings`, `read_bytes`, `decode_bytes`, `search_strings`,
`get_java_class`. A profile may set `max_steps` when it needs more tool rounds
than `HUNTER_LLM_MAX_STEPS`. Files are picked up without a restart.

### From the API

```bash
# start an agent on a case, then read the stored answer
RUN=$(curl -s -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"agent":"case-investigator","scope":{"type":"case","case_id":"'$CASE'"}}' \
  $BASE/api/v1/llm/runs | jq -r .id)
curl -s -H "Authorization: Bearer $KEY" $BASE/api/v1/llm/runs/$RUN | jq -r '.status, .output_md'
```

A run answers `202` with status `running`; poll until the status is `done`,
`error` or `refused`. `GET /api/v1/llm/agents` lists the available agents.

## Integrations (OpenCTI, MISP, SIEM, scripts)

Every case can be exported as a flat indicator set. One endpoint, four formats:

```text
GET /api/v1/cases/{case_id}/export?format=json   # domains, ips, urls, hashes, emails, dns, certificates, results
GET /api/v1/cases/{case_id}/export?format=csv    # type,value,sources
GET /api/v1/cases/{case_id}/export?format=stix   # STIX 2.1 bundle: indicators + report (stable ids)
GET /api/v1/cases/{case_id}/export?format=misp   # MISP event JSON with typed attributes
```

Find the case id first:

```bash
BASE=https://hunt.example.com; KEY=hbg_...
curl -s -H "Authorization: Bearer $KEY" $BASE/api/v1/cases | jq -r '.[] | "\(.id)  \(.name)"'
CASE=<id>
```

Pull specific things with jq:

```bash
EXPORT="$BASE/api/v1/cases/$CASE/export"
# every IP of the case (A/AAAA records, IP scans, resolved hostnames)
curl -s -H "Authorization: Bearer $KEY" $EXPORT | jq -r '.ips[].value'
# every domain, every URL, every file hash
curl -s -H "Authorization: Bearer $KEY" $EXPORT | jq -r '.domains[].value, .urls[].value, .hashes[].value'
# DNS records per domain
curl -s -H "Authorization: Bearer $KEY" $EXPORT | jq '.dns'
# certificates seen in CT logs (common name, issuer, SANs)
curl -s -H "Authorization: Bearer $KEY" $EXPORT | jq '.certificates[] | {common_name, issuer, san}'
# open ports found by host probes
curl -s -H "Authorization: Bearer $KEY" $EXPORT | jq '.results[] | select(.kind=="ip") | {target, ports: [.hig.ports[]? | {port, service, reason}]}'
# IOCs extracted from page content (EFI): Telegram handles, wallets, webhooks, API keys
curl -s -H "Authorization: Bearer $KEY" $EXPORT | jq '.results[] | select(.efi) | {target, efi}'
```

OpenCTI (STIX 2.1 bundle through pycti):

```python
import httpx
from pycti import OpenCTIApiClient

hbg = httpx.Client(
    base_url="https://hunt.example.com/api/v1", headers={"Authorization": "Bearer hbg_..."}
)
bundle = hbg.get(f"/cases/{case_id}/export", params={"format": "stix"}).text

octi = OpenCTIApiClient("https://opencti.example.com", "OPENCTI_TOKEN")
octi.stix2.import_bundle_from_json(bundle, update=True)
```

Indicator ids are derived from the indicator value, so re-importing an updated
case updates the existing objects instead of creating duplicates. The bundle
also carries a `report` object linking every indicator to the case.

MISP (event through PyMISP, or the REST API):

```python
from pymisp import PyMISP

event = hbg.get(f"/cases/{case_id}/export", params={"format": "misp"}).json()
misp = PyMISP("https://misp.example.com", "MISP_KEY", ssl=True)
misp.add_event(event["Event"])
```

```bash
curl -s -H "Authorization: Bearer $KEY" "$EXPORT?format=misp" \
  | curl -s -X POST https://misp.example.com/events/add \
      -H "Authorization: MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" -d @-
```

SIEM, spreadsheets, blocklists:

```bash
curl -s -H "Authorization: Bearer $KEY" "$EXPORT?format=csv" > case.csv
curl -s -H "Authorization: Bearer $KEY" $EXPORT | jq -r '.domains[].value' > blocklist.txt
```

Automating the loop: scan with `POST /api/v1/analyse/domain` (`case_id` in the
body), run `POST /api/v1/results/{id}/efi` and `/efa` for extraction, then
export. Alert rules (`/api/v1/alerts`) can email when a case changes, and the
nightly feed import keeps the public cases fresh.

## Query language

Results can be filtered with dot-notation fields and the operators `==`, `!=`,
`contains`, `startswith`, `endswith`, `~=` (regex), `in`, `exists`,
`not exists`, combined with `AND`, `OR`, `NOT` and parentheses. Lists match if
any item matches.

```text
dns.A == "1.2.3.4"
final_headers.server contains "nginx" AND final_status == 200
bgp.asn.asn == "AS15169"
certs.san ~= "^login\\."
efi.telegram exists AND NOT screenshot exists
hig.ports.port == 3389
```

The App page has a built-in field reference and query examples.

## Security

See [SECURITY.md](SECURITY.md) for the reporting process and deployment notes.
In short: the service fetches hostile content by design, so it blocks private
addresses on every outbound request, caps downloads and archive entries,
isolates results per user, rate-limits, rejects cross-site writes, hashes
passwords with bcrypt, signs HttpOnly cookies, ships a strict Content Security
Policy and runs as an unprivileged container user with all capabilities dropped.

## Versioning and changelog

Releases follow [Semantic Versioning](https://semver.org/). The version is
declared once in `pyproject.toml`, exposed at `/health`, shown in the admin
console and tagged as `vX.Y.Z` in git. Full history: [CHANGELOG.md](CHANGELOG.md),
also available in the admin console.

### 1.3.0

- Desktop app with installers for Windows, Linux and macOS: run a server on
  your computer in a few clicks, or connect to one.
- Server image published to GitHub Container Registry.
- New sign-in page.

### 1.2.0 (2026-12-14)

- Teams, roles and permissions with an admin Access dashboard; team cases,
  team workspace, review before publishing, one editor at a time, activity log.
- Intel becomes the team feed; reports follow their case.
- Assistant: live model picker, follow-up questions, OpenRouter, DeepSeek and
  Kimi presets.
- Plain white light mode; reports and banners follow the accent theme.
- File analysis stored outside the result documents: memory and startup time
  no longer grow with the size of analysed files.

### 1.1.0 (2026-12-12)

- AI assistant: seven analyst agents (case investigation, triage, file
  reversing, graph reading, report drafting, detections, explain) on Claude,
  OpenAI or a self-hosted model, with stored runs and an API.
- Agent profiles as markdown files, extensible from the data volume.
- First-run tour and setup checklist; admin console Assistant tab.

### 1.0.0 (2026-10-17)

- First public release: one-command Docker Compose deployment with automatic HTTPS.
- OpenID Connect single sign-on, bootstrap admin, configurable branding and themes.
- Security hardening: SSRF guard on every outbound request, validated inputs,
  non-root container, per-IP lockouts, origin checks, ReDoS and zip-bomb limits.
- Modular codebase (`app/routes/*`), `uv` and `ruff` tooling, CI, dependency
  update script, admin changelog.

## Hall of fame

Hunting Bad Guys stands on the work of other projects. Thank you to the people
who build and maintain them.

Reverse engineering and file analysis

- [radare2](https://github.com/radareorg/radare2): disassembly and binary analysis.
- [r2ghidra](https://github.com/radareorg/r2ghidra) and the
  [Ghidra](https://github.com/NationalSecurityAgency/ghidra) decompiler: pseudo-code.
- [Detect-It-Easy](https://github.com/horsicq/Detect-It-Easy): packer, compiler
  and file type identification.
- [JADX](https://github.com/skylot/jadx) on [Eclipse Temurin](https://adoptium.net):
  decompilation of Android apps and of Java files (JAR, WAR, AAR, DEX, class).
- [UPX](https://github.com/upx/upx): unpacking UPX-packed binaries.
- [oletools](https://github.com/decalage2/oletools): macros, indicators and
  embedded objects of Office and RTF documents.
- [webcrack](https://github.com/j4k0xb/webcrack) and
  [js-beautify](https://github.com/beautifier/js-beautify): JavaScript
  deobfuscation and unpacking.
- [isolated-vm](https://github.com/laverdet/isolated-vm): the empty V8
  isolate in which webcrack decodes an obfuscator's strings.
- [pyzipper](https://github.com/danifus/pyzipper): opening password-protected
  sample archives, AES included.
- [pyinstxtractor-ng](https://github.com/pyinstxtractor/pyinstxtractor-ng):
  unpacking PyInstaller programs.
- [uncompyle6](https://github.com/rocky/python-uncompyle6) and
  [pycdc](https://github.com/zrax/pycdc): Python bytecode decompilation.
- [Universal Extractor 2](https://github.com/Bioruebe/UniExtract2) by Bioruebe:
  the idea of one tool that takes any installer apart, and the map of which
  engine reads which format. It is a Windows program, so the engines
  themselves run here:
  [7-Zip](https://www.7-zip.org/) by Igor Pavlov (NSIS, CAB, self-extracting
  programs, archives), [innoextract](https://github.com/dscharrer/innoextract)
  by Daniel Scharrer (Inno Setup) and
  [msitools](https://gitlab.gnome.org/GNOME/msitools) (MSI packages).
- [GoReSym](https://github.com/mandiant/GoReSym) by Mandiant FLARE: function
  names, packages, dependencies, types and strings of Go programs, stripped
  ones included.
- [ILSpy](https://github.com/icsharpcode/ILSpy): .NET decompilation to C#.
- [de4dot](https://github.com/kant2002/de4dot) (maintained fork of the
  [original](https://github.com/de4dot/de4dot)): .NET deobfuscation.
- [.NET Reactor Slayer](https://github.com/SychicBoy/NETReactorSlayer):
  deobfuscation of .NET Reactor.

Network and host intelligence

- [Nmap](https://nmap.org): service identification and scripts.
- [Tor](https://www.torproject.org) and
  [torsocks](https://gitlab.torproject.org/tpo/core/torsocks): anonymised probes
  and .onion targets.
- [Playwright](https://playwright.dev) with Chromium: screenshots and page capture.
- [dnspython](https://www.dnspython.org),
  [python-whois](https://github.com/richardpenman/whois) and
  [ipwhois](https://github.com/secynic/ipwhois): DNS, WHOIS and RDAP.
- [crt.sh](https://crt.sh): certificate transparency search.
- [BGPView](https://bgpview.io): routing and ASN data.
- [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)
  through the [geoip2](https://github.com/maxmind/GeoIP2-python) reader and the
  [P3TERX/GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb) mirror: IP geolocation.

Platform

- [FastAPI](https://fastapi.tiangolo.com), [Uvicorn](https://www.uvicorn.org),
  [HTTPX](https://www.python-httpx.org) and [Pydantic](https://docs.pydantic.dev).
- [PostgreSQL](https://www.postgresql.org) with
  [asyncpg](https://github.com/MagicStack/asyncpg), and [Caddy](https://caddyserver.com)
  for automatic HTTPS.
- [Apache ECharts](https://echarts.apache.org), [highlight.js](https://highlightjs.org)
  and [Font Awesome](https://fontawesome.com) in the interface.
- [Electron](https://www.electronjs.org) and
  [electron-builder](https://www.electron.build) for the desktop app.
- [uv](https://docs.astral.sh/uv/), [Ruff](https://docs.astral.sh/ruff/) and
  [pytest](https://pytest.org) for development.

Know a tool that would make investigations better? Do not hesitate to
[create an issue](https://github.com/indestiny0xff/HuntingBadGuys/issues) and
suggest it.

## Disclaimer

This software is intended for defensive security research, threat intelligence
and incident response on systems and infrastructure you are authorised to
investigate. It actively contacts the targets you submit (DNS, HTTP requests,
file downloads, port and service probes). You are solely responsible for how
you use it and for complying with the laws and agreements that apply to you.
The authors and contributors accept no liability for any misuse, damage or
legal consequences arising from the use of this project. It is provided "as
is", without warranty of any kind (see the license).

## License

[MIT](LICENSE)
