# Hunting Bad Guys - notes for AI assistants

## What this is

A FastAPI threat intelligence platform that scans suspicious domains and IPs (DNS, WHOIS,
HTTP chain, certificates, root files, screenshots, GeoIP, BGP, IOC extraction,
static file analysis, disassembly, Tor-routed host probes) and stores results
per user with cases, reports, alerts, a public feed and a blog. Single
`docker compose up -d` deployment: Caddy + app + PostgreSQL.

## Layout

- `app/main.py` app factory + lifespan (hydrates stores from PostgreSQL,
  bootstraps the admin, launches the shared browser).
- `app/routes/` one router per area: pages, public (feeds), blog, analysis,
  store (results/folders/cases/reports), alerts, admin, extraction (EFI/EFA/NT),
  graph. Add new endpoints here, not in `main.py`.
- `app/state.py` in-memory per-user dicts; every write is mirrored through
  `app/db.py`. Tests import `_stores` etc. from `app.main` (re-exported).
- `app/security.py` SSRF guard (`is_safe_url`, `ssrf_request_hook`), log
  sanitiser, regex guard. Any new outbound HTTP must use the hook or check the
  URL first.
- `app/auth.py` local accounts + sessions (PyJWT HS256 cookie `_s`);
  `app/sso.py` OIDC code flow with PKCE.
- `app/routes/pages.py` serves `static/*.html` through `render_page`, which
  fills `{{APP_NAME}}`, `{{BRAND_A}}`, `{{BRAND_B}}`, `{{PUBLIC_URL}}`,
  `{{YEAR}}` and injects `/branding.css` (theme palette). Never hard-code the
  product name or domain in templates.
- `static/docs.html` is the how-to documentation served at `/docs` (Docs
  button next to Guide); its screenshots live in `static/docs/` and are served
  by `/docs/img/<name>`. When a feature changes what people click, update the
  matching recipe there.
- `app/iam.py` teams, roles and permissions: the only place that decides
  access. Routes call `iam.authorize_case` / `authorize_result` /
  `authorize_scope` / `require_personal` / `require_any`; never read
  `state._stores[current_user.id]` to find someone's data, go through
  `app/repo.py` (cross-owner lookups) and let `iam` authorise. New permission:
  add it to `iam.PERMISSIONS`, the built-in roles, the README table and
  `static/access.js`. `app/routes/iam.py` holds team/role management,
  `app/reviews.py` the report review, `app/locks.py` the one-editor lock,
  `app/audit.py` the activity log (call `audit.record` on every change a
  teammate would want to trace).
- `app/blobs.py` file-analysis storage. A result's `efa` list holds lean
  entries (`_lean: true`, no hex dump / strings / content / disassembly); the
  full entry lives in `result_blobs` and is read with `blobs.full_entry` /
  `blobs.get` / `blobs.hydrate`. Never put heavy data back into a result, and
  never assume `entry["hex_dump"]` is present on an entry taken from a result.
- `app/llm/` AI assistant. `base.py` provider-neutral types; `anthropic_client.py`
  (official SDK) and `openai_client.py` (OpenAI-compatible HTTP); `config.py`
  instance + per-user settings with encrypted keys; `agents.py` loads profiles
  from `agents/*.md` (`AGENTS.md` is the shared analyst profile, `<data_dir>/agents/`
  overrides); `context.py` builds bounded evidence digests and cross-result
  pivots; `tools.py` read-only tools scoped to the run's results; `runner.py`
  background runs stored in `state._user_llm_runs` and the `llm_runs` table.
  The reverser works from `services/disasm_svc.py` (functions ranked by
  relevance, an `index` with calls and strings, `analyse_function` for one
  function on request) and `services/deobf_svc.py` (pure byte transforms:
  never execute a sample to decode it).
  Routes are in `app/routes/llm.py` (also `/onboarding`). Agents never get
  write or network tools; evidence is untrusted and must stay marked as such.
- `static/access.js` adapts the app to the caller's permissions (hidden
  buttons, team picker, review panel, editor lock, activity); styles live in
  `static/assistant.css`. The server check is always the source of truth.
- `static/assistant.js` + `static/assistant.css` (served by `/static/<name>`)
  hold the Assistant drawer, the Guide checklist and the tour; `index.html`
  only carries the `HBGAI.*` entry-point buttons.
- `desktop/` Electron desktop app (plain JS, no framework). `src/main/` holds
  the logic: `envfile.js` and `policy.js` are pure and unit-tested
  (`npm test`), `docker.js` runs Docker with argument arrays only (never a
  shell), `server.js` manages the bundled compose stack from the user-data
  folder, `appwindow.js` is the locked-down window that shows a server.
  `src/preload/preload.js` exposes a fixed list of requests; add a request
  there and in `main.js` together. The installer bundles the repository's
  `docker-compose.yml`, `Caddyfile` and `.env.example`, so keep them working
  with only the variables `envfile.js` sets. `envfile.MANAGED` lists the
  variables the app owns; everything else in `.env.example` shows up in the
  launcher's Advanced settings with the comment above it as help text, so keep
  those comments meaningful. `build/installer.nsh` + `build/path.ps1` are the
  Windows installer page (shortcuts, PATH); `shortcut.js` is the Linux desktop
  shortcut. `desktop/package.json` version
  must equal `pyproject.toml` (CI checks it).
- `app/config.py` all settings; every new option needs a line in `.env.example`.

## Conventions

- Tooling: `uv` (lock file committed), `ruff` (lint + format), `pytest`
  (`asyncio_mode=auto`, no real network). Run `uv run ruff check . && uv run pytest -q`.
  Format with `uv run ruff format app tests` (formatting `.` also rewrites the
  code blocks in `README.md`).
- LLM tests never call a provider: use the scripted `FakeClient` in `tests/test_llm.py`.
- No emoji in user-facing text or docs. Plain ASCII punctuation in the README.
- Secrets only via `HUNTER_*` environment variables; nothing operator-specific
  in the repository. `scripts/` is gitignored except the allow-listed files.
- Version lives in `pyproject.toml`; update `CHANGELOG.md` with every change.
- Tool pins (Playwright, radare2, JADX, Detect-It-Easy, Temurin) are Dockerfile
  `ARG`s updated by `scripts/update_deps.py`; keep the Playwright pin identical
  in `pyproject.toml`, `Dockerfile` and `.env.example`.
