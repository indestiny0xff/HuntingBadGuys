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
  network tools, and never a tool that writes what they choose; evidence is
  untrusted and must stay marked as such. The one tool that starts work,
  `run_file_tool`, only runs the fixed static tools of the file view through
  `extraction.run_file_tool` (the same function as the buttons), and the
  runner hands it over only for a run on one file whose results the person
  may analyse (`scan.run`).
- `static/access.js` adapts the app to the caller's permissions (hidden
  buttons, team picker, review panel, editor lock, activity); styles live in
  `static/assistant.css`. The server check is always the source of truth.
- `app/services/browse_svc.py` + `app/routes/browse.py` + `static/browse.html`
  are live browsing: one isolated browser context per session, the viewer
  polls `/browse/<id>/frame` for JPEG pictures and posts input events. Every
  request of the page goes through `is_safe_host`; never add an event that
  lets the viewer send a free URL, a file or script to the page. The one
  script the server adds is `_CLIP_HOOK`: it records the text a page tries
  to copy (ClickFix) through the `__hbgClip` binding and never calls the
  real clipboard, which the shared browser would leak between sessions.
  Captures are page content: capped in `_on_clip`, shown with
  `textContent` / `esc`, kept under `browse.clipboard` on the result.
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
- `app/services/dotnet_svc.py` is .NET reversing: de4dot detects and cleans,
  .NET Reactor Slayer cleans .NET Reactor, ILSpy decompiles to C#. The sample
  is never executed: de4dot only gets `--default-strtyp static`, and the
  Dockerfile builds Reactor Slayer with the line that loads the sample into
  its runtime replaced (the build fails if that line moves). Keep both when
  changing a pin; `tests/test_dotnet.py` checks them.
- `app/routes/files.py` is file import; the Files page is `static/index.html`
  served at `/files` in its `files-mode` layout (`filesInit`, the
  `#files-panel` sidebar), so the file view and the Assistant are the app's
  own. An upload is stored as `efa` entries built by `efa_svc.analyse_bytes`,
  each with `uploaded`, `import_id`, `imported_at`, `import_name`: inside the
  scanned domain's result when the import names one (paths under
  `/imported/`, kept on rescan), else in a private result of kind `file`.
  Code that walks results by `kind` must expect `file` (no site, no DNS).
  Uploads are never executed; zips are opened in memory with pyzipper. An
  upload is private unless shared (`shared` on its entries, set by
  `/files/{id}/share` or the `public` form field; a `file` result is then
  not private). Anything anonymous must go through `public._entry_public` /
  `_public_copy`: an unshared upload inside a public scan stays hidden.
- `app/services/office_svc.py` runs `office_worker.py` (oletools) in its own
  process with a bare environment and limits; the worker imports nothing from
  the app. Embedded objects come back as new `efa` entries (`embedded_in`).
- `app/services/jsdeobf_svc.py` is JavaScript deobfuscation: js-beautify
  unpackers, webcrack through `docker/jsdeobf.mjs`, constant folding. The
  sample is never run as a program. The only evaluation allowed is webcrack's
  string decoder inside an isolated-vm isolate created empty (nothing of the
  host passed in), and only when `HUNTER_JSDEOBF_SANDBOX` is on; Node runs
  with `--permission`. Keep both properties; `tests/test_office_js.py`
  checks them.
- `app/services/pyinst_svc.py` is Python reversing: pyinstxtractor-ng unpacks
  a PyInstaller program, then uncompyle6 (Python 3.8 and older), pycdc, or the
  pycdas bytecode listing gives each module, marked source / partial /
  bytecode. The tools are GPL programs in their own environments under
  `/opt/pytools`: start them, never import them. The unpacker writes files
  named by the sample, so it always runs through `docker/pyjail.py` (writes
  outside the working folder are refused).
- `efa_svc.analyse_bytes` restores a UPX-packed executable (`upx -d`, never
  run) before analysing it: the entry describes the restored program, carries
  `unpacked` (packer, sizes, both hashes), and the packed original is stored
  beside it (`blobs.get_packed`). Tools must read `blobs.get_raw`, never
  re-download the URL, or they would get the packed file again.
- AI on all files of a case (`runner.start_batch`, `/llm/batches`, the AI
  button next to Case on the Files page) is only a queue of ordinary file
  runs, one at a time, capped by `llm_batch_max_files`: keep it that way, it
  must never give a case run the file tools. `runner.file_verdicts` hands a
  case or report run the opening of earlier file answers in its own
  `<earlier_file_analysis>` block, without code and outside `<evidence>`:
  model output is never mixed into evidence.
- AI cleaned source: `runner._keep_cleaned_source` copies the fenced code
  blocks of the "Cleaned source" section of a file-scoped run into the entry's
  `ai_source` (run id, agent, model, blocks). It is the runner that stores it,
  after the run: agents still have no write tool. The interface always
  escapes it and labels it as model output; never feed it back as evidence.
- `app/services/go_svc.py` is Go reversing: GoReSym reads the symbols, build
  information, types and strings of a Go program (PE, ELF, Mach-O). It only
  parses: the sample is written read-only and GoReSym is the one program
  started. The long lists live under `go.go_symbols`, which `blobs.HEAVY`
  keeps out of results. The Dockerfile checks the download against
  `GORESYM_SHA256`; `tests/test_go.py` checks these.
- Public (`/public`) and Internal (`/internal`, the former Team scan page at
  `/intel`) are one page each with a Scans / Files switch (`?view=files`).
  The scans views are `static/public.html` and `static/intel.html`; the
  files view of both is `static/public_files.html`, which reads
  `location.pathname` (`INTERNAL`) to pick `/public/files/*` or
  `/feed/files/*`; one file is at `/public/files/view` or
  `/internal/files/view`. Internal pages are never served without a session
  (`pages.signed_in`, redirect to the login page). `app/routes/public.py`
  builds one document per file (`_file_doc`: the lean entry plus `name`,
  `source`, `target`, `domain`, `tags`, and on Internal `visibility`),
  queried with the same engine. Internal files go through
  `_feed_file_docs` / `_feed_entry_visible`: own files and team cases,
  private ones included; never widen that without `iam`. `static/filefields.js` is
  the single list of file fields for the query help of every page (plain on
  the files views, `efa.`-prefixed on the scan pages): add a new file field there.
  `files.file_tags` is the one place that decides the tags of a file.
- `app/services/unpack_svc.py` unpacks installers and archives with 7-Zip,
  innoextract and msiextract (the engines behind Universal Extractor 2, which
  is Windows-only and may start the installer: never add it or wine). The
  sample is written read-only and only those tools start; the output folder
  is watched (size, file count) and `harvest` reads back regular files inside
  it only, never a link. Members worth analysing become `efa` entries
  (`embedded_in`) through `extraction._add_children`; `tests/test_unpack.py`
  checks these.
- Tool pins (Playwright, radare2, JADX, Detect-It-Easy, Temurin, ILSpy,
  GoReSym, pyinstxtractor-ng, uncompyle6, webcrack) are Dockerfile
  `ARG`s updated by `scripts/update_deps.py`; keep the Playwright pin identical
  in `pyproject.toml`, `Dockerfile` and `.env.example`.
