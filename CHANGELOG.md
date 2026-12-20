# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). This file is also shown in the
admin console under the Changelog tab.

## [Unreleased]

## [1.5.3] - 2026-12-20

### Added

- Live browsing catches what a page copies to the clipboard. On a fake
  check that asks the visitor to paste a command (ClickFix), click its box
  in the picture: the command shows in a Clipboard panel of the viewer with
  the moment, the page it came from and a Copy button. `writeText`, `write`,
  `execCommand('copy')` and copy events are covered. The remote browser's
  real clipboard is never written; a session keeps 20 captures of 20,000
  characters at most.
- The captures of the last session are kept on the result
  (`browse.clipboard`), shown in its Screenshot section and searchable:
  `browse.clipboard.text contains "powershell"`.
- Live browsing: Set as screenshot makes what is on screen the screenshot of
  the result, in place of the one taken by the scan (two clicks; the server
  takes the picture, and the result says where it comes from).
- API: `GET /browse/{session}/clipboard`, `POST /browse/{session}/screenshot`.

### Fixed

- Live browsing had no way back to the app once a session had ended: the
  viewer has an App button, and a Back to the app button on the end screen.

## [1.5.2] - 2026-12-20

### Changed

- Public scan and Public files are one page, **Public** (`/public`), with a
  Scans / Files switch above the search bar. `/public/files` leads to the
  Files view.
- Team scan is now **Internal** (`/internal`; `/intel` leads there), with the
  same Scans / Files switch. Its Files view lists the files of your scans and
  imports and of the cases of your teams, private ones included, with a
  Private or Public tag on each file, a Visibility filter, the `visibility`
  query field and a link to open an import in the Files page.
- Internal pages are no longer served without a session: their addresses
  lead to the login page, then back.
- The menus have two feed entries, Internal and Public, on every page; the
  desktop app knows the new addresses.
- The Internal scans list and its counter no longer include imported files,
  which are in the Files view.

### Added

- API: `GET /feed/files/list`, `GET /feed/files/entry` and
  `POST /feed/files/query` (a read-only key may use them).

## [1.5.1] - 2026-12-20

### Added

- Files page: an AI button next to the case of an import runs the reverse
  agent on every analysed file of that case, one after the other, with a
  confirmation, a progress line and Stop. Files already analysed are skipped;
  `HUNTER_LLM_BATCH_MAX_FILES` (20) caps a batch, and three errors in a row
  stop it. Also `POST /llm/batches` in the API.
- A run on a case or its report is given the opening lines of the earlier
  file answers of that case, marked as a previous model reading to verify and
  kept outside the evidence.

### Changed

- The bar above an open import: the case selector is one labelled box.

## [1.5.0] - 2026-12-20

### Added

- Public files page (`/public/files`), next to the public scan feed: every
  file analysed on a public scan and every shared import, with the look of
  the scan feed, filters made for files, the query language over every field
  of a file, and a page of its own for each file with everything expanded.
- Sharing an import: a "Share on Public files" box at import and a Private /
  Public switch on each import, plus the lock on the card of the open file, as on a
  scan. Imports stay private unless shared.
- Installers and archives: an Unpack view takes apart NSIS, Inno Setup and MSI
  installers, CAB, self-extracting programs, 7z, zip and tar with 7-Zip,
  innoextract and msiextract, following Universal Extractor 2. The files
  inside are listed with their hash and the ones worth it are analysed as
  files of the result. The package is read, never run. The reverse agent can
  start it too (`extract`). 7z files can now be imported.
- Query language: `>`, `>=`, `<`, `<=` on numbers, `true` / `false`, real
  lists after `in`, and the file fields (`efa.go.module`,
  `efa.office.auto_exec.keyword`, `efa.installer.files.name`...) in the
  reference of every page.
- More tags on files: Macros, Auto-run macro, External link, Embedded object,
  Deobfuscated, Decompiled, AI cleaned source, High entropy, Still packed,
  Installer, Archive, Unpacked.
- An App button in the header of the Files page.
- Docs and README: new pictures of the App, Files, Team scan and Public files
  pages with the new header.
- API: file import, the import list, sharing and deleting an import are now
  under `/api/v1` with an API key, next to the file tools, unpacking and the
  public files feed; the API reference and the docs describe them.

### Changed

- "Public" is now "Public scan" in every menu, with "Public files" beside it.
- The header is reordered: Files (or App, on the Files page) first, then
  Team scan, Public scan, Public files and Blog; the case tools; Guide and
  Docs; then the account with Teams, API, Admin and Logout, and the theme.
- "Intel" is now "Team scan" in every menu, page and document. Its address
  (`/intel`) and the `/feed/*` API paths are unchanged.
- The page of one public scan uses the width of a desktop screen and no longer
  shows the yellow notice.

### Fixed

- A file imported into a public scan was readable on that scan's public page.
  It now stays hidden until its import is shared.

## [1.4.3] - 2026-12-20

### Added

- The reverse agent can start a file tool itself during a run a person
  started on a file: GoReSym, JADX, the .NET and Python decompilers, the
  document analysis and the JavaScript deobfuscator. It does so when the
  evidence says that result is missing, the result is kept with the file as
  with the button, and the run's steps show it. It is limited to four tools a
  run, to people who may analyse the result themselves (`scan.run`), and to
  the same static tools as the buttons: nothing is executed. The buttons are
  unchanged.

## [1.4.2] - 2026-12-20

### Added

- AI cleaned source: when the reverse agent rebuilds code for a file (main
  routine, decoder, deobfuscated script or macro), the code blocks of its
  answer are saved under that file in a new section of the file view, apart
  from the report, which stays in the Assistant. The last five runs are kept,
  the section says it is the model's reading and not decompiler output, and
  the case report carries the latest one.

### Changed

- File types are named far more often: about a hundred more signatures
  (archives, disk images, documents, databases, keys, fonts, media, captures,
  Android DEX, WebAssembly, installers), text files named by what they are
  (JavaScript, PowerShell, VBA, HTML, JSON, batch, e-mail, registry script),
  Office, Java and Android containers named by their kind, and an extension
  fallback. Text is no longer shown as "Unknown (0x...)"; only binary data
  nothing recognises keeps that label. The label is no longer cut at 18
  characters in the file list.

- A UPX-packed executable is restored when it is imported or analysed, before
  anything else reads it, so strings, hex, Detect-It-Easy and the Go, .NET and
  Python sections work on the real program (they used to see the packed
  bytes, and only the disassembly and the agent unpacked). The file view says
  so, with the hash of the packed and of the restored file; the packed
  original is kept and can be downloaded. A file with UPX marks that cannot be
  restored is flagged as still packed. Nothing is run.

## [1.4.1] - 2026-12-20

### Added

- Go programs: a `GO` section on Windows, Linux and macOS executables written
  in Go recovers, with GoReSym (Mandiant FLARE), the Go version, the module,
  the dependencies with their versions, the build settings (commit, flags),
  the packages, the functions with their addresses, the source file paths, the
  types and interfaces, and the embedded strings, also from a stripped file.
  The program's own code is separated from its dependencies and from the
  standard library, and replaced names (garble) are pointed out. The file is
  parsed, never run. `HUNTER_GO_ENABLED`, `HUNTER_GO_TIMEOUT`.
- The reverse agent gets the Go summary and a `search_go_symbols` tool.
- Case report: a Go section for analysed Go programs.
- Docs: a "Go programs" recipe, and the Office recipe lists every supported
  format (Word, Excel, PowerPoint, RTF, VBA and VBS text, and others).

### Changed

- Hall of fame: GoReSym, isolated-vm and pyzipper; JADX is credited for Java
  files as well as Android apps.

## [1.4.0] - 2026-12-20

### Added

- Files page (`Files` button before API, `/files`): a workspace to import a
  sample and analyse it statically without scanning anything. The import
  form, the analysis (same file view, tools and reverse agent as a file found
  on a site), the assistant and the list of earlier imports are all on that
  page. A password-protected zip is opened with the given password
  (`infected` by default) and each file inside is analysed. Imports are
  private, never executed and never reach the public feed.
- An import can be linked to a project: given a domain that was scanned, its
  files join that domain's File Analysis (marked IMPORTED, kept on rescan);
  otherwise it becomes a FILE result of the chosen case, which can be created
  in a folder on the spot, and shows in the case graph.
- Office and RTF documents get a `DOC` section (oletools): risk indicators,
  VBA and Excel 4 macro sources, auto-run triggers, suspicious keywords,
  decoded strings, remote templates, DDE links and embedded objects, which
  become files of their own. Parsed in a restricted process; no macro runs.
  Settings `HUNTER_OFFICE_*`.
- JavaScript deobfuscation: scripts and pages with inline scripts get a `JS`
  section (webcrack, js-beautify and constant folding) that shows the cleaned
  source, the modules of a bundle and the addresses the obfuscation was
  hiding. The script is never run as a program; string decoders may be
  evaluated in an isolated V8 instance without file, network or process
  access (`HUNTER_JSDEOBF_SANDBOX`, on by default). Settings
  `HUNTER_JSDEOBF_*`.
- Case report: imports filed in the case are included, and every analysed file
  shows what the document, JavaScript, Python, .NET and Java tools found, with
  the recovered sources folded.
- Detect-It-Easy runs on its own when a file is opened, for every kind of
  file, instead of behind a button.
- An import can be moved to a case from the Files page after it was imported,
  and can never be made public.
- Desktop app: the Files page keeps its own navigation, so the window adds no
  second "Back to the app" button there.
- The reverse agent reads macros and deobfuscated scripts
  (`get_office_macro`, `get_deobfuscated_js`).
- Java decompilation for more than APK: JAR, WAR, EAR, AAR, DEX and class
  files get a `JADX` section and are decompiled on request.
- Python reversing: a program packed with PyInstaller (or a `.pyc` file) gets
  a `PY` section that unpacks it with pyinstxtractor-ng and decompiles the
  entry scripts and the program's own modules with uncompyle6 or pycdc. Each
  module is marked source, partial or bytecode only; bundled libraries are
  listed and decompiled on request; PyArmor is detected and named. The
  reverse agent reads the recovered Python. Nothing is executed, and the
  unpacker cannot write outside its working folder. Settings `HUNTER_PYINST_*`.
- .NET reversing: a .NET program found by file analysis gets a `.NET` section
  that detects the obfuscator, cleans the file with de4dot or .NET Reactor
  Slayer and decompiles it to C# with ILSpy, with the assembly name,
  references and resources. The reverse agent reads the decompiled C#. The
  file is never executed: cleaning is static only, so some strings can stay
  encrypted. Settings `HUNTER_DOTNET_*`.
- Live browsing: a Browse button on every result card and in the Screenshot
  section opens the site in the server's sandboxed browser and shows it in a
  viewer window. You click, scroll and type on pictures of the page, so
  nothing from the site runs on your computer. Sessions are limited (two on
  the instance, one per person, five minutes), downloads are blocked, the
  page cannot reach private addresses, and the result keeps the pages visited
  and the hosts contacted. Needs the scan permission; settings
  `HUNTER_BROWSE_*`.

## [1.3.7] - 2026-12-18

### Changed

- Public feed and Intel: clicking a result expands it in the list again
  instead of taking the whole page. The result's own page still opens from
  the link on its name.

## [1.3.6] - 2026-12-18

### Added

- Public feed and Intel: more one-click feature filters (root files found,
  files analysed, network capture, open ports, Telegram, Discord, onion links,
  emails, crypto wallets, API keys). They combine with each other and with the
  advanced query.

- Documentation: a how-to page at `/docs`, opened with the Docs button next to
  Guide. One recipe per task (scanning, extraction, file analysis, queries,
  feeds, cases, graph, report, alerts, teams, API, assistant, administration,
  desktop app) with screenshots, a searchable outline and the app's light or
  dark mode.
- Case graph: the host probe is now part of it. Each open port is a node
  with its service, product, version and CPE; the software is its own node
  shared by every host that runs it, so hosts with the same stack are linked.
  Hostnames and the detected operating system are added too.
- Case graph: more findings from the other sections (Discord, onion, WhatsApp,
  Signal and Pastebin links, crypto wallets, and the outside hosts a page
  contacted during a network capture).
- Case graph: an All / Domains / IPs switch shows the whole case or only what
  the domain scans or the IP scans found.
- Public feed and Intel: on desktop an opened result takes the whole page
  (Close or Escape returns to the list).
- App: an NT button on each domain result, next to EFI and EFA, runs the
  network traffic capture for that result only.

### Changed

- The file analysis page that opens in its own tab (hex view, disassembly and
  r2ghidra pseudo-code) uses larger text, a viewer that fills the window, and
  follows the app's light or dark mode and accent colour instead of always
  being dark.
- App: the "Certificate transparency" scan option is named "CT" and sits next
  to WHOIS.

### Fixed

- A result filed in a case stays in that case when the same target is scanned
  again with no case selected (it used to leave the case).
- When another case is selected while a scan runs, a message says which case
  the results were filed in.
- Public feed and Intel in light mode: type and status badges, DNS values,
  section icons and secondary header names used pale dark-mode colours that
  washed out on white. They now use the same light-mode colours as the App
  page.

## [1.3.5] - 2026-12-16

### Changed

- README: a hall of fame listing the tools the platform relies on, with an
  invitation to suggest more through an issue.
- GitHub releases carry their section of this changelog as release notes.
- Public feed, Intel and Blog use the whole page on desktop screens (1100 px
  and wider). The feed and Intel show the filters in a side panel that stays
  open, with the results in one list across the rest of the page. The filter panel
  is redesigned (active filter count, Reset, Today / 7 days / 30 days / All
  time shortcuts for the scan date); the blog
  lists posts in columns and a post shows its outline beside the text. Phones
  and tablets keep the single-column layout.

## [1.3.4] - 2026-12-15

### Changed

- Host probe (IP scans) reworked for speed. Open ports are now found by a
  built-in scanner that keeps hundreds of connections in flight, and nmap is
  then run only on the ports that answered, to identify the services. Before,
  nmap did both through `torsocks`, which made it try ports one at a time: a
  firewalled host ran into the time limit (5 minutes, 25 for all ports) and
  returned nothing.
- The probe shows its progress while it runs (ports checked, open so far),
  and its result says how many ports were checked, how long it took and what
  limits it. When the time limit is reached the ports checked so far are
  reported (the most common are tried first) instead of an empty result.

## [1.3.3] - 2026-12-15

### Added

- Reverse file agent, reworked to work like a senior reverse engineer:
  - The disassembler ranks every function by relevance (entry points, calls to
    network, process, crypto, persistence and anti-analysis APIs, use of
    configuration-like strings, decoder-shaped routines) and decompiles the
    best 40 with r2ghidra, instead of the first 30 radare2 listed.
  - A function index of up to 4000 functions is kept, each with what it calls
    and which strings it uses. `list_functions` can search it by API or string
    (`references`), and `get_function` returns callers and callees and
    decompiles any indexed function on request (up to 40 per run).
  - Deobfuscation tools, all read-only and without executing anything:
    `find_hidden_strings` (one-byte XOR strings with key and offset, Base64
    data, stack strings, XOR-loop functions), `read_bytes` (by virtual address
    or file offset) and `decode_bytes` (xor, add, sub, rol, ror, not, rc4,
    base64, base32, hex, zlib, gzip, utf16, chained).
  - UPX-packed binaries are restored with `upx -d` before disassembly, so the
    agent and the disassembly view work on the real program. The image now
    ships `upx`.
  - Standard ciphers in `decode_bytes`: AES (ECB, CBC, CTR),
    ChaCha20, Salsa20, TEA, XTEA, Base64 with a custom alphabet, and `expr`, a
    per-byte formula to replay a custom arithmetic decoding loop.
  - `find_hidden_strings` also recovers repeating XOR keys of up to 32 bytes
    and reports the cryptographic algorithms present (AES tables, ChaCha20 or
    Salsa20 constant, TEA delta, hash and CRC constants, custom Base64
    alphabets) with the functions that use them.
  - The profile now directs the agent to triage, find the main logic, recover
    hidden configuration and name the functions it understood. It may use up
    to 40 tool rounds (`max_steps` in an agent profile raises
    `HUNTER_LLM_MAX_STEPS` for that agent).
- `HUNTER_DISASM_TIMEOUT` (180 seconds by default): time radare2 may spend on
  one binary.

### Fixed

- Disassembly view: instruction addresses showed as 0x00000000 with the
  bundled radare2 version.
- A decompilation pass that runs out of time keeps the functions it finished
  instead of failing the whole disassembly.

## [1.3.2] - 2026-12-15

### Added

- `HUNTER_MAX_BINARY_MB` (100 by default): the largest executable or app
  package (PE, ELF, Mach-O, APK, IPA) downloaded for file analysis and
  reversing. It shows in the desktop app's Advanced settings under "Scanning
  and limits". Executables are now downloaded whole up to that size instead
  of being cut at 1 MB, so radare2 and Detect-It-Easy work on the complete
  file; the hex dump shows the first 2 MB and the whole binary is kept under
  `<data_dir>/binaries` until its result is deleted. APK and IPA follow the
  same setting (they had a fixed 50 MB limit).

### Changed

- The logo is white on black: favicon and desktop app icons (it was purple).
- Downloads for file analysis are streamed and stop at the limit, so a huge
  file is no longer read into memory before being cut.

### Fixed

- The "filter" button next to a hash in Crawled Files searched the root-file
  fields and never matched. With a case open, the "filter" buttons in Root
  Files and Crawled Files only searched that case, so they showed the same
  result again; they now search every result you can see, as intended, and
  say how many matched.

## [1.3.1] - 2026-12-14

### Added

- Uninstall scripts attached to each release, one per system (Windows, Linux,
  macOS). They ask before each step, then remove the server the desktop app
  installed with its data, the app, and its settings folder, with a preview
  mode (`HBG_DRY_RUN=1`) that changes nothing.

### Changed

- The interface opens in light mode with the black theme by default (it was
  dark mode with the purple theme). A browser that already chose a mode or a
  theme keeps it, and an existing `.env` with `HUNTER_THEME` set keeps that
  theme. The desktop launcher uses the same white and black look.
- Desktop app: nothing opens a new window any more. Public, Intel, Blog,
  Admin, the API reference and every other page of the server load in the
  same window. Pages without a link back show a "Back to the app" button, and
  Alt+Left / Alt+Right and the mouse back and forward buttons move between
  the pages visited. Only the viewers the app builds on the fly (report
  preview, file content) still get a window, since they have no address to
  load.
- Light mode is plain white: boxes inside cards, badges, selected items and
  checked options are white with an outline instead of grey fills. With the
  black theme, text on black buttons is plain white.
- Graphs in light mode: the relationship graph and the case graph use deeper
  colours with dark labels on a white background, and the dashboard charts
  use light-mode axes and tooltips.
- Repository links point to the renamed repository.

## [1.3.0] - 2026-12-14

### Added

- Desktop app (`desktop/`, Electron) with installers for Windows (.exe), Linux
  (.deb) and macOS (.dmg), attached to each release. At first start it offers
  to run a server on the computer or to connect to an existing one.
  - Server mode drives Docker: it detects a missing, stopped or inaccessible
    Docker and says what to do, generates every secret, picks a free port,
    downloads the published image and starts the stack. Three access levels:
    this computer only, the local network, or the internet with a domain name
    and automatic HTTPS. A dashboard starts, stops, updates and backs up the
    server, shows its logs and removes it after a typed confirmation.
  - Client mode saves servers by address and checks that one answers before
    opening it.
  - The platform opens in a window with no desktop access of its own, confined
    to its server; other links open in the system browser.
  - Advanced settings, at install and from the dashboard: outbound proxy,
    single sign-on, email, AI assistant, limits, resources and extra
    `HUNTER_*` variables, each with its explanation. Values are checked, the
    settings the app manages (access, ports, secrets, image) cannot be
    overridden, and saving restarts the server.
  - Windows installer: install location, per-user or all users, licence, and a
    page offering a desktop shortcut, a Start menu entry and a `huntingbadguys`
    command on PATH (a `bin` folder with a launcher, not the program folder).
    Choices are remembered across updates and undone by the uninstaller.
  - Linux package: applications-menu entry with icons at the standard sizes, a
    `huntingbadguys` command, and an in-app offer to add a desktop shortcut.
  - A server installed with a domain name is considered ready when its
    containers are healthy; if the public address does not answer from the
    machine itself, the app says so and explains what to check instead of
    reporting a failed install.
  - The launcher uses a plain white theme.
- The server image is published to GitHub Container Registry
  (`ghcr.io/indestiny0xff/huntingbadguys`) by a release workflow that also
  builds the installers.
- `APP_IMAGE` and `BIND_ADDR` in `.env`: run a published image instead of a
  local build, and choose the address the proxy listens on.

### Changed

- Sign-in page and the in-app sign-in: the form sits in a card on the left,
  with the hook mark oversized and tilted in the background.

## [1.2.0] - 2026-12-14

Upgrade notes: reports now follow their case instead of being readable by
every account, and the Intel feed becomes the team feed once a team exists
(see Changed). The first start converts existing results to the new storage
layout; it runs once and needs no action.

### Added

- Results stay small in memory. The analysis of the files found on a target
  (hex dumps, strings, content, disassembly, decompiled sources) moved to a
  `result_blobs` table; a result keeps a summary of each file and the full
  analysis is read when a file is opened, disassembled, exported in a report
  or given to an agent. Memory and startup time no longer grow with the size
  of the analysed files. Existing results are converted once at startup, one
  at a time. Measured on 300 results carrying 687 MB of file analysis: 617 kB
  left in the result documents, under 95 MB of memory during the conversion,
  and the same idle memory as an empty instance.
- `GET /results/{id}/efa-entry?path=` returns the full analysis of one file;
  `POST /query` accepts `full: true` (with a case or an id list) to get
  results with their files in full.

- Assistant: the model is picked from a list fetched live from the provider.
  Entering a key (or having one stored) loads the models that key can use, for
  Anthropic, OpenAI and OpenAI-compatible servers; `POST /llm/models` exposes
  the lookup. A model name can still be typed by hand.
- Assistant: follow-up questions. "Ask a follow-up" under an answer starts a
  run that receives the earlier answer with the same evidence
  (`follow_up_of` on `POST /llm/runs`).
- Assistant: the graph agent is offered directly on a case, not only from
  inside the graph view; answers show how long the run took; Ctrl+Enter runs
  the agent or sends the follow-up.
- README: highlights and a screenshot of the assistant.
- Teams and roles. An administrator creates teams, adds accounts to them and
  gives each member a role; a case created in a team is shared with its
  members. Eleven permissions (view, export, edit cases, edit reports, review,
  publish, alerts, scan, host probes, agent runs, manage the team), three
  built-in roles (Viewer, Analyst, Lead) and custom roles. Every account also
  has a personal role for its own cases. Enforced on every route by
  `app/iam.py`; the app hides what the caller's role does not allow.
- Admin console, Access tab: accounts with their personal role and teams, team
  membership, a role and permission matrix, and the activity log.
- Team workspace (Coworking): the cases of the caller's teams with their
  report, review and lock state, and direct access to the case, its report and
  its activity. A team lead can manage members from the app (Teams).
- Report review. The author picks reviewers; each approves or requests changes
  with a comment; the report can be published once all have approved. Editing
  the report dismisses the approvals. `HUNTER_REVIEW_REQUIRED=true` makes a
  review mandatory for every publication.
- Edit lock: one person changes a case at a time. Others see who holds it and
  get a read-only editor until it is free; whoever manages the team can take a
  lock left behind.
- Activity log (`audit_log`): case and report changes, scans filed in a case,
  reviews, publications, agent runs, team and role changes, per case and
  instance-wide.
- Read-only API keys: a key created with the read scope can view and export
  but never scan, edit or delete.
- Assistant providers: OpenRouter, DeepSeek and Kimi (Moonshot AI) as presets
  any account can use with its own key. Models that cannot call tools are left
  out of the OpenRouter list, and a model that turns out not to support tools
  answers from the evidence digest instead of failing.

### Changed

- Intel is the team feed: an account sees its own scans and those filed in the
  cases of its teams, private ones included; administrators see everything.
  Public is unchanged: every non-private scan. An instance without any team
  keeps the previous behaviour (every non-private scan in everyone's Intel).
- Reports follow their case by default: only the creator and the members of
  the case's team can open, edit, export or publish it. Set
  `HUNTER_IAM_SHARED_REPORTS=true` to keep reports readable by every account.
- Light mode is plain white with neutral greys instead of beige; the accent
  theme applies as in dark mode (the black theme uses a near-black accent on
  white).
- The report banner and the downloadable HTML report take the accent theme in
  use instead of a fixed purple.
- Case results, the graph, exports and agent runs cover every result filed in
  a case the caller may view, whoever scanned it.
- Result listings and queries return a summary of each analysed file instead
  of its full content; the app loads a file when it is opened.

### Fixed

- Admin console: the Administrator checkbox of the create-account form was
  drawn as a stretched field; the Changelog tab is now the last one.
- Assistant: thinking models of DeepSeek and Kimi failed on the second step of
  a tool loop because their `reasoning_content` was not sent back.

### Security

- Case export and the report endpoints no longer answer for any signed-in
  account: they need access to the case.

## [1.1.0] - 2026-12-12

### Added

- AI assistant. Agents read the evidence the platform already collected and
  reason over it with the profile of a senior threat intelligence analyst:
  investigate a whole case (clues ranked, hypotheses, next pivots), triage one
  result, reverse engineer a file from its strings and decompiled code, read
  the relationship graph, draft the publication, write detections (YARA, Sigma,
  Suricata, hunting queries) or explain whatever is selected. Started from the
  Assistant button or the AI button on a case, a result card, an analysed file,
  the graph, a graph node and the publication editor.
- Bring your own model: Anthropic Claude, OpenAI or any OpenAI-compatible
  server (Ollama, vLLM, LM Studio, OpenRouter, Mistral). One team key set by an
  administrator (admin console, Assistant tab, or `HUNTER_LLM_*`), and an
  optional personal key per account. Keys are encrypted at rest and never
  returned by the API.
- Agent profiles are markdown files (`app/llm/agents/*.md`) with a shared
  analyst profile in `AGENTS.md`. Operators add or override profiles by
  dropping files in `<data dir>/agents/`.
- Every run is stored (`llm_runs` table): question, tool steps, answer, model
  and token counts. Saved runs can be reopened, added to the publication,
  downloaded or deleted, so an analysis is never paid for twice.
- Evidence digests built with plain program logic: results are reduced to a
  bounded summary, overlaps between the results of a case (shared IPs, name
  servers, certificates, file hashes, header and screenshot hashes, extracted
  indicators) are computed before the model sees anything, and agents fetch
  detail on demand through read-only tools (result sections, the query
  language, file analysis, function decompilation, string search).
- API: `/api/v1/llm/runs` starts and reads agent runs with an API key, next to
  `/llm/status`, `/llm/agents` and `/llm/settings`.
- First-run guide: a tour of the app on the first sign-in of an empty account,
  and a Guide button with a setup checklist computed from the real state
  (admin password replaced, provider connected, first case, first scan, first
  agent run, API key).

- Outbound proxy support: `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` in `.env`
  are passed to the image build and to the `app` and `caddy` containers for
  hosts that reach the internet through a corporate proxy.
- Case report (RPT and blog): a "Network Traffic (NT)" section per target with
  the live capture (fetch, XHR, other requests, WebSockets) and the static
  per-file extraction (calls, forms, API bases, GraphQL endpoints, beacons).

### Changed

- Case actions in the sidebar moved to their own row so case names stay readable.
- `/static/<name>.js|css` serves first-party assets; the assistant and the
  guide live in `static/assistant.js` and `static/assistant.css`.
- The relationship graph builder is a reusable function (`build_case_graph`).

### Fixed

- Blog publishing failed with "Invalid string length" on cases with analysed
  files: the report embedded every byte of every hex dump as HTML spans, which
  produced reports of several hundred MB. The hex view now previews the first
  8 KB per file (interactive spans only for dumps up to 1 KB); the full bytes
  are embedded compactly with "Show all rows", "Download hex dump" and
  "Download raw bytes" buttons. The publish dialog reports a clear error when
  the payload exceeds the 16 MB proxy limit.
- CI format check: ruff 0.17 formats Python code blocks in Markdown, so the two
  `httpx.Client` examples in the README are now written the way it expects.

### Security

- Scanned content is attacker-controlled, so agents receive it as marked,
  untrusted evidence, have read-only tools limited to the results of the run's
  owner, and their output is rendered as sanitised markdown without images.
- Only administrators can configure a custom model endpoint.

## [1.0.0] - 2026-10-17

First public release.

### Added

- One-command deployment: `docker compose up -d` starts Caddy (automatic HTTPS),
  the application and PostgreSQL. Every setting is an environment variable
  documented in `.env.example`.
- Single sign-on through OpenID Connect (Google, Microsoft Entra ID, Okta,
  Keycloak, Authentik, Zitadel), with PKCE, nonce and ID-token validation,
  optional domain allow-list and SSO-only mode.
- Branding: `HUNTER_APP_NAME` renames the product on every page, email and
  report; `HUNTER_THEME` selects the purple, red, green, blue or black palette.
- Bootstrap admin account created from `HUNTER_ADMIN_USER` /
  `HUNTER_ADMIN_PASSWORD` on first start; with an empty password a random one
  is generated, printed once in the log and kept on the data volume until it is
  changed through the admin console (`POST /auth/password`).
- Case indicator export (`/cases/{id}/export`) as JSON, CSV, STIX 2.1 bundle
  or MISP event for OpenCTI, MISP and SIEM integrations.
- Per-user API keys (created in the app, shown once, stored hashed, revocable)
  accepted as `Authorization: Bearer` or `X-API-Key`; versioned `/api/v1`
  surface with an OpenAPI reference at `/api/docs` for signed-in users.
- Admin console: account management (create accounts, rename, set passwords,
  grant or revoke the admin role, delete), Changelog and System tabs, version badge.
- `scripts/update_deps.py` bumps Python packages and the pinned tool versions
  (Playwright, radare2, JADX, Detect-It-Easy, Temurin) in one go.
- `scripts/vps_setup.sh` prepares an Ubuntu or Debian VPS (Docker, firewall,
  fail2ban); `scripts/backup.sh` and `scripts/restore.sh` for the database.
- Host probes record why a port is reported (nmap `--reason`) and the UI shows it.
- Continuous integration (lint, format check, tests, Docker build), pre-commit
  hooks with secret scanning, `uv.lock` for reproducible installs.

### Changed

- The application module was split into focused routers (`app/routes/*`) with
  shared state, browser management and security helpers in their own modules.
- Dependency management moved from `requirements.txt` to `pyproject.toml` with
  `uv`; linting and formatting use `ruff`.
- The container runs as a non-root user with all capabilities dropped; the
  database network is internal; only the proxy publishes ports.
- Session tokens are issued with PyJWT and carry `iat` and `jti` claims.
- The public results API caps full-document pages at 500 items (the compact card
  projection is still available in bulk).
- Email templates, sitemap, canonical URLs and robots.txt use the configured
  public URL and application name instead of a hard-coded domain.

### Security

- Server-side request forgery: every outbound fetch now resolves the host first
  and refuses private, loopback and link-local addresses, including redirect
  hops, re-fetched files and screenshot targets.
- Host probe targets must be valid IP addresses (no argument injection into the
  scanner command line).
- Login lockout is keyed by username and client IP with exponential back-off,
  so an attacker cannot lock other users out.
- Cross-site writes are rejected when the Origin or Referer header does not
  match the site; the session cookie stays `SameSite=Lax`, `HttpOnly` and
  `Secure` in production.
- Forwarded headers are only trusted from the configured proxy networks; the
  rate limiter no longer reads `X-Forwarded-For` itself.
- Regex queries are length-capped and nested quantifiers are rejected (ReDoS).
- Zip entries from APK and IPA files are size-limited before inflation.
- Blog links may only point to http(s), mailto or relative targets.
- Access-request emails HTML-escape user input; pending requests are capped.
- Startup no longer logs the invite code or SMTP settings.
- Unvalidated `dict` request bodies were replaced by typed models.
- Removed the account-restore-on-register behaviour that allowed anyone with
  the invite code to take over a deleted user's data.

### Removed

- Next.js remnants, Supabase schema, Railway/Render configuration, the legacy
  `saved` page, the demo page and mock backend, the unused FlareSolverr stub
  and host-specific deployment scripts.

[Unreleased]: https://github.com/indestiny0xff/HuntingBadGuys/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/indestiny0xff/HuntingBadGuys/releases/tag/v1.0.0
