"""Application settings.

Every value can be set through an environment variable prefixed with ``HUNTER_``
(for example ``HUNTER_JWT_SECRET``) or through a ``.env`` file in the working
directory. See ``.env.example`` for the documented list.
"""

from __future__ import annotations

import secrets

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

THEMES = ("purple", "red", "green", "blue", "black")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HUNTER_", env_file=".env", extra="ignore")

    # ── Branding ───────────────────────────────────────────────────────────────
    app_name: str = "Hunting Bad Guys"
    theme: str = "black"
    # Public base URL (scheme + host), used for canonical links, sitemap and SSO
    # redirects. Example: https://hunt.example.com
    public_url: str = "http://localhost:8000"

    # ── Runtime ────────────────────────────────────────────────────────────────
    production: bool = False
    port: int = 8000
    data_dir: str = "/data"
    log_level: str = "INFO"

    # ── Authentication ─────────────────────────────────────────────────────────
    # Required in production. A random secret is generated in development so the
    # app starts without configuration, but sessions then reset on each restart.
    jwt_secret: str = Field(default_factory=lambda: secrets.token_hex(32))
    session_hours: int = 24
    # Marks the session cookie Secure. Defaults to the value of `production`.
    secure_cookie: bool | None = None
    # Invite code required for self-registration. Empty disables registration.
    invite_code: str = ""
    # Comma-separated usernames that get admin rights.
    admin_usernames: str = ""
    # Bootstrap admin, created at startup when it does not exist. With an empty
    # password a random one is generated, printed once in the log and saved to
    # <data_dir>/initial-admin-password.txt until it is changed.
    admin_user: str = "admin"
    admin_password: str = ""
    # Where "request access" emails are sent. Empty disables the request form.
    access_request_email: str = ""
    # Usernames hidden from the Team scan feed (for example a bulk ingest account).
    feed_exclude_usernames: str = ""

    # ── Single sign-on (OpenID Connect) ────────────────────────────────────────
    # Works with any OIDC provider: Google, Microsoft Entra ID, Okta, Keycloak,
    # Authentik, Zitadel. Leave the issuer empty to disable SSO.
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid email profile"
    oidc_button_label: str = "Sign in with SSO"
    # Comma-separated email domains allowed to sign in (empty allows every domain).
    oidc_allowed_domains: str = ""
    # Create a local account on first SSO login.
    oidc_auto_create: bool = True
    # When true, the password form is hidden and only SSO can be used.
    oidc_only: bool = False

    # ── Database (PostgreSQL) ──────────────────────────────────────────────────
    # Example: postgresql://hunter:secret@db:5432/hunter. Empty keeps results in
    # memory only (they are lost on restart).
    db_dsn: str = ""

    # ── Outbound email (SMTP) ──────────────────────────────────────────────────
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_starttls: bool = True

    # ── Scanning ───────────────────────────────────────────────────────────────
    timeout: int = 15
    screenshot_width: int = 1280
    screenshot_height: int = 800
    max_file_bytes: int = 1_048_576
    # Largest executable or app package (PE, ELF, Mach-O, APK, IPA) downloaded
    # for file analysis and disassembly, in megabytes.
    max_binary_mb: int = 100
    # Seconds radare2 may spend analysing one binary (disassembly view, reverser agent).
    disasm_timeout: int = 180
    # .NET files: deobfuscation (de4dot, .NET Reactor Slayer) and C# decompilation (ILSpy).
    dotnet_enabled: bool = True
    # PyInstaller programs and .pyc files: unpacking (pyinstxtractor-ng) and
    # decompilation (uncompyle6, pycdc).
    pyinst_enabled: bool = True
    # Office and RTF documents: macros, indicators, embedded objects (oletools).
    office_enabled: bool = True
    office_timeout: int = 120
    office_memory_mb: int = 2048
    # JavaScript deobfuscation. The sandbox lets the deobfuscator evaluate the
    # script's own string-decoding functions inside an isolated V8 instance
    # (no file, network, process or host access); false keeps it purely static.
    jsdeobf_enabled: bool = True
    jsdeobf_sandbox: bool = True
    jsdeobf_timeout: int = 90
    jsdeobf_memory_mb: int = 512
    # Go programs: symbols, build information and types recovered with GoReSym.
    go_enabled: bool = True
    # Seconds GoReSym may spend on one file.
    go_timeout: int = 120
    # Installers and archives (NSIS, Inno Setup, MSI, CAB, self-extracting
    # programs, 7z, tar): unpacked with 7-Zip, innoextract and msiextract.
    unpack_enabled: bool = True
    # Seconds the unpacking tool may spend on one file.
    unpack_timeout: int = 120
    # Most a package may unpack to, in MB, before the tool is stopped.
    unpack_max_mb: int = 512
    unpack_tmp_dir: str = "/app/tmp"
    # Seconds the Python tools may spend on one file, all steps together.
    pyinst_timeout: int = 240
    # Seconds the .NET tools may spend on one file, all steps together.
    dotnet_timeout: int = 240
    # Managed memory each .NET tool may use, in megabytes.
    dotnet_memory_mb: int = 1024
    max_targets_per_request: int = 50
    # Allow scanning private / loopback / link-local addresses (SSRF guard off).
    allow_private_targets: bool = False
    # "|"-separated User-Agent pool used when "random UA" is enabled on a scan.
    user_agents: str = ""
    # SOCKS proxy for .onion targets and the "random exit IP" option.
    tor_proxy: str = "socks5://127.0.0.1:9050"
    # Live browsing of a scanned site through the server's headless browser.
    browse_enabled: bool = True
    browse_max_sessions: int = 2
    browse_max_minutes: int = 5
    browse_idle_seconds: int = 60
    browse_jpeg_quality: int = 60
    # Host Intelligence Gathering (Tor-routed port/service probe for IP scans).
    hig_enabled: bool = True
    # Playwright stealth patches for screenshots.
    stealth_mode: bool = True
    # GeoIP database path (downloaded automatically when missing).
    geoip_db: str = ""
    geoip_download_url: str = (
        "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb"
    )
    # Root files probed on every domain scan.
    root_paths: list[str] = [
        "/robots.txt",
        "/sitemap.xml",
        "/favicon.ico",
        "/ads.txt",
        "/crossdomain.xml",
        "/.well-known/security.txt",
        "/gate.php",
        "/submit.php",
        "/result.php",
        "/login.php",
        "/wp-login.php",
        "/shell.php",
        "/phpinfo.php",
        "/log.txt",
        "/logs/log.txt",
        "/backup.zip",
        "/.env",
        "/config.php",
        "/config.json",
        "/config.yaml",
        "/wp-config.php",
        "/.git/HEAD",
        "/.git/config",
        "/.well-known/ai-plugin.json",
        "/.well-known/mcp.json",
        "/openapi.json",
        "/openapi.yaml",
        "/.well-known/openapi.json",
    ]

    # ── Threat feed ingestion (optional, runs nightly inside the container) ────
    feed_ingest: bool = False
    feed_ingest_feeds: str = "openphish urlhaus threatfox"

    # ── Teams and roles ────────────────────────────────────────────────────────
    # Personal role of an account that has none assigned: what it may do with
    # its own cases. "lead" keeps every capability (the behaviour before roles
    # existed); "analyst" removes publishing, "viewer" makes new accounts
    # read-only until an administrator raises them.
    iam_default_role: str = "lead"
    # false: a report follows its case, so only the owner and the members of
    # the case's team can open, edit, export or publish it. true restores the
    # behaviour of releases before teams existed: any signed-in user can reach
    # any case report.
    iam_shared_reports: bool = False

    # true: a report can only be published after a review was requested and
    # every reviewer approved it. false: a review is optional, but once one is
    # requested it has to be approved before publishing.
    review_required: bool = False

    # ── AI assistant (optional) ────────────────────────────────────────────────
    # Master switch. When false the assistant is hidden and every /llm route
    # answers 403.
    llm_enabled: bool = True
    # Instance default used by every account that has not saved its own key.
    # Provider: "anthropic", "openai" or "openai_compatible" (Ollama, vLLM,
    # LM Studio, OpenRouter, Mistral, ...). Leave the key empty to let each
    # analyst bring their own in the app (Assistant, Settings).
    llm_provider: str = "anthropic"
    llm_api_key: str = ""
    llm_model: str = ""
    # Only for "openai_compatible" (or a proxy in front of the other two).
    llm_base_url: str = ""
    # Reasoning effort for providers that support it: low, medium, high, xhigh, max.
    llm_effort: str = "high"
    # Let accounts save a personal provider key that overrides the instance default.
    llm_allow_user_keys: bool = True
    # Upper bound, in characters, of the evidence digest sent with one request.
    llm_max_context_chars: int = 180_000
    # Tool-use rounds one agent run may take before it has to conclude.
    llm_max_steps: int = 12
    # Simultaneous runs per account.
    llm_max_concurrent_runs: int = 3
    # "AI on all files of a case" (Files page): files analysed by one batch.
    llm_batch_max_files: int = 20

    # ── Derived helpers ────────────────────────────────────────────────────────
    @property
    def cookie_secure(self) -> bool:
        return self.production if self.secure_cookie is None else self.secure_cookie

    @property
    def sso_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)

    @property
    def registration_enabled(self) -> bool:
        return bool(self.invite_code) and not self.oidc_only

    @property
    def admin_username_list(self) -> list[str]:
        return [u.strip() for u in self.admin_usernames.split(",") if u.strip()]

    @model_validator(mode="after")
    def _validate(self) -> Settings:
        if self.theme not in THEMES:
            raise ValueError(f"HUNTER_THEME must be one of {', '.join(THEMES)}")
        if self.iam_default_role not in ("viewer", "analyst", "lead"):
            raise ValueError("HUNTER_IAM_DEFAULT_ROLE must be viewer, analyst or lead")
        self.public_url = self.public_url.rstrip("/")
        if self.production and len(self.jwt_secret) < 32:
            raise ValueError("HUNTER_JWT_SECRET must be set (32+ characters) in production")
        if self.oidc_only and not self.sso_enabled:
            raise ValueError(
                "HUNTER_OIDC_ONLY requires HUNTER_OIDC_ISSUER and HUNTER_OIDC_CLIENT_ID"
            )
        return self


settings = Settings()
