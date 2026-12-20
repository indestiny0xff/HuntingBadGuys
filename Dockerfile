# syntax=docker/dockerfile:1.7
# Hunting Bad Guys - production image.
#
# Tool versions are declared once as build arguments. `python scripts/update_deps.py`
# bumps them (and the Python lock file) to the latest releases.
ARG PLAYWRIGHT_VERSION=1.62.0
ARG DOTNET_VERSION=10.0

# ── .NET reversing tools (built here, only their output reaches the image) ────
# ILSpy decompiles, de4dot and .NET Reactor Slayer deobfuscate. The two
# deobfuscators are built from a pinned commit: neither publishes a Linux
# build of its current code.
FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS dotnet-tools
ARG DOTNET_VERSION
ARG ILSPYCMD_VERSION=11.3.0.10298
ARG DE4DOT_COMMIT=d46cdf709bccedfd7f51fa49231fc949ad25535e
ARG NRS_COMMIT=0d0a631124e8871f1e69c68be342db6fa45cf37d
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN dotnet tool install ilspycmd --version "${ILSPYCMD_VERSION}" --tool-path /out/ilspy
RUN git clone https://github.com/kant2002/de4dot /src/de4dot && cd /src/de4dot && \
    git checkout -q "${DE4DOT_COMMIT}" && \
    dotnet publish -c Release -f "net${DOTNET_VERSION}" -o /out/de4dot de4dot && \
    rm -f /out/de4dot/*.pdb /out/de4dot/*.xml
# A sample must never be executed. Reactor Slayer normally loads the sample
# into its own runtime to read values and call its string decrypter; that one
# step is replaced so it works from the file alone (its stages already handle
# "could not load with reflection"). The build fails if the line is not found.
RUN git clone https://github.com/SychicBoy/NETReactorSlayer /src/nrs && cd /src/nrs && \
    git checkout -q "${NRS_COMMIT}" && \
    grep -q 'Info.UsesReflection = LoadAssembly();' NETReactorSlayer.Core/Context.cs && \
    sed -i 's/Info.UsesReflection = LoadAssembly();/Info.UsesReflection = false;/' NETReactorSlayer.Core/Context.cs && \
    dotnet publish NETReactorSlayer.CLI/NETReactorSlayer.CLI.csproj -v:m -c Release -f net6.0 -r linux-x64 \
      --self-contained -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishSingleFile=true \
      -p:CheckEolTargetFramework=false -o /out/nrs && \
    rm -f /out/nrs/*.pdb
RUN chmod -R a+rX /out

FROM mcr.microsoft.com/dotnet/runtime:${DOTNET_VERSION} AS dotnet-runtime

# ── pycdc / pycdas (Python bytecode decompiler, no releases: pinned commit) ───
FROM ubuntu:24.04 AS pycdc
ARG PYCDC_COMMIT=b4289760970dbc399684f1e155ec6d1ea1cc787e
RUN apt-get update && \
    apt-get install -y --no-install-recommends git cmake g++ make ca-certificates python3 && \
    rm -rf /var/lib/apt/lists/* && \
    git clone https://github.com/zrax/pycdc /src && cd /src && git checkout -q "${PYCDC_COMMIT}" && \
    cmake -DCMAKE_BUILD_TYPE=Release . && make -j"$(nproc)" pycdc pycdas

# JavaScript deobfuscation: Node with webcrack (MIT). Its isolate module ships
# prebuilt, so nothing is compiled here.
FROM node:22-bookworm-slim AS jstools
ARG WEBCRACK_VERSION=2.16.0
WORKDIR /opt/jstools
RUN npm init -y >/dev/null \
    && npm install --omit=dev --no-audit --no-fund "webcrack@${WEBCRACK_VERSION}" \
    && npm cache clean --force >/dev/null 2>&1 \
    && chmod -R a+rX /opt/jstools

FROM mcr.microsoft.com/playwright/python:v${PLAYWRIGHT_VERSION}-noble AS base

ARG RADARE2_VERSION=6.2.4
ARG JADX_VERSION=1.5.6
ARG DIE_VERSION=3.21
ARG TEMURIN_VERSION=17.0.20.1+1
ARG PYINSTXTRACTOR_VERSION=2026.7.3
ARG UNCOMPYLE6_VERSION=3.9.3
ARG GORESYM_VERSION=3.4.1
ARG GORESYM_SHA256=a557124857f95a589f8ce3525119c2d18c7c7fc7c4225c92ff94e3effb38748d

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:/opt/jadx/bin:/opt/java/bin:$PATH" \
    HUNTER_DATA_DIR=/data

# ── System packages: Tor (onion targets), nmap + torsocks (host probes) ────────
RUN apt-get update && \
    apt-get install -y --no-install-recommends tor torsocks nmap curl unzip ca-certificates upx-ucl && \
    rm -rf /var/lib/apt/lists/*

# ── Unpacking installers and archives (never run, only read) ─────────────────
# 7-Zip: NSIS, CAB, self-extracting programs, 7z, zip, tar. innoextract: Inno
# Setup. msitools (msiextract): MSI packages. These are the open engines
# Universal Extractor 2 uses for the same formats.
RUN apt-get update && \
    apt-get install -y --no-install-recommends 7zip innoextract msitools && \
    rm -rf /var/lib/apt/lists/* && \
    7z i >/dev/null && innoextract --version >/dev/null && msiextract --version >/dev/null

# ── radare2 + r2ghidra (disassembly / decompilation) ─────────────────────────
# Ubuntu 24.04 ships an old radare2 without r_core.pc, so the official .deb is
# used and the Ghidra decompiler plugin is compiled against it.
RUN apt-get update && \
    apt-get install -y --no-install-recommends cmake g++ make patch pkg-config git && \
    curl -fsSL "https://github.com/radareorg/radare2/releases/download/${RADARE2_VERSION}/radare2_${RADARE2_VERSION}_amd64.deb" -o /tmp/r2.deb && \
    curl -fsSL "https://github.com/radareorg/radare2/releases/download/${RADARE2_VERSION}/radare2-dev_${RADARE2_VERSION}_amd64.deb" -o /tmp/r2dev.deb && \
    apt-get install -y /tmp/r2.deb /tmp/r2dev.deb && rm /tmp/r2.deb /tmp/r2dev.deb && \
    r2pm -U && r2pm -ci r2ghidra && r2pm -ci r2ghidra-sleigh && \
    apt-get purge -y cmake g++ make patch pkg-config git && apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/* /root/.local/share/radare2/r2pm/git

# ── Detect-It-Easy (packer / compiler identification) ────────────────────────
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        libqt5script5 libqt5scripttools5 libqt5svg5 libqt5opengl5 libqt5sql5 \
        libqt5network5 libqt5dbus5 libqt5widgets5 libqt5gui5 libqt5core5a && \
    curl -fsSL "https://github.com/horsicq/DIE-engine/releases/download/${DIE_VERSION}/die_${DIE_VERSION}_Ubuntu_24.04_amd64.deb" -o /tmp/die.deb && \
    (dpkg -i /tmp/die.deb || apt-get install -y -f) && rm /tmp/die.deb && \
    rm -rf /var/lib/apt/lists/*

# ── JADX (Android decompiler) on a Temurin JRE ────────────────────────────────
RUN TEMURIN_TAG="jdk-$(echo "${TEMURIN_VERSION}" | sed 's/+/%2B/')" && \
    TEMURIN_FILE="OpenJDK17U-jre_x64_linux_hotspot_$(echo "${TEMURIN_VERSION}" | tr '+' '_').tar.gz" && \
    curl -fsSL "https://github.com/adoptium/temurin17-binaries/releases/download/${TEMURIN_TAG}/${TEMURIN_FILE}" -o /tmp/jre.tar.gz && \
    mkdir -p /opt/java && tar xzf /tmp/jre.tar.gz -C /opt/java --strip-components=1 && rm /tmp/jre.tar.gz && \
    curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -o /tmp/jadx.zip && \
    unzip -q /tmp/jadx.zip -d /opt/jadx && chmod +x /opt/jadx/bin/jadx && rm /tmp/jadx.zip

# ── .NET: ILSpy, de4dot, .NET Reactor Slayer ─────────────────────────────────
COPY --from=dotnet-runtime /usr/share/dotnet /usr/share/dotnet
COPY --from=dotnet-tools /out /opt/dotnet-tools
ENV DOTNET_ROOT=/usr/share/dotnet \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
RUN printf '#!/bin/sh\nexec /opt/dotnet-tools/ilspy/ilspycmd "$@"\n' > /usr/local/bin/ilspycmd && \
    printf '#!/bin/sh\nexec /opt/dotnet-tools/de4dot/de4dot "$@"\n' > /usr/local/bin/de4dot && \
    printf '#!/bin/sh\nexec /opt/dotnet-tools/nrs/NETReactorSlayer.CLI "$@"\n' > /usr/local/bin/NETReactorSlayer.CLI && \
    chmod 755 /usr/local/bin/ilspycmd /usr/local/bin/de4dot /usr/local/bin/NETReactorSlayer.CLI

# ── Python dependencies (locked) ─────────────────────────────────────────────
COPY --from=ghcr.io/astral-sh/uv:0.10.0 /uv /uvx /bin/

# ── Python reversing: pyinstxtractor-ng, uncompyle6, pycdc ───────────────────
# Each tool has its own environment (their pinned libraries clash, and they
# are separate GPL programs that the application only starts). The unpacker
# runs through pyjail.py, which refuses writes outside its working folder.
COPY --from=pycdc /src/pycdc /src/pycdas /usr/local/bin/
COPY docker/pyjail.py /opt/pytools/pyjail.py
# JavaScript deobfuscation runner (see app/services/jsdeobf_svc.py): started
# with Node's permission model, the sample only ever reaches a V8 isolate.
COPY --from=jstools /usr/local/bin/node /usr/local/bin/node
COPY --from=jstools /opt/jstools /opt/jstools
COPY docker/jsdeobf.mjs /opt/jstools/jsdeobf.mjs
RUN UV_PROJECT_ENVIRONMENT= uv venv -q /opt/pytools/unpack && \
    uv pip install -q --python /opt/pytools/unpack/bin/python "pyinstxtractor-ng==${PYINSTXTRACTOR_VERSION}" && \
    UV_PROJECT_ENVIRONMENT= uv venv -q /opt/pytools/decompile && \
    uv pip install -q --python /opt/pytools/decompile/bin/python "uncompyle6==${UNCOMPYLE6_VERSION}" && \
    printf '#!/bin/sh\nexec /opt/pytools/unpack/bin/python /opt/pytools/pyjail.py "$PWD" pyinstxtractor_ng "$@"\n' > /usr/local/bin/pyinstxtractor-ng && \
    printf '#!/bin/sh\nexec /opt/pytools/decompile/bin/uncompyle6 "$@"\n' > /usr/local/bin/uncompyle6 && \
    chmod 755 /usr/local/bin/pyinstxtractor-ng /usr/local/bin/uncompyle6 /usr/local/bin/pycdc /usr/local/bin/pycdas && \
    chmod -R a+rX /opt/pytools

# ── Go reversing: GoReSym (Mandiant FLARE), release binary checked by hash ───
RUN curl -fsSL "https://github.com/mandiant/GoReSym/releases/download/v${GORESYM_VERSION}/GoReSym-linux.zip" -o /tmp/goresym.zip && \
    echo "${GORESYM_SHA256}  /tmp/goresym.zip" | sha256sum -c - && \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/goresym.zip').extract('GoReSym', '/usr/local/bin')" && \
    chmod 755 /usr/local/bin/GoReSym && rm /tmp/goresym.zip && \
    GoReSym -about | grep -q "v${GORESYM_VERSION}"
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project

# ── Application ──────────────────────────────────────────────────────────────
COPY app/ ./app/
COPY static/ ./static/
COPY data/schema.sql ./data/schema.sql
COPY scripts/ingest_feeds.py ./scripts/ingest_feeds.py
COPY docker/entrypoint.sh /entrypoint.sh
COPY CHANGELOG.md README.md ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --locked --no-dev && \
    chmod +x /entrypoint.sh

# ── Non-root runtime user ────────────────────────────────────────────────────
# Chromium runs with --no-sandbox inside the container, so the process itself
# must not be root. The Playwright base image ships an unprivileged `pwuser`
# that already owns the browsers; radare2 plugins installed under /root are
# copied into its home.
RUN mkdir -p /data /app/tmp /home/pwuser/.local/share && \
    if [ -d /root/.local/share/radare2 ]; then \
        cp -r /root/.local/share/radare2 /home/pwuser/.local/share/radare2; \
    fi && \
    chown -R pwuser:pwuser /data /app/tmp /home/pwuser
ENV HOME=/home/pwuser
USER pwuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" || exit 1

ENTRYPOINT ["/entrypoint.sh"]
