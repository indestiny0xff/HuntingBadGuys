'use strict';
/* The server this desktop app runs through Docker Compose.

   It is the repository's own docker-compose.yml, bundled with the installer:
   the desktop app only writes the .env file and presses the buttons. */

const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');

const docker = require('./docker');
const envfile = require('./envfile');

const IMAGE = 'ghcr.io/indestiny0xff/huntingbadguys';
const DEFAULT_PORT = 8457;

class Server {
  /* resources: folder holding docker-compose.yml, Caddyfile, .env.example
     dataDir:   where this install keeps its .env
     version:   application version, also the image tag */
  constructor({ resources, dataDir, version, store }) {
    this.resources = resources;
    this.dataDir = dataDir;
    this.version = version;
    this.store = store;
    this.envPath = path.join(dataDir, '.env');
    // Compose runs from the data folder, not from the installed application:
    // Docker Desktop only shares the user's folders by default (on macOS the
    // application bundle is not shared), and the proxy configuration is
    // mounted from next to the compose file.
    this.ctx = { envFile: this.envPath, composeFile: path.join(dataDir, 'docker-compose.yml') };
  }

  /* Copy the deployment files shipped with this version next to the .env. */
  syncResources() {
    fs.mkdirSync(this.dataDir, { recursive: true });
    for (const name of ['docker-compose.yml', 'Caddyfile']) {
      fs.copyFileSync(path.join(this.resources, name), path.join(this.dataDir, name));
    }
  }

  get installed() {
    return Boolean(this.store.get('server')) && fs.existsSync(this.envPath);
  }

  info() {
    return this.store.get('server');
  }

  // ── Ports ────────────────────────────────────────────────────────────────

  /* Is something already answering on this port of this machine? */
  static portAnswers(port) {
    return new Promise((resolve) => {
      const socket = net.connect({ port, host: '127.0.0.1' });
      const done = (answer) => {
        socket.destroy();
        resolve(answer);
      };
      socket.setTimeout(700, () => done(false));
      socket.once('connect', () => done(true));
      socket.once('error', () => done(false));
    });
  }

  /* A port is free when nothing answers on it and it can be bound. The first
     check matters on Windows, where a second program is allowed to bind a
     port that Docker already publishes. */
  static async portFree(port) {
    if (await Server.portAnswers(port)) return false;
    return new Promise((resolve) => {
      const probe = net.createServer();
      probe.once('error', () => resolve(false));
      probe.once('listening', () => probe.close(() => resolve(true)));
      probe.listen({ port, host: '0.0.0.0', exclusive: true });
    });
  }

  /* The suggested port, or the next free pair (HTTP and HTTPS sit side by side). */
  static async suggestPort(start = DEFAULT_PORT) {
    for (let port = start; port < start + 40; port += 2) {
      if ((await Server.portFree(port)) && (await Server.portFree(port + 1))) return port;
    }
    return start;
  }

  // ── Install ──────────────────────────────────────────────────────────────

  async install(options, onProgress) {
    const say = (stage, line) => onProgress({ stage, line: line || '' });
    const lanIp = await envfile.teamAddress();
    if (options.exposure !== 'domain') {
      const port = Number(options.port);
      if (!envfile.validPort(port)) throw new Error('The port must be a number between 1024 and 65535');
      if (!(await Server.portFree(port)) || !(await Server.portFree(port + 1))) {
        throw new Error(`Port ${port} (or ${port + 1}) is already used by another program. Choose another one.`);
      }
      options = { ...options, port };
    }

    const template = fs.readFileSync(path.join(this.resources, '.env.example'), 'utf8');
    const secrets = envfile.generateSecrets();
    const env = envfile.serverEnv({
      template,
      options,
      secrets,
      image: IMAGE,
      version: this.version,
      envPath: this.envPath,
      lanIp,
    });
    this.syncResources();
    fs.writeFileSync(this.envPath, env.text, { mode: 0o600 });

    say('download', 'Downloading the server image (about 4.7 GB the first time)');
    const pulled = await docker.composeStream(this.ctx, ['pull'], (line) => say('download', line));
    if (!pulled.ok && !(await docker.imageExists(`${IMAGE}:${this.version}`))) {
      throw new Error(
        'The server image could not be downloaded. Check the internet connection and that Docker can reach ghcr.io, then try again.',
      );
    }

    say('start', 'Starting the database, the application and the web proxy');
    const up = await docker.composeStream(this.ctx, ['up', '-d', '--no-build'], (line) => say('start', line));
    if (!up.ok) throw new Error('Docker could not start the server. Open "View logs" for the details.');

    say('wait', 'Waiting for the application to answer');
    const local = this.localUrl(env.values);
    if (!(await this.waitReady(180))) {
      throw new Error('The server started but does not answer yet. Give it a minute, then press Start.');
    }
    // A domain install is ready when its containers are; whether the public
    // address answers depends on DNS and the network, and is reported apart.
    const reachable = options.exposure === 'domain' ? Boolean(await Server.health(local, 8000)) : true;

    const server = {
      exposure: options.exposure,
      port: options.exposure === 'domain' ? 443 : options.port,
      domain: options.exposure === 'domain' ? options.domain.toLowerCase() : null,
      adminUser: options.adminUser,
      publicUrl: env.publicUrl,
      localUrl: local,
      version: this.version,
      installedAt: new Date().toISOString(),
    };
    this.store.set('server', server);
    const credentials = {
      adminUser: options.adminUser,
      adminPassword: secrets.HUNTER_ADMIN_PASSWORD,
      inviteCode: secrets.HUNTER_INVITE_CODE,
    };
    const kept = this.store.setSecrets(credentials);
    say('done', 'Ready');
    return { server, credentials, credentialsKept: kept, reachable };
  }

  /* Address this machine itself uses to reach the server. */
  localUrl(values) {
    if (values.SITE_ADDRESS && !values.SITE_ADDRESS.startsWith('http') && values.SITE_ADDRESS !== ':80') {
      return values.HUNTER_PUBLIC_URL; // domain install
    }
    return `http://localhost:${values.HTTP_PORT}`;
  }

  // ── Health ───────────────────────────────────────────────────────────────

  static async health(baseUrl, timeoutMs = 4000) {
    try {
      const res = await fetch(baseUrl + '/health', { signal: AbortSignal.timeout(timeoutMs), redirect: 'error' });
      if (!res.ok) return null;
      const body = await res.json();
      return body && body.status === 'ok' ? { version: String(body.version || '') } : null;
    } catch {
      return null;
    }
  }

  /* Docker's own health check of the application container: it does not
     depend on this machine being able to reach its public address. */
  static appHealthy(services) {
    const app = services.find((s) => s.service === 'app');
    return Boolean(app) && app.state === 'running' && app.health === 'healthy';
  }

  async waitReady(seconds) {
    const end = Date.now() + seconds * 1000;
    while (Date.now() < end) {
      if (Server.appHealthy(await docker.services(this.ctx))) return true;
      await new Promise((r) => setTimeout(r, 2500));
    }
    return false;
  }

  // ── Day to day ───────────────────────────────────────────────────────────

  async status() {
    const info = this.info();
    if (!this.installed) return { installed: false };
    const engine = await docker.detect();
    if (engine.state !== 'ready') return { installed: true, running: false, docker: engine.state, info };
    const [services, health] = await Promise.all([docker.services(this.ctx), Server.health(info.localUrl)]);
    const running = services.length > 0 && services.every((s) => s.state === 'running');
    const healthy = Server.appHealthy(services);
    return {
      installed: true,
      running,
      healthy,
      // Only meaningful for a domain install: the public address answers from here.
      reachable: info.exposure === 'domain' ? Boolean(health) : healthy,
      version: health ? health.version : null,
      services,
      docker: 'ready',
      info,
    };
  }

  async start(onProgress = () => {}) {
    this.syncResources();
    const up = await docker.composeStream(this.ctx, ['up', '-d', '--no-build'], (line) => onProgress({ stage: 'start', line }));
    if (!up.ok) throw new Error('Docker could not start the server.');
    return this.waitReady(120);
  }

  async stop() {
    const out = await docker.compose(this.ctx, ['stop'], { timeout: 180000 });
    if (!out.ok) throw new Error('Docker could not stop the server.');
    return true;
  }

  async logs(lines = 300) {
    const out = await docker.compose(this.ctx, ['logs', '--no-color', '--tail', String(lines)], { timeout: 60000 });
    return out.stdout || out.stderr;
  }

  // ── Advanced settings ────────────────────────────────────────────────────

  template() {
    return fs.readFileSync(path.join(this.resources, '.env.example'), 'utf8');
  }

  /* Editable settings with their current values (the defaults before install). */
  settings() {
    return envfile.listSettings(this.template(), this.installed ? fs.readFileSync(this.envPath, 'utf8') : '');
  }

  /* Write changed settings and restart the services that use them. */
  async configure(values, onProgress = () => {}) {
    if (!this.installed) throw new Error('Install the server first');
    const clean = envfile.cleanSettings(values, this.template());
    const text = fs.readFileSync(this.envPath, 'utf8');
    fs.writeFileSync(this.envPath, envfile.renderEnv(text, clean), { mode: 0o600 });
    const ready = await this.start(onProgress);
    if (!ready) throw new Error('The settings were saved but the server does not answer. Open "View logs", fix the value and save again.');
    return Object.keys(clean).length;
  }

  /* Move the server to the version of this desktop app. */
  async update(onProgress) {
    const text = fs.readFileSync(this.envPath, 'utf8');
    fs.writeFileSync(this.envPath, envfile.renderEnv(text, { APP_VERSION: this.version }), { mode: 0o600 });
    const pulled = await docker.composeStream(this.ctx, ['pull'], (line) => onProgress({ stage: 'download', line }));
    if (!pulled.ok && !(await docker.imageExists(`${IMAGE}:${this.version}`))) {
      throw new Error('The new server image could not be downloaded.');
    }
    await this.start(onProgress);
    this.store.set('server', { ...this.info(), version: this.version });
    return true;
  }

  /* Dump the database to a file the person chose. */
  async backup(destination) {
    const env = envfile.parseEnv(fs.readFileSync(this.envPath, 'utf8'));
    const out = await docker.compose(
      this.ctx,
      ['exec', '-T', 'db', 'pg_dump', '-U', env.POSTGRES_USER || 'hunter', '--clean', '--if-exists', env.POSTGRES_DB || 'hunter'],
      { timeout: 600000 },
    );
    if (!out.ok || !out.stdout) throw new Error('The backup failed. Is the server running?');
    fs.writeFileSync(destination, out.stdout, { mode: 0o600 });
    return fs.statSync(destination).size;
  }

  /* Stop and delete the server, with every case and account it holds. */
  async remove() {
    const out = await docker.compose(this.ctx, ['down', '--volumes', '--remove-orphans'], { timeout: 180000 });
    if (!out.ok) throw new Error('Docker could not remove the server.');
    for (const name of ['.env', 'docker-compose.yml', 'Caddyfile']) {
      fs.rmSync(path.join(this.dataDir, name), { force: true });
    }
    this.store.set('server', null);
    this.store.setSecrets(null);
    return true;
  }
}

module.exports = { Server, IMAGE, DEFAULT_PORT };
