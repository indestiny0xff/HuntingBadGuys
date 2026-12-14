'use strict';
/* Builds the server's .env from the repository's .env.example.

   Pure functions, no Electron: everything here is covered by unit tests. */

const crypto = require('node:crypto');
const dgram = require('node:dgram');
const os = require('node:os');

const EXPOSURES = ['local', 'lan', 'domain'];
const USERNAME_RE = /^[a-zA-Z0-9_-]{3,32}$/;
// Hostname as a public DNS name: labels of letters, digits and hyphens.
const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function randomHex(bytes) {
  return crypto.randomBytes(bytes).toString('hex');
}

/* URL-safe secret that is comfortable to read aloud or paste. */
function randomToken(bytes) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function generateSecrets() {
  return {
    HUNTER_JWT_SECRET: randomHex(32),
    POSTGRES_PASSWORD: randomToken(24),
    HUNTER_ADMIN_PASSWORD: randomToken(15),
    HUNTER_INVITE_CODE: randomToken(18),
  };
}

/* The address teammates type to reach this machine.
   Private network addresses come first; self-assigned ones (169.254.x.x,
   given when no network answered) are useless to anyone else and skipped. */
function lanAddress(interfaces = os.networkInterfaces()) {
  const found = [];
  for (const list of Object.values(interfaces)) {
    for (const addr of list || []) {
      if ((addr.family === 'IPv4' || addr.family === 4) && !addr.internal) found.push(addr.address);
    }
  }
  const usable = found.filter((a) => !a.startsWith('169.254.'));
  const isPrivate = (a) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a);
  return usable.find(isPrivate) || usable[0] || null;
}

/* The address this machine uses to reach the rest of the network: the one
   teammates can actually reach, even when the machine also has virtual
   adapters (VPN, virtual machines) with private addresses of their own.
   Connecting a UDP socket sends nothing; it only asks the system which local
   address it would use. Falls back to the first usable address. */
function teamAddress() {
  return new Promise((resolve) => {
    const fallback = () => resolve(lanAddress());
    let socket;
    try {
      socket = dgram.createSocket('udp4');
    } catch {
      fallback();
      return;
    }
    const timer = setTimeout(() => {
      socket.close();
      fallback();
    }, 1500);
    socket.once('error', () => {
      clearTimeout(timer);
      socket.close();
      fallback();
    });
    socket.connect(53, '192.0.2.1', () => {
      clearTimeout(timer);
      let address = null;
      try {
        address = socket.address().address;
      } catch {
        /* fall through */
      }
      socket.close();
      if (address && address !== '0.0.0.0' && !address.startsWith('169.254.') && !address.startsWith('127.')) resolve(address);
      else fallback();
    });
  });
}

function validPort(port) {
  return Number.isInteger(port) && port >= 1024 && port <= 65535;
}

/* Settings that decide who can reach the server.

   local   only this computer, plain HTTP on localhost
   lan     anyone on the network, plain HTTP on this machine's address
   domain  the internet, automatic HTTPS for a domain name pointing here */
function exposureSettings({ exposure, port, lanIp, domain, email }) {
  if (!EXPOSURES.includes(exposure)) throw new Error('Unknown exposure');
  if (exposure === 'domain') {
    if (!DOMAIN_RE.test(domain || '')) throw new Error('Enter a valid domain name, for example hunt.example.com');
    return {
      SITE_ADDRESS: domain.toLowerCase(),
      ACME_EMAIL: email || `admin@${domain.toLowerCase()}`,
      HUNTER_PUBLIC_URL: `https://${domain.toLowerCase()}`,
      HUNTER_PRODUCTION: 'true',
      HTTP_PORT: '80',
      HTTPS_PORT: '443',
      BIND_ADDR: '0.0.0.0',
    };
  }
  if (!validPort(port)) throw new Error('The port must be a number between 1024 and 65535');
  if (exposure === 'lan') {
    if (!lanIp) throw new Error('No network address found on this computer');
    return {
      // ":80" makes the proxy answer for any host name, so teammates can use
      // this machine's address whatever it is.
      SITE_ADDRESS: ':80',
      HUNTER_PUBLIC_URL: `http://${lanIp}:${port}`,
      HUNTER_PRODUCTION: 'false',
      HTTP_PORT: String(port),
      HTTPS_PORT: String(port + 1),
      BIND_ADDR: '0.0.0.0',
    };
  }
  return {
    SITE_ADDRESS: 'http://localhost',
    HUNTER_PUBLIC_URL: `http://localhost:${port}`,
    HUNTER_PRODUCTION: 'false',
    HTTP_PORT: String(port),
    HTTPS_PORT: String(port + 1),
    BIND_ADDR: '127.0.0.1',
  };
}

/* A value may not break out of its line or start a new assignment. */
function safeValue(value) {
  const text = String(value);
  if (/[\r\n]/.test(text)) throw new Error('Values cannot contain line breaks');
  return text;
}

/* Fill a .env template: existing `KEY=...` lines are rewritten in place (so
   the comments of .env.example stay next to their setting), keys the template
   does not have are appended. */
function renderEnv(template, values) {
  const remaining = new Map(Object.entries(values).map(([k, v]) => [k, safeValue(v)]));
  const lines = String(template).split(/\r?\n/).map((line) => {
    const match = /^([A-Z][A-Z0-9_]*)=/.exec(line);
    if (match && remaining.has(match[1])) {
      const value = remaining.get(match[1]);
      remaining.delete(match[1]);
      return `${match[1]}=${value}`;
    }
    return line;
  });
  while (lines.length && lines[lines.length - 1] === '') lines.pop();
  if (remaining.size) {
    lines.push('', '# Added by the desktop app');
    for (const [key, value] of remaining) lines.push(`${key}=${value}`);
  }
  return lines.join('\n').replace(/\n*$/, '\n');
}

/* Everything the desktop app decides for a server install. */
function serverEnv({ template, options, secrets, image, version, envPath, lanIp }) {
  if (!USERNAME_RE.test(options.adminUser || '')) {
    throw new Error('The administrator name must be 3 to 32 letters, digits, _ or -');
  }
  const exposure = exposureSettings({ ...options, lanIp });
  const values = {
    ...exposure,
    ...secrets,
    HUNTER_ADMIN_USER: options.adminUser,
    APP_IMAGE: image,
    APP_VERSION: version,
    // The compose file reads the service environment from this same file.
    ENV_FILE: envPath.replace(/\\/g, '/'),
  };
  return { text: renderEnv(template, values), publicUrl: exposure.HUNTER_PUBLIC_URL, values };
}

/* Read back the settings of an existing server .env (no secrets returned). */
function parseEnv(text) {
  const out = {};
  for (const line of String(text).split(/\r?\n/)) {
    const match = /^([A-Z][A-Z0-9_]*)=(.*)$/.exec(line);
    if (match) out[match[1]] = match[2];
  }
  return out;
}

module.exports = {
  EXPOSURES,
  USERNAME_RE,
  DOMAIN_RE,
  generateSecrets,
  lanAddress,
  teamAddress,
  validPort,
  exposureSettings,
  renderEnv,
  serverEnv,
  parseEnv,
};
