'use strict';
/* Settings of the desktop app, in one JSON file under the user-data folder.
   The generated server credentials are encrypted with the operating system's
   secret store (Electron safeStorage) before they touch the disk. */

const fs = require('node:fs');
const path = require('node:path');

const DEFAULTS = { mode: null, server: null, clients: [], lastClient: null, secrets: null, shortcutOffer: null };

class Store {
  /* `safe` is Electron's safeStorage (or a stand-in with the same methods). */
  constructor(dir, safe) {
    this.dir = dir;
    this.file = path.join(dir, 'settings.json');
    this.safe = safe;
    this.data = { ...DEFAULTS };
    try {
      this.data = { ...DEFAULTS, ...JSON.parse(fs.readFileSync(this.file, 'utf8')) };
    } catch {
      /* first start, or an unreadable file: start clean */
    }
  }

  save() {
    fs.mkdirSync(this.dir, { recursive: true });
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  get(key) {
    return this.data[key];
  }

  set(key, value) {
    this.data[key] = value;
    this.save();
  }

  /* Secrets are kept only when the system can encrypt them; otherwise they
     are shown once at install and not stored. Returns whether they were kept. */
  setSecrets(secrets) {
    if (!secrets) {
      this.set('secrets', null);
      return true;
    }
    if (!this.safe || !this.safe.isEncryptionAvailable()) {
      this.set('secrets', null);
      return false;
    }
    this.set('secrets', this.safe.encryptString(JSON.stringify(secrets)).toString('base64'));
    return true;
  }

  getSecrets() {
    const blob = this.data.secrets;
    if (!blob || !this.safe || !this.safe.isEncryptionAvailable()) return null;
    try {
      return JSON.parse(this.safe.decryptString(Buffer.from(blob, 'base64')));
    } catch {
      return null;
    }
  }

  // ── Saved servers (client mode) ──────────────────────────────────────────
  addClient({ id, name, url }) {
    const clients = this.data.clients.filter((c) => c.id !== id);
    clients.push({ id, name: String(name || url).slice(0, 80), url });
    this.data.clients = clients;
    this.data.lastClient = id;
    this.save();
    return clients;
  }

  removeClient(id) {
    this.data.clients = this.data.clients.filter((c) => c.id !== id);
    if (this.data.lastClient === id) this.data.lastClient = null;
    this.save();
    return this.data.clients;
  }
}

module.exports = { Store };
