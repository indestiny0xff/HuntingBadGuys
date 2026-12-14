'use strict';
/* Desktop app entry point: the launcher window, the tray and the bridge
   between the launcher interface and the server/client logic. */

const { app, BrowserWindow, Menu, Tray, clipboard, dialog, ipcMain, nativeImage, safeStorage, shell } = require('electron');
const path = require('node:path');

const appwindow = require('./appwindow');
const docker = require('./docker');
const policy = require('./policy');
const shortcut = require('./shortcut');
const { Server, DEFAULT_PORT } = require('./server');
const { Store } = require('./store');
const envfile = require('./envfile');

const DOCKER_HELP = {
  win32: 'https://docs.docker.com/desktop/setup/install/windows-install/',
  darwin: 'https://docs.docker.com/desktop/setup/install/mac-install/',
  linux: 'https://docs.docker.com/engine/install/',
};
const RELEASES_API = 'https://api.github.com/repos/indestiny0xff/HuntingBadGuys/releases/latest';
const RELEASES_PAGE = 'https://github.com/indestiny0xff/HuntingBadGuys/releases/latest';

let launcher = null;
let tray = null;
let store = null;
let server = null;
let quitting = false;

const ICON = path.join(__dirname, '..', '..', 'build', 'icon.png');

function resourcesDir() {
  // Packaged: files copied by electron-builder. Development: the repository root.
  return app.isPackaged ? path.join(process.resourcesPath, 'server') : path.join(__dirname, '..', '..', '..');
}

/* Linux only: whether to offer a desktop icon (Windows asks in its installer,
   macOS has no such habit). */
function shortcutOffer() {
  if (process.platform !== 'linux' || !app.isPackaged || store.get('shortcutOffer')) return false;
  const found = shortcut.state({ desktopDir: app.getPath('desktop') });
  return found.available && !found.exists;
}

function createLauncher() {
  if (launcher && !launcher.isDestroyed()) {
    launcher.show();
    launcher.focus();
    return launcher;
  }
  launcher = new BrowserWindow({
    width: 1080,
    height: 720,
    minWidth: 820,
    minHeight: 600,
    title: 'Hunting Bad Guys',
    icon: ICON,
    autoHideMenuBar: true,
    backgroundColor: '#ffffff',
    show: false,
    webPreferences: {
      preload: path.join(__dirname, '..', 'preload', 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      spellcheck: false,
    },
  });
  launcher.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  launcher.once('ready-to-show', () => launcher.show());
  // The launcher only ever shows its own local page.
  launcher.webContents.on('will-navigate', (event) => event.preventDefault());
  launcher.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  launcher.on('close', (event) => {
    // With a server installed the app stays in the tray so the status stays visible.
    if (!quitting && tray && server && server.installed) {
      event.preventDefault();
      launcher.hide();
    }
  });
  launcher.on('closed', () => {
    launcher = null;
  });
  return launcher;
}

function send(channel, payload) {
  if (launcher && !launcher.isDestroyed()) launcher.webContents.send(channel, payload);
}

function createTray() {
  if (tray) return;
  const image = nativeImage.createFromPath(ICON).resize({ width: 18, height: 18 });
  tray = new Tray(image);
  tray.setToolTip('Hunting Bad Guys');
  tray.on('click', createLauncher);
  refreshTray();
}

async function refreshTray() {
  if (!tray) return;
  const installed = server.installed;
  const items = [{ label: 'Open Hunting Bad Guys', click: createLauncher }];
  if (installed) {
    items.push(
      { type: 'separator' },
      { label: 'Open the app', click: () => openOwnServer() },
      { label: 'Stop the server', click: () => server.stop().then(() => send('server:changed')).catch(() => {}) },
    );
  }
  items.push({ type: 'separator' }, {
    label: 'Quit',
    click: () => {
      quitting = true;
      app.quit();
    },
  });
  tray.setContextMenu(Menu.buildFromTemplate(items));
}

function openOwnServer() {
  const info = server.info();
  if (!info) return;
  appwindow.openServer({ id: 'local', url: info.localUrl, title: 'Hunting Bad Guys', icon: ICON });
}

// ── Bridge: every handler validates what the interface sends ───────────────

function handle(channel, fn) {
  ipcMain.handle(channel, async (event, ...args) => {
    // Only the launcher page may call in.
    if (!launcher || event.sender !== launcher.webContents) return { ok: false, error: 'Not allowed' };
    try {
      return { ok: true, value: await fn(...args) };
    } catch (error) {
      return { ok: false, error: error && error.message ? error.message : 'Something went wrong' };
    }
  });
}

function registerBridge() {
  handle('app:state', async () => ({
    version: app.getVersion(),
    platform: process.platform,
    mode: store.get('mode'),
    serverInstalled: server.installed,
    server: server.info(),
    clients: store.get('clients'),
    lastClient: store.get('lastClient'),
    suggestedPort: await Server.suggestPort(DEFAULT_PORT),
    lanAddress: await envfile.teamAddress(),
    shortcutOffer: shortcutOffer(),
  }));
  handle('app:shortcut', async () => {
    if (process.platform !== 'linux') throw new Error('Not available on this system');
    await shortcut.create({ desktopDir: app.getPath('desktop') });
    store.set('shortcutOffer', 'done');
    return true;
  });
  handle('app:shortcutDismiss', () => {
    store.set('shortcutOffer', 'dismissed');
    return true;
  });
  handle('app:setMode', (mode) => {
    if (![null, 'server', 'client'].includes(mode)) throw new Error('Unknown mode');
    store.set('mode', mode);
    return mode;
  });
  handle('app:copy', (text) => {
    clipboard.writeText(String(text).slice(0, 2000));
    return true;
  });
  handle('app:checkUpdate', async () => {
    // One anonymous request to the public release list; nothing about this
    // machine or its server is sent.
    const res = await fetch(RELEASES_API, { headers: { Accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout(8000) });
    if (!res.ok) throw new Error('Could not check for updates');
    const latest = String((await res.json()).tag_name || '').replace(/^v/, '');
    return { current: app.getVersion(), latest, newer: policy.isNewerVersion(latest, app.getVersion()) };
  });
  handle('app:openReleases', () => shell.openExternal(RELEASES_PAGE));

  handle('docker:detect', () => docker.detect());
  handle('docker:start', () => docker.startDesktop());
  handle('docker:help', () => shell.openExternal(DOCKER_HELP[process.platform] || DOCKER_HELP.linux));

  handle('server:install', async (options) => {
    const clean = {
      exposure: String(options && options.exposure),
      port: Number(options && options.port),
      adminUser: String((options && options.adminUser) || '').trim(),
      domain: String((options && options.domain) || '').trim(),
      email: String((options && options.email) || '').trim().slice(0, 254),
      advanced: options && options.advanced && typeof options.advanced === 'object' ? options.advanced : {},
    };
    const result = await server.install(clean, (progress) => send('server:progress', progress));
    store.set('mode', 'server');
    createTray();
    refreshTray();
    return result;
  });
  handle('server:status', () => server.status());
  handle('server:start', async () => {
    const ok = await server.start((progress) => send('server:progress', progress));
    refreshTray();
    return ok;
  });
  handle('server:stop', () => server.stop());
  handle('server:logs', () => server.logs());
  handle('server:update', () => server.update((progress) => send('server:progress', progress)));
  handle('server:open', () => openOwnServer());
  handle('server:settings', () => server.settings());
  handle('server:checkSettings', (values) => Object.keys(envfile.cleanSettings(values, server.template())).length);
  handle('server:configure', (values) => server.configure(values, (progress) => send('server:progress', progress)));
  handle('server:credentials', () => store.getSecrets());
  handle('server:backup', async () => {
    const stamp = new Date().toISOString().slice(0, 10);
    const { canceled, filePath } = await dialog.showSaveDialog(launcher, {
      title: 'Save a backup of the database',
      defaultPath: `huntingbadguys-backup-${stamp}.sql`,
      filters: [{ name: 'SQL dump', extensions: ['sql'] }],
    });
    if (canceled || !filePath) return null;
    return { path: filePath, bytes: await server.backup(filePath) };
  });
  handle('server:remove', async (confirmation) => {
    if (confirmation !== 'DELETE') throw new Error('Type DELETE to confirm');
    appwindow.closeServer('local');
    await server.remove();
    store.set('mode', null);
    refreshTray();
    return true;
  });

  handle('client:check', async (input) => {
    const url = policy.normalizeServerUrl(input);
    const health = await Server.health(url, 6000);
    if (!health) throw new Error(`No Hunting Bad Guys server answered at ${url}. Check the address and that the server is running.`);
    return { url, version: health.version };
  });
  handle('client:add', (input, name) => {
    const url = policy.normalizeServerUrl(input);
    store.set('mode', 'client');
    return store.addClient({ id: policy.serverId(url), name: String(name || '').trim() || new URL(url).host, url });
  });
  handle('client:remove', (id) => store.removeClient(String(id)));
  handle('client:open', (id) => {
    const saved = store.get('clients').find((c) => c.id === String(id));
    if (!saved) throw new Error('This server is no longer saved');
    store.set('lastClient', saved.id);
    appwindow.openServer({ id: saved.id, url: saved.url, title: `${saved.name} - Hunting Bad Guys`, icon: ICON });
    return true;
  });
}

// ── Lifecycle ───────────────────────────────────────────────────────────────

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', createLauncher);
  app.whenReady().then(() => {
    store = new Store(app.getPath('userData'), safeStorage);
    server = new Server({
      resources: resourcesDir(),
      dataDir: path.join(app.getPath('userData'), 'server'),
      version: app.getVersion(),
      store,
    });
    Menu.setApplicationMenu(null);
    registerBridge();
    createLauncher();
    if (server.installed) createTray();
    app.on('activate', createLauncher);
  });
  // No remote content may ever get more than a plain web page gets.
  app.on('web-contents-created', (_event, contents) => {
    contents.on('will-attach-webview', (event) => event.preventDefault());
  });
  app.on('before-quit', () => {
    quitting = true;
  });
  app.on('window-all-closed', () => {
    // The server keeps running in Docker either way; the app itself only
    // stays alive for the tray icon.
    if (process.platform !== 'darwin' && !(tray && server && server.installed)) app.quit();
  });
}
