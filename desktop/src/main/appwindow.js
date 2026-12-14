'use strict';
/* The window that shows a server. It is treated as untrusted web content:
   no Node, no preload, its own storage, and it cannot leave its server. */

const { BrowserWindow, session, shell } = require('electron');
const path = require('node:path');

const policy = require('./policy');

const open = new Map(); // server id -> BrowserWindow

const WEB_PREFS = {
  nodeIntegration: false,
  contextIsolation: true,
  sandbox: true,
  webSecurity: true,
  spellcheck: false,
};

function lockDown(contents, serverUrl) {
  // Leaving the server: hand ordinary web links to the system browser.
  contents.on('will-navigate', (event, target) => {
    if (policy.isSameServer(serverUrl, target)) return;
    event.preventDefault();
    if (policy.isExternalWebLink(target)) shell.openExternal(target);
  });
  contents.on('will-redirect', (event, target) => {
    if (!policy.isSameServer(serverUrl, target)) event.preventDefault();
  });
  // New windows: pages of the server replace the current one; only the
  // documents the app builds on the fly (blob: and blank pop-ups it fills)
  // get a window; everything else goes to the system browser.
  contents.setWindowOpenHandler(({ url }) => {
    if (policy.isAppPage(serverUrl, url)) {
      // Any page of the server (feeds, blog, admin, API reference): stay in
      // this window.
      contents.loadURL(url);
      return { action: 'deny' };
    }
    if (policy.isSameServer(serverUrl, url)) {
      return {
        action: 'allow',
        overrideBrowserWindowOptions: {
          width: 1280,
          height: 860,
          autoHideMenuBar: true,
          // Same restrictions as the main window; the session (and so the
          // sign-in) is inherited from the window that opened it.
          webPreferences: { ...WEB_PREFS },
        },
      };
    }
    if (policy.isExternalWebLink(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  // Pages with no link back to the app (API reference, raw exports) get one.
  // It is plain page content: a fixed link, no access to anything.
  contents.on('did-finish-load', () => {
    if (!policy.needsBackButton(serverUrl, contents.getURL())) return;
    contents
      .executeJavaScript(
        `(() => {
          if (document.getElementById('hbg-desktop-back') || !document.body) return;
          const a = document.createElement('a');
          a.id = 'hbg-desktop-back';
          a.href = '/app';
          a.textContent = 'Back to the app';
          a.style.cssText = 'position:fixed;left:16px;bottom:16px;z-index:2147483647;background:#111827;color:#fff;'
            + 'font:600 13px system-ui,sans-serif;padding:9px 14px;border-radius:8px;text-decoration:none;'
            + 'box-shadow:0 6px 20px rgba(0,0,0,.25)';
          document.body.appendChild(a);
        })()`,
      )
      .catch(() => {});
  });
  // No toolbar here, so Alt+Left / Alt+Right move through the pages visited.
  contents.on('before-input-event', (event, input) => {
    if (input.type !== 'keyDown' || !input.alt || input.control || input.meta) return;
    const history = contents.navigationHistory;
    if (input.key === 'ArrowLeft' && history.canGoBack()) {
      event.preventDefault();
      history.goBack();
    } else if (input.key === 'ArrowRight' && history.canGoForward()) {
      event.preventDefault();
      history.goForward();
    }
  });
  contents.on('did-create-window', (child) => lockDown(child.webContents, serverUrl));
  contents.on('will-attach-webview', (event) => event.preventDefault());
}

function openServer({ id, url, title, icon }) {
  const existing = open.get(id);
  if (existing && !existing.isDestroyed()) {
    existing.show();
    existing.focus();
    return existing;
  }
  const partition = `persist:server-${id}`;
  const ses = session.fromPartition(partition);
  // A web page gets no device access. Copying to the clipboard is the only
  // capability the app uses.
  ses.setPermissionRequestHandler((_wc, permission, callback) => {
    callback(permission === 'clipboard-sanitized-write');
  });
  ses.setPermissionCheckHandler((_wc, permission) => permission === 'clipboard-sanitized-write');

  const win = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 900,
    minHeight: 600,
    title: title || 'Hunting Bad Guys',
    icon,
    autoHideMenuBar: true,
    backgroundColor: '#ffffff',
    webPreferences: { ...WEB_PREFS, partition },
  });
  lockDown(win.webContents, url);
  win.loadURL(url + '/app');
  win.webContents.on('did-fail-load', (_e, code, description, failedUrl, isMainFrame) => {
    if (!isMainFrame || code === -3) return; // -3: navigation replaced by another one
    win.loadFile(path.join(__dirname, '..', 'renderer', 'unreachable.html'), {
      query: { url, reason: description },
    });
  });
  // Mouse back / forward buttons (Windows and Linux).
  win.on('app-command', (_event, command) => {
    const history = win.webContents.navigationHistory;
    if (command === 'browser-backward' && history.canGoBack()) history.goBack();
    else if (command === 'browser-forward' && history.canGoForward()) history.goForward();
  });
  win.on('closed', () => open.delete(id));
  open.set(id, win);
  return win;
}

function closeServer(id) {
  const win = open.get(id);
  if (win && !win.isDestroyed()) win.close();
}

module.exports = { openServer, closeServer, WEB_PREFS };
