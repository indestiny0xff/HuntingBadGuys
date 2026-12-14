'use strict';
/* The only bridge the launcher page gets: a fixed list of named requests and
   two event feeds. No Node, no Electron object, no generic channel. */

const { contextBridge, ipcRenderer } = require('electron');

const REQUESTS = [
  'app:state', 'app:setMode', 'app:copy', 'app:checkUpdate', 'app:openReleases', 'app:shortcut', 'app:shortcutDismiss',
  'docker:detect', 'docker:start', 'docker:help',
  'server:install', 'server:status', 'server:start', 'server:stop', 'server:logs',
  'server:update', 'server:open', 'server:settings', 'server:checkSettings', 'server:configure', 'server:credentials', 'server:backup', 'server:remove',
  'client:check', 'client:add', 'client:remove', 'client:open',
];
const EVENTS = ['server:progress', 'server:changed'];

contextBridge.exposeInMainWorld('hbg', {
  /* Resolves with the value, rejects with a plain Error carrying the message. */
  async request(name, ...args) {
    if (!REQUESTS.includes(name)) throw new Error('Unknown request');
    const reply = await ipcRenderer.invoke(name, ...args);
    if (!reply || !reply.ok) throw new Error((reply && reply.error) || 'Something went wrong');
    return reply.value;
  },
  on(name, callback) {
    if (!EVENTS.includes(name) || typeof callback !== 'function') return;
    ipcRenderer.on(name, (_event, payload) => callback(payload));
  },
});
