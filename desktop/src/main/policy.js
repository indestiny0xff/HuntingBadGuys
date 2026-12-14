'use strict';
/* Address handling and navigation rules. Pure functions, unit-tested. */

/* Turn what a person typed or pasted into a server base URL.
   Accepts "192.168.1.20:8457", "http://host:8457/app", "hunt.example.com".
   Returns the origin only ("http://192.168.1.20:8457"). Throws on anything
   that is not a plain http(s) address. */
function normalizeServerUrl(input) {
  let text = String(input || '').trim();
  if (!text) throw new Error('Enter the address of the server');
  if (text.length > 300) throw new Error('That address is too long');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    // No scheme: a bare domain name is assumed to be HTTPS, anything with a
    // port or an IP address is a local-network server over HTTP.
    const bare = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(text) && !/^\d+\.\d+\.\d+\.\d+$/.test(text);
    text = (bare ? 'https://' : 'http://') + text;
  }
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new Error('That does not look like a server address');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Only http and https addresses are supported');
  }
  if (url.username || url.password) throw new Error('Do not put a password in the address');
  if (!url.hostname) throw new Error('That does not look like a server address');
  return url.origin;
}

function originOf(target) {
  try {
    // For blob: URLs this is the origin of the page that created the blob.
    const origin = new URL(target).origin;
    return origin === 'null' ? null : origin;
  } catch {
    return null;
  }
}

/* May the window showing `serverUrl` load `target`? Only its own origin
   (including blob: documents it created, used by the report and file
   viewers) and blank pop-ups it is about to fill. */
function isSameServer(serverUrl, target) {
  if (target === 'about:blank') return true;
  const origin = originOf(target);
  return origin !== null && origin === originOf(serverUrl);
}

/* Links that leave the server may only be handed to the system browser when
   they are ordinary web links. */
function isExternalWebLink(target) {
  try {
    const url = new URL(target);
    return url.protocol === 'https:' || url.protocol === 'http:';
  } catch {
    return false;
  }
}

/* A short, stable id for a saved server (session partition, settings key). */
function serverId(url) {
  return originOf(url).replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').toLowerCase().slice(0, 80);
}

/** True when release `latest` is strictly newer than `current` (x.y.z, optional -suffix).
    A pre-release counts as older than the same numbers without a suffix. */
function isNewerVersion(latest, current) {
  const parse = (value) => {
    const match = /^v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$/.exec(String(value || '').trim());
    return match ? { nums: [Number(match[1]), Number(match[2]), Number(match[3])], pre: Boolean(match[4]) } : null;
  };
  const a = parse(latest);
  const b = parse(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i += 1) {
    if (a.nums[i] !== b.nums[i]) return a.nums[i] > b.nums[i];
  }
  return b.pre && !a.pre;
}

module.exports = { normalizeServerUrl, originOf, isSameServer, isExternalWebLink, serverId, isNewerVersion };
