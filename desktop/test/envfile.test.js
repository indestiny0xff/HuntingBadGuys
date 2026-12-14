'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const envfile = require('../src/main/envfile');

const TEMPLATE = fs.readFileSync(path.join(__dirname, '..', '..', '.env.example'), 'utf8');
const SECRETS = { HUNTER_JWT_SECRET: 'j'.repeat(64), POSTGRES_PASSWORD: 'pgpw', HUNTER_ADMIN_PASSWORD: 'adminpw', HUNTER_INVITE_CODE: 'invite' };
const base = { template: TEMPLATE, secrets: SECRETS, image: 'ghcr.io/x/y', version: '9.9.9', envPath: 'C:\\Users\\me\\data\\.env', lanIp: '192.168.1.20' };

test('secrets are long, random and different each time', () => {
  const a = envfile.generateSecrets(), b = envfile.generateSecrets();
  assert.equal(a.HUNTER_JWT_SECRET.length, 64);
  assert.ok(a.HUNTER_ADMIN_PASSWORD.length >= 20 && a.POSTGRES_PASSWORD.length >= 30);
  for (const key of Object.keys(a)) assert.notEqual(a[key], b[key]);
});

test('local install binds to this computer only', () => {
  const s = envfile.exposureSettings({ exposure: 'local', port: 8457 });
  assert.deepEqual(s, { SITE_ADDRESS: 'http://localhost', HUNTER_PUBLIC_URL: 'http://localhost:8457', HUNTER_PRODUCTION: 'false', HTTP_PORT: '8457', HTTPS_PORT: '8458', BIND_ADDR: '127.0.0.1' });
});

test('network install answers on the machine address for any host name', () => {
  const s = envfile.exposureSettings({ exposure: 'lan', port: 9000, lanIp: '10.0.0.5' });
  assert.equal(s.SITE_ADDRESS, ':80');
  assert.equal(s.HUNTER_PUBLIC_URL, 'http://10.0.0.5:9000');
  assert.equal(s.BIND_ADDR, '0.0.0.0');
  assert.throws(() => envfile.exposureSettings({ exposure: 'lan', port: 9000, lanIp: null }), /network address/);
});

test('domain install uses HTTPS on the standard ports', () => {
  const s = envfile.exposureSettings({ exposure: 'domain', domain: 'Hunt.Example.com' });
  assert.equal(s.SITE_ADDRESS, 'hunt.example.com');
  assert.equal(s.HUNTER_PUBLIC_URL, 'https://hunt.example.com');
  assert.equal(s.HUNTER_PRODUCTION, 'true');
  assert.equal(s.HTTPS_PORT, '443');
});

test('bad input is refused before anything is written', () => {
  for (const domain of ['', 'localhost', 'http://x.com', 'a b.com', 'x.com/path', 'x.com; rm -rf /', '-bad.com']) {
    assert.throws(() => envfile.exposureSettings({ exposure: 'domain', domain }), /valid domain/, domain);
  }
  for (const port of [80, 1023, 65536, 3.5, NaN, '8457']) {
    assert.throws(() => envfile.exposureSettings({ exposure: 'local', port }), /port/, String(port));
  }
  assert.throws(() => envfile.exposureSettings({ exposure: 'everyone', port: 8457 }), /Unknown exposure/);
  for (const adminUser of ['', 'ab', 'has space', 'x'.repeat(33), 'semi;colon', 'new\nline']) {
    assert.throws(() => envfile.serverEnv({ ...base, options: { exposure: 'local', port: 8457, adminUser } }), /administrator name/, adminUser);
  }
});

test('the generated file fills the real template in place', () => {
  const { text, publicUrl, values } = envfile.serverEnv({ ...base, options: { exposure: 'lan', port: 8457, adminUser: 'boss' } });
  const env = envfile.parseEnv(text);
  assert.equal(publicUrl, 'http://192.168.1.20:8457');
  assert.equal(env.HUNTER_ADMIN_USER, 'boss');
  assert.equal(env.HUNTER_ADMIN_PASSWORD, 'adminpw');
  assert.equal(env.HUNTER_JWT_SECRET, 'j'.repeat(64));
  assert.equal(env.POSTGRES_PASSWORD, 'pgpw');
  assert.equal(env.APP_IMAGE, 'ghcr.io/x/y');
  assert.equal(env.APP_VERSION, '9.9.9');
  assert.equal(env.BIND_ADDR, '0.0.0.0');
  assert.equal(env.ENV_FILE, 'C:/Users/me/data/.env');
  assert.equal(values.SITE_ADDRESS, ':80');
  // No placeholder from the template is left for a required secret.
  assert.ok(!/CHANGE_ME/.test(env.HUNTER_JWT_SECRET + env.POSTGRES_PASSWORD));
  // Each key is set exactly once, and the template's comments are kept.
  for (const key of ['HUNTER_JWT_SECRET', 'POSTGRES_PASSWORD', 'HTTP_PORT', 'APP_VERSION', 'SITE_ADDRESS']) {
    assert.equal(text.split('\n').filter((l) => l.startsWith(key + '=')).length, 1, key);
  }
  assert.ok(text.includes('# ── AI assistant (optional)'));
});

test('keys missing from a template are appended, values cannot inject lines', () => {
  const text = envfile.renderEnv('A=1\n# note\nB=2\n', { B: 'two', C: 'three' });
  assert.equal(text, 'A=1\n# note\nB=two\n\n# Added by the desktop app\nC=three\n');
  assert.throws(() => envfile.renderEnv('A=1\n', { A: 'x\nHUNTER_ADMIN_PASSWORD=owned' }), /line breaks/);
});

test('the network address is the first external IPv4', () => {
  const nets = { lo: [{ family: 'IPv4', internal: true, address: '127.0.0.1' }], eth: [{ family: 'IPv6', internal: false, address: 'fe80::1' }, { family: 'IPv4', internal: false, address: '192.168.7.3' }] };
  assert.equal(envfile.lanAddress(nets), '192.168.7.3');
  assert.equal(envfile.lanAddress({ lo: nets.lo }), null);
  // A self-assigned address helps nobody; a private one wins over a public one.
  const v4 = (address) => ({ family: 'IPv4', internal: false, address });
  assert.equal(envfile.lanAddress({ a: [v4('169.254.83.107')] }), null);
  assert.equal(envfile.lanAddress({ a: [v4('169.254.83.107')], b: [v4('203.0.113.9')], c: [v4('172.20.1.4')] }), '172.20.1.4');
  assert.equal(envfile.lanAddress({ a: [v4('172.32.0.1')] }), '172.32.0.1');
});

const ADV_TEMPLATE = [
  '# Name shown in the interface.',
  'HUNTER_APP_NAME=Hunting Bad Guys',
  '',
  '# Secret that signs sessions.',
  'HUNTER_JWT_SECRET=CHANGE_ME',
  '# Mail server.',
  '# Leave empty to turn mail off.',
  'HUNTER_SMTP_HOST=',
  'HUNTER_SMTP_PASSWORD=',
  'HTTP_PORT=80',
  '',
].join('\n');

test('advanced settings list what may be edited, with help and current values', () => {
  const list = envfile.listSettings(ADV_TEMPLATE, 'HUNTER_SMTP_HOST=mail.example.com\nHUNTER_FUTURE_OPTION=1\nHUNTER_JWT_SECRET=abc\n');
  const byKey = Object.fromEntries(list.map((item) => [item.key, item]));
  assert.deepEqual(list.slice(0, 3).map((item) => item.key), ['HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY']);
  assert.equal(byKey.HTTP_PROXY.group, 'Outbound proxy');
  assert.equal(byKey.HUNTER_APP_NAME.value, 'Hunting Bad Guys');
  assert.equal(byKey.HUNTER_APP_NAME.help, 'Name shown in the interface.');
  assert.equal(byKey.HUNTER_SMTP_HOST.value, 'mail.example.com');
  assert.equal(byKey.HUNTER_SMTP_HOST.help, 'Mail server. Leave empty to turn mail off.');
  assert.equal(byKey.HUNTER_SMTP_PASSWORD.secret, true);
  assert.equal(byKey.HUNTER_FUTURE_OPTION.custom, true);
  // Managed by the app: never offered.
  assert.equal(byKey.HUNTER_JWT_SECRET, undefined);
  assert.equal(byKey.HTTP_PORT, undefined);
});

test('advanced settings refuse managed, unknown and malformed values', () => {
  assert.throws(() => envfile.cleanSettings({ HUNTER_JWT_SECRET: 'x' }, ADV_TEMPLATE), /set by the app/);
  assert.throws(() => envfile.cleanSettings({ POSTGRES_PASSWORD: 'x' }, ADV_TEMPLATE), /set by the app/);
  assert.throws(() => envfile.cleanSettings({ PATH: '/tmp' }, ADV_TEMPLATE), /not a setting/);
  assert.throws(() => envfile.cleanSettings({ 'HUNTER_X=1\nHUNTER_JWT_SECRET': 'x' }, ADV_TEMPLATE), /not a setting/);
  assert.throws(() => envfile.cleanSettings({ HUNTER_APP_NAME: 'a\nHUNTER_JWT_SECRET=x' }, ADV_TEMPLATE), /line breaks/);
  assert.throws(() => envfile.cleanSettings({ HTTP_PROXY: 'proxy:3128' }, ADV_TEMPLATE), /must look like/);
  assert.deepEqual(envfile.cleanSettings(null, ADV_TEMPLATE), {});
  assert.deepEqual(envfile.cleanSettings({ HUNTER_FUTURE_OPTION: ' 1 ' }, ADV_TEMPLATE), { HUNTER_FUTURE_OPTION: '1' });
});

test('a proxy keeps the internal hosts out of it', () => {
  const out = envfile.cleanSettings({ HTTP_PROXY: 'http://proxy.example.com:3128', NO_PROXY: 'intranet.example.com' }, ADV_TEMPLATE);
  assert.equal(out.NO_PROXY, 'intranet.example.com,localhost,127.0.0.1,app,db');
  const text = envfile.renderEnv(ADV_TEMPLATE, out);
  assert.match(text, /^HTTP_PROXY=http:\/\/proxy\.example\.com:3128$/m);
  assert.match(text, /^HUNTER_JWT_SECRET=CHANGE_ME$/m);
});
