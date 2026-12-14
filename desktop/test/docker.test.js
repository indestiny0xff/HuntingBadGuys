'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const docker = require('../src/main/docker');
const net = require('node:net');
const { Server } = require('../src/main/server');
const { Store } = require('../src/main/store');

test('engine errors are told apart', () => {
  assert.equal(docker.classifyDaemonError('permission denied while trying to connect to the Docker daemon socket'), 'permission');
  assert.equal(docker.classifyDaemonError('Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?'), 'stopped');
  assert.equal(docker.classifyDaemonError('error during connect: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.'), 'stopped');
  assert.equal(docker.classifyDaemonError('something else entirely'), 'unknown');
});

test('compose is always called with a fixed project and explicit files', () => {
  const args = docker.composeArgs({ envFile: '/d/.env', composeFile: '/d/docker-compose.yml' }, ['up', '-d', '--no-build']);
  assert.deepEqual(args, ['compose', '-p', 'huntingbadguys-desktop', '--env-file', '/d/.env', '-f', '/d/docker-compose.yml', 'up', '-d', '--no-build']);
});

test('service state is read from both shapes of compose ps output', () => {
  const lines = '{"Service":"app","State":"running","Health":"healthy"}\n{"Service":"db","State":"running","Health":"healthy"}\n';
  assert.deepEqual(docker.parsePs(lines).map((s) => s.service + ':' + s.state), ['app:running', 'db:running']);
  const array = '[{"Service":"caddy","State":"exited","Health":""}]';
  assert.deepEqual(docker.parsePs(array), [{ service: 'caddy', state: 'exited', health: '' }]);
  assert.deepEqual(docker.parsePs('not json\n\n'), []);
});

test('settings survive a restart and secrets never hit the disk in clear', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hbg-store-'));
  // Stand-in for Electron safeStorage: reversible, but not the plain text.
  const safe = {
    isEncryptionAvailable: () => true,
    encryptString: (s) => Buffer.from(s).map((b) => b ^ 0x5a),
    decryptString: (b) => Buffer.from(b).map((x) => x ^ 0x5a).toString(),
  };
  const store = new Store(dir, safe);
  store.set('mode', 'server');
  assert.equal(store.setSecrets({ adminPassword: 'hunter2-secret' }), true);
  store.addClient({ id: 'a', name: 'Team', url: 'http://10.0.0.5:8457' });
  const onDisk = fs.readFileSync(path.join(dir, 'settings.json'), 'utf8');
  assert.ok(!onDisk.includes('hunter2-secret'));
  const again = new Store(dir, safe);
  assert.equal(again.get('mode'), 'server');
  assert.deepEqual(again.getSecrets(), { adminPassword: 'hunter2-secret' });
  assert.equal(again.get('clients')[0].name, 'Team');
  assert.deepEqual(again.removeClient('a'), []);
  // Without a system secret store nothing is kept at all.
  const plain = new Store(dir, { isEncryptionAvailable: () => false });
  assert.equal(plain.setSecrets({ adminPassword: 'x' }), false);
  assert.equal(plain.getSecrets(), null);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a port something already listens on is never offered', async () => {
  const taken = net.createServer();
  await new Promise((resolve) => taken.listen(0, '127.0.0.1', resolve));
  const port = taken.address().port;
  assert.equal(await Server.portFree(port), false);
  await new Promise((resolve) => taken.close(resolve));
  assert.equal(await Server.portFree(port), true);
});
