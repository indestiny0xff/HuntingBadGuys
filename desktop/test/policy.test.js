'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');

const policy = require('../src/main/policy');

test('typed addresses become a clean server origin', () => {
  const cases = {
    '192.168.1.20:8457': 'http://192.168.1.20:8457',
    ' http://192.168.1.20:8457/app?x=1 ': 'http://192.168.1.20:8457',
    'hunt.example.com': 'https://hunt.example.com',
    'https://hunt.example.com/login': 'https://hunt.example.com',
    'localhost:8457': 'http://localhost:8457',
    'server:9000': 'http://server:9000',
    '10.0.0.5': 'http://10.0.0.5',
  };
  for (const [input, expected] of Object.entries(cases)) assert.equal(policy.normalizeServerUrl(input), expected, input);
});

test('anything that is not a plain web address is refused', () => {
  for (const bad of ['', '   ', 'file:///etc/passwd', 'javascript://alert(1)', 'ftp://host', 'http://user:pw@host', 'x'.repeat(400), 'http://']) {
    assert.throws(() => policy.normalizeServerUrl(bad), Error, bad);
  }
});

test('a server window stays on its own server', () => {
  const server = 'http://192.168.1.20:8457';
  for (const ok of [server + '/app', server + '/admin#access', 'blob:' + server + '/3f2a-11', 'about:blank']) {
    assert.equal(policy.isSameServer(server, ok), true, ok);
  }
  for (const no of ['http://192.168.1.20:9999/app', 'https://192.168.1.20:8457/app', 'http://evil.example/app', 'file:///C:/Windows/win.ini',
    'javascript:alert(1)', 'blob:http://evil.example/1', 'data:text/html,<b>x</b>', 'http://192.168.1.20.evil.example:8457/', 'not a url']) {
    assert.equal(policy.isSameServer(server, no), false, no);
  }
});

test('only ordinary web links are handed to the system browser', () => {
  assert.equal(policy.isExternalWebLink('https://docs.docker.com/'), true);
  for (const no of ['file:///etc/passwd', 'ms-settings:', 'javascript:alert(1)', 'smb://host/share', 'nonsense']) {
    assert.equal(policy.isExternalWebLink(no), false, no);
  }
});

test('server ids are stable and safe to use as a storage name', () => {
  assert.equal(policy.serverId('http://192.168.1.20:8457'), 'http-192-168-1-20-8457');
  assert.equal(policy.serverId('https://Hunt.Example.com'), 'https-hunt-example-com');
  assert.match(policy.serverId('http://[::1]:8457'), /^[a-z0-9-]+$/);
});

test('only a strictly newer release is offered as an update', () => {
  assert.equal(policy.isNewerVersion('1.3.1', '1.3.0'), true);
  assert.equal(policy.isNewerVersion('v1.10.0', '1.9.9'), true);
  assert.equal(policy.isNewerVersion('1.2.0', '1.3.0'), false);
  assert.equal(policy.isNewerVersion('1.3.0', '1.3.0'), false);
  assert.equal(policy.isNewerVersion('1.3.0', '1.3.0-rc.1'), true);
  assert.equal(policy.isNewerVersion('1.3.0-rc.1', '1.3.0'), false);
  assert.equal(policy.isNewerVersion('', '1.3.0'), false);
  assert.equal(policy.isNewerVersion('latest', '1.3.0'), false);
});
