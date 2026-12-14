'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const shortcut = require('../src/main/shortcut');

function scratch() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hbg-shortcut-'));
  const source = path.join(dir, 'menu.desktop');
  const desktopDir = path.join(dir, 'Desktop');
  fs.writeFileSync(source, '[Desktop Entry]\nName=Hunting Bad Guys\nExec=huntingbadguys %U\nType=Application\n');
  fs.mkdirSync(desktopDir);
  return { dir, source, desktopDir };
}

test('the desktop shortcut is a copy of the menu entry', async () => {
  const { dir, source, desktopDir } = scratch();
  assert.deepEqual(shortcut.state({ source, desktopDir }), { available: true, exists: false });
  const target = await shortcut.create({ source, desktopDir });
  assert.equal(target, path.join(desktopDir, shortcut.ENTRY_NAME));
  assert.equal(fs.readFileSync(target, 'utf8'), fs.readFileSync(source, 'utf8'));
  assert.deepEqual(shortcut.state({ source, desktopDir }), { available: true, exists: true });
  fs.rmSync(dir, { recursive: true, force: true });
});

test('no desktop folder or no menu entry means no offer', async () => {
  const { dir, source, desktopDir } = scratch();
  assert.equal(shortcut.state({ source, desktopDir: path.join(dir, 'missing') }).available, false);
  assert.equal(shortcut.state({ source: path.join(dir, 'nope.desktop'), desktopDir }).available, false);
  assert.equal(shortcut.state({ source, desktopDir: '' }).available, false);
  await assert.rejects(shortcut.create({ source, desktopDir: path.join(dir, 'missing') }));
  fs.rmSync(dir, { recursive: true, force: true });
});
