'use strict';
/* Linux desktop shortcut. The .deb already adds the app to the applications
   menu and installs the `huntingbadguys` command; a package cannot put an
   icon on someone's desktop, so the app offers it on first start by copying
   its own menu entry there. */

const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');

const ENTRY_NAME = 'huntingbadguys.desktop';
const MENU_ENTRY = path.join('/usr/share/applications', ENTRY_NAME);

function isDir(dir) {
  try {
    return fs.statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

/** { available, exists }: available when there is a menu entry to copy and a desktop folder. */
function state({ source = MENU_ENTRY, desktopDir }) {
  const available = Boolean(desktopDir) && isDir(desktopDir) && fs.existsSync(source);
  return { available, exists: available && fs.existsSync(path.join(desktopDir, ENTRY_NAME)) };
}

/** Copies the menu entry to the desktop and marks it launchable. Returns its path. */
async function create({ source = MENU_ENTRY, desktopDir }) {
  if (!state({ source, desktopDir }).available) throw new Error('No desktop folder or menu entry was found on this system');
  const target = path.join(desktopDir, ENTRY_NAME);
  fs.copyFileSync(source, target);
  fs.chmodSync(target, 0o755);
  // GNOME and friends only start a desktop file the user trusts; without gio
  // the file manager asks once ("Allow launching") instead.
  await new Promise((resolve) => {
    execFile('gio', ['set', target, 'metadata::trusted', 'true'], { timeout: 5000 }, () => resolve());
  });
  return target;
}

module.exports = { ENTRY_NAME, MENU_ENTRY, state, create };
