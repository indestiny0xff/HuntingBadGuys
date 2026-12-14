'use strict';
/* macOS: the installers are not signed with a developer certificate, but an
   Apple Silicon Mac refuses to start a binary that carries no signature at
   all. An ad-hoc signature (no identity, no cost) is enough for the system to
   run it after the usual first-launch confirmation. */

const { execFileSync } = require('node:child_process');
const path = require('node:path');

exports.default = async function afterPack(context) {
  if (context.electronPlatformName !== 'darwin') return;
  const app = path.join(context.appOutDir, `${context.packager.appInfo.productFilename}.app`);
  execFileSync('codesign', ['--force', '--deep', '--sign', '-', app], { stdio: 'inherit' });
};
