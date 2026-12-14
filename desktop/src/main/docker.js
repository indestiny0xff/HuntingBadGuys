'use strict';
/* Talks to Docker. Every call uses execFile/spawn with an argument array:
   nothing a person types is ever passed through a shell. */

const { execFile, spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const PROJECT = 'huntingbadguys-desktop';

function run(file, args, { timeout = 30000, input } = {}) {
  return new Promise((resolve) => {
    const child = execFile(
      file,
      args,
      { timeout, windowsHide: true, maxBuffer: 64 * 1024 * 1024 },
      (error, stdout, stderr) => {
        resolve({
          ok: !error,
          code: error ? (typeof error.code === 'number' ? error.code : -1) : 0,
          missing: Boolean(error && error.code === 'ENOENT'),
          stdout: String(stdout || ''),
          stderr: String(stderr || ''),
        });
      },
    );
    if (input !== undefined && child.stdin) child.stdin.end(input);
  });
}

/* Why the engine did not answer, from its error text. */
function classifyDaemonError(stderr) {
  const text = String(stderr || '').toLowerCase();
  if (text.includes('permission denied')) return 'permission';
  if (
    text.includes('cannot connect') ||
    text.includes('is the docker daemon running') ||
    text.includes('error during connect') ||
    text.includes('failed to connect') ||
    text.includes('pipe') ||
    text.includes('no such file or directory')
  ) {
    return 'stopped';
  }
  return 'unknown';
}

/* What state is Docker in on this machine?
   state: missing | no-compose | stopped | permission | error | ready */
async function detect() {
  const version = await run('docker', ['--version'], { timeout: 10000 });
  if (version.missing || !version.ok) return { state: 'missing' };
  const compose = await run('docker', ['compose', 'version', '--short'], { timeout: 10000 });
  if (!compose.ok) return { state: 'no-compose', docker: version.stdout.trim() };
  const info = await run('docker', ['info', '--format', '{{.ServerVersion}}'], { timeout: 20000 });
  if (!info.ok || !info.stdout.trim()) {
    const why = classifyDaemonError(info.stderr);
    return {
      state: why === 'unknown' ? 'error' : why,
      docker: version.stdout.trim(),
      detail: info.stderr.trim().split('\n').pop() || '',
    };
  }
  return {
    state: 'ready',
    docker: version.stdout.trim(),
    compose: compose.stdout.trim(),
    engine: info.stdout.trim(),
  };
}

/* Launch Docker Desktop where there is one to launch. */
function startDesktop() {
  if (process.platform === 'win32') {
    const candidates = [
      path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Docker', 'Docker', 'Docker Desktop.exe'),
      path.join(process.env.LOCALAPPDATA || '', 'Docker', 'Docker Desktop.exe'),
    ];
    const exe = candidates.find((p) => p && fs.existsSync(p));
    if (!exe) return false;
    spawn(exe, [], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    return true;
  }
  if (process.platform === 'darwin') {
    spawn('open', ['-a', 'Docker'], { detached: true, stdio: 'ignore' }).unref();
    return true;
  }
  return false; // Linux: the engine is a system service, started by the administrator
}

function composeArgs({ envFile, composeFile }, args) {
  return ['compose', '-p', PROJECT, '--env-file', envFile, '-f', composeFile, ...args];
}

/* Run a compose command to the end and return its output. */
function compose(ctx, args, opts = {}) {
  return run('docker', composeArgs(ctx, args), { timeout: opts.timeout || 120000, input: opts.input });
}

/* Run a long compose command (pull, up), reporting each output line. */
function composeStream(ctx, args, onLine) {
  return new Promise((resolve) => {
    const child = spawn('docker', composeArgs(ctx, args), { windowsHide: true });
    let tail = '';
    const feed = (chunk) => {
      const text = tail + chunk.toString();
      const lines = text.split(/\r?\n|\r/);
      tail = lines.pop();
      for (const line of lines) if (line.trim()) onLine(line.trim());
    };
    child.stdout.on('data', feed);
    child.stderr.on('data', feed);
    child.on('error', (error) => resolve({ ok: false, code: -1, error: error.message }));
    child.on('close', (code) => {
      if (tail.trim()) onLine(tail.trim());
      resolve({ ok: code === 0, code });
    });
  });
}

async function imageExists(ref) {
  const out = await run('docker', ['image', 'inspect', ref, '--format', '{{.Id}}'], { timeout: 20000 });
  return out.ok && Boolean(out.stdout.trim());
}

/* Services of the project and their state, from `compose ps`. */
function parsePs(stdout) {
  const rows = [];
  for (const line of String(stdout).split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const parsed = JSON.parse(line);
      for (const item of Array.isArray(parsed) ? parsed : [parsed]) {
        rows.push({
          service: item.Service,
          state: item.State,
          health: item.Health || '',
        });
      }
    } catch {
      /* not a JSON line */
    }
  }
  return rows;
}

async function services(ctx) {
  const out = await compose(ctx, ['ps', '--all', '--format', 'json'], { timeout: 30000 });
  return out.ok ? parsePs(out.stdout) : [];
}

module.exports = {
  PROJECT,
  run,
  detect,
  classifyDaemonError,
  startDesktop,
  composeArgs,
  compose,
  composeStream,
  imageExists,
  parsePs,
  services,
};
