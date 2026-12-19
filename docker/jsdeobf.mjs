// JavaScript deobfuscation runner: `node jsdeobf.mjs <file> <sandbox|static>`.
// Prints one JSON object. The script under analysis is parsed and rewritten as
// a syntax tree by webcrack; it is never run as a program.
//
// In "sandbox" mode webcrack may evaluate ONE thing: the obfuscator's own
// string table and decoder functions, so the hidden strings can be put back.
// That code runs in a separate V8 isolate (isolated-vm) that has no access to
// Node, files, network, timers, the process or this script's objects, with a
// memory cap, a time cap per call and a cap on the number of calls. In
// "static" mode nothing of the sample is evaluated at all.
import { readFileSync } from 'node:fs';

const [, , file, mode] = process.argv;
const MAX_CALLS = 400;          // evaluations allowed for one script
const CALL_TIMEOUT_MS = 4000;
const ISOLATE_MEMORY_MB = 96;
const MAX_MODULES = 300;
const MAX_MODULE_CHARS = 200_000;

const stats = { calls: 0, failed: 0, refused: 0 };

async function makeSandbox() {
  const ivm = (await import('isolated-vm')).default;
  return async (code) => {
    if (stats.calls >= MAX_CALLS) { stats.refused++; throw new Error('sandbox call limit reached'); }
    stats.calls++;
    // A fresh isolate per call: nothing survives from one evaluation to the next.
    const isolate = new ivm.Isolate({
      memoryLimit: ISOLATE_MEMORY_MB,
      onCatastrophicError: () => { process.exit(70); },
    });
    try {
      const context = await isolate.createContext();   // empty global: plain ECMAScript only
      return await context.eval(code, { timeout: CALL_TIMEOUT_MS, copy: true, filename: 'file:///sample.js' });
    } catch (err) {
      stats.failed++;
      throw err;
    } finally {
      if (!isolate.isDisposed) isolate.dispose();
    }
  };
}

function out(obj) { process.stdout.write(JSON.stringify(obj)); }

try {
  const source = readFileSync(file, 'utf8');
  const { webcrack } = await import('webcrack');
  const sandbox = mode === 'sandbox' ? await makeSandbox() : null;
  const result = await webcrack(source, {
    jsx: false, mangle: false, unpack: true, unminify: true, deobfuscate: true, sandbox,
  });
  const modules = [];
  let bundleType = null, moduleCount = 0;
  if (result.bundle) {
    bundleType = String(result.bundle.type || 'bundle');
    moduleCount = result.bundle.modules.size;
    for (const mod of result.bundle.modules.values()) {
      if (modules.length >= MAX_MODULES) break;
      let code = '';
      try { code = String(mod.code ?? ''); } catch { code = ''; }
      modules.push({
        path: String(mod.path || mod.id).slice(0, 300),
        entry: !!mod.isEntry,
        truncated: code.length > MAX_MODULE_CHARS,
        source: code.slice(0, MAX_MODULE_CHARS),
      });
    }
  }
  out({ ok: true, code: result.code, bundle: bundleType, module_count: moduleCount, modules, sandbox: mode === 'sandbox', ...stats });
} catch (err) {
  out({ ok: false, error: String(err && err.message || err).slice(0, 400), sandbox: mode === 'sandbox', ...stats });
  process.exitCode = 1;
}
