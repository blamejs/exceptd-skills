'use strict';

/**
 * The child process that runs one plugin collector. lib/plugin-collector.js
 * starts it, writes the job as JSON to stdin and reads the result from
 * descriptor 3.
 *
 * The collector has every permission of the user who runs exceptd. The separate
 * process keeps its output and its changes to built-in objects out of the CLI
 * process. It does not restrict what the collector does.
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { isBuiltin } = require('module');

/**
 * A module loader over `sources`, [{ path, text }]. It compiles the given text
 * and does not read a plugin file from disk. `require` in a collector accepts
 * Node.js built-in modules and relative paths to other files in `sources`.
 */
function createLoader(sources) {
  const texts = new Map(sources.map((s) => [s.path, s.text]));
  const cache = new Map();

  const resolve = (from, request) => {
    const base = path.posix.join(path.posix.dirname(from), request);
    return [base, `${base}.js`, `${base}.json`, `${base}/index.js`].find((p) => texts.has(p)) || null;
  };

  const load = (file) => {
    const known = cache.get(file);
    if (known) return known.exports;
    const module = { exports: {}, id: file, filename: file };
    // The entry is cached before the file runs, so a circular require gets the
    // exports so far, and removed when the file fails, so a later require runs it again.
    cache.set(file, module);
    try {
      return run(file, module);
    } catch (e) {
      cache.delete(file);
      throw e;
    }
  };

  const run = (file, module) => {
    if (file.endsWith('.json')) {
      module.exports = JSON.parse(texts.get(file));
      return module.exports;
    }
    const requireFrom = (request) => {
      if (typeof request === 'string' && isBuiltin(request)) return require(request);
      const target = typeof request === 'string' && /^\.{1,2}\//.test(request) ? resolve(file, request) : null;
      if (target === null) {
        throw new Error(`${file} cannot load "${request}". A collector can load Node.js built-in modules, and the .js and .json files under collectors/ that were recorded when the plugin was turned on.`);
      }
      return load(target);
    };
    vm.compileFunction(texts.get(file), ['exports', 'require', 'module'], { filename: file })
      .call(module.exports, module.exports, requireFrom, module);
    return module.exports;
  };
  return load;
}

/** Runs the collector of a job: { playbook_id, entry, sources, cwd, args }. */
async function runJob(job) {
  const collector = createLoader(job.sources)(job.entry);
  if (!collector || typeof collector.collect !== 'function') throw new Error(`${job.entry} does not export a collect function.`);
  if (collector.playbook_id !== job.playbook_id) throw new Error(`${job.entry} must export playbook_id "${job.playbook_id}".`);
  return collector.collect({ cwd: job.cwd, env: process.env, args: job.args });
}

function writeResult(result) {
  const buffer = Buffer.from(JSON.stringify(result));
  for (let at = 0; at < buffer.length;) {
    try {
      at += fs.writeSync(3, buffer, at);
    } catch (e) {
      if (e.code !== 'EAGAIN') throw e;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    }
  }
}

async function main() {
  try {
    const submission = await runJob(JSON.parse(fs.readFileSync(0, 'utf8')));
    writeResult({ submission });
  } catch (e) {
    writeResult({ error: String((e && e.message) || e) });
  }
  // A timer or a socket that the collector left open must not keep the process alive.
  process.exit(0);
}

if (require.main === module) main();

module.exports = { createLoader, runJob };
