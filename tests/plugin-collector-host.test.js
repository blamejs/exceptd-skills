'use strict';

/** lib/plugin-collector-host.js: the module loader that a collector runs in. */

const test = require('node:test');
const assert = require('node:assert/strict');

const { createLoader, runJob } = require('../lib/plugin-collector-host.js');

test('createLoader() runs a file again after it failed', () => {
  const load = createLoader([
    { path: 'collectors/a.js', text: "let first; try { require('./b'); } catch (e) { first = e.message; } exports.first = first; exports.second = require('./b').ready;" },
    { path: 'collectors/b.js', text: "globalThis.__bCount = (globalThis.__bCount || 0) + 1; if (globalThis.__bCount === 1) throw new Error('not yet'); exports.ready = true;" },
  ]);
  try {
    assert.deepEqual(load('collectors/a.js'), { first: 'not yet', second: true });
  } finally {
    delete globalThis.__bCount;
  }
});

test('createLoader() serves the given text, built-in modules and nothing else', () => {
  const load = createLoader([
    { path: 'collectors/a.js', text: "exports.b = require('./lib/b'); exports.same = require('./lib/b.js') === exports.b; exports.fs = require('fs') === require('node:fs');" },
    { path: 'collectors/lib/b.js', text: "module.exports = { up: () => require('../a.js'), data: require('./c.json') };" },
    { path: 'collectors/lib/c.json', text: '{"n":1}' },
    { path: 'collectors/bad.js', text: "require('/etc/passwd');" },
  ]);
  const a = load('collectors/a.js');
  assert.equal(a.same, true);
  assert.equal(a.fs, true);
  assert.deepEqual(a.b.data, { n: 1 });
  assert.equal(a.b.up(), a);
  assert.throws(() => load('collectors/bad.js'), /collectors\/bad\.js cannot load "\/etc\/passwd"/);
});

test('runJob() passes the job to collect() and waits for its result', async () => {
  const job = (text) => ({ playbook_id: 'acme--x', entry: 'collectors/acme--x.js', sources: [{ path: 'collectors/acme--x.js', text }], cwd: '/scan', args: { a: 1 } });
  const result = await runJob(job("exports.playbook_id = 'acme--x'; exports.collect = async ({ cwd, args }) => ({ cwd, args });"));
  assert.deepEqual(result, { cwd: '/scan', args: { a: 1 } });
  await assert.rejects(runJob(job("exports.playbook_id = 'other';")), /does not export a collect function/);
  await assert.rejects(runJob(job("exports.playbook_id = 'other'; exports.collect = () => ({});")), /must export playbook_id "acme--x"/);
});
