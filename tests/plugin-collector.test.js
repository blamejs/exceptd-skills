'use strict';

/** lib/plugin-collector.js: the permission, the separate process, and what a collector can return. */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { makeSandbox, collectorSource } = require('./_helpers/sample-plugin.js');

const box = makeSandbox();
Object.assign(process.env, box.env);
process.chdir(box.work);

const plugins = require('../lib/plugins.js');
const pluginCli = require('../lib/plugin-cli.js');
const { collect, checkSubmission, oneLineText } = require('../lib/plugin-collector.js');

const ID = 'acme--bucket-exposure';
let count = 0;

function command(args) {
  let body = null;
  pluginCli.run(args, { pretty: false, emit: (b) => { body = b; }, emitError: (error) => { body = { ok: false, error }; } });
  assert.equal(body.ok, true, JSON.stringify(body.errors || body.error));
  return body;
}

/** Turns on a plugin with this collector source, allows its collectors and runs it. */
function runSource(options, { files = {}, edit, ...limits } = {}) {
  if (plugins.record().plugins.length) command({ _: ['disable', 'acme'] });
  const dir = box.plugin({ dir: `acme-${++count}`, collector: typeof options === 'string' ? options : collectorSource(options), files, edit });
  const { digest } = command({ _: ['enable', dir] });
  command({ _: ['allow-collectors', 'acme'], digest });
  return collect(ID, { cwd: box.work, quiet: true, ...limits });
}

test('a collector gets cwd, env and args, and its own helper files', () => {
  const { submission, plugin } = runSource({
    topLevel: "const helper = require('./lib/helper'); const data = require('./lib/data.json'); const { sep } = require('node:path');",
    body: 'return { signals: { cwd, air: env.EXCEPTD_AIR_GAP, flag: args.flag, helper: helper(data.n), sep } };',
  }, { files: { 'collectors/lib/helper.js': 'module.exports = (n) => n + 1;\n', 'collectors/lib/data.json': '{"n": 41}' }, args: { flag: 'x' }, airGap: true });
  assert.deepEqual(submission, { signals: { cwd: box.work, air: '1', flag: 'x', helper: 42, sep: path.sep } });
  assert.equal(plugin.id, 'acme');
  assert.equal(plugin.signed_by_exceptd, false);
});

test('collect() does not load a plugin inside the directory it scans, and only for that call', () => {
  if (plugins.record().plugins.length) command({ _: ['disable', 'acme'] });
  const scan = box.at(`scan-${++count}`);
  const dir = box.plugin({ dir: path.relative(box.root, path.join(scan, 'acme')), collector: collectorSource({ body: 'return { signals: { ran: true } };' }) });
  const { digest } = command({ _: ['enable', dir] });
  command({ _: ['allow-collectors', 'acme'], digest });
  assert.throws(() => collect(ID, { cwd: scan, quiet: true }));
  assert.throws(() => collect(ID, { quiet: true }), /needs the directory to scan in cwd/);
  assert.deepEqual(collect(ID, { cwd: box.work, quiet: true }).submission, { signals: { ran: true } });
});

test('a collector runs offline when its own playbook or the environment requires it', (t) => {
  const before = process.env.EXCEPTD_AIR_GAP;
  delete process.env.EXCEPTD_AIR_GAP;
  t.after(() => { if (before === undefined) delete process.env.EXCEPTD_AIR_GAP; else process.env.EXCEPTD_AIR_GAP = before; });
  const source = { body: 'return { signals: { air: env.EXCEPTD_AIR_GAP || null } };' };
  const offline = runSource(source, { edit: (p) => { p._meta.air_gap_mode = true; } });
  assert.deepEqual([offline.submission.signals.air, offline.airGap], ['1', true]);
  const online = runSource(source);
  assert.deepEqual([online.submission.signals.air, online.airGap], [null, false]);
  process.env.EXCEPTD_AIR_GAP = '1';
  const inherited = runSource(source);
  assert.deepEqual([inherited.submission.signals.air, inherited.airGap], ['1', true]);
});

test('a program that a collector starts by name is not taken from the working directory on Windows', (t) => {
  const name = 'NoDefaultCurrentDirectoryInExePath';
  const before = process.env[name];
  delete process.env[name];
  t.after(() => { if (before !== undefined) process.env[name] = before; });
  const { submission } = runSource({ body: `return { signals: { value: process.env.${name} } };` });
  assert.equal(submission.signals.value, '1');
});

test('an async collector and a large result', () => {
  const { submission } = runSource({ body: "return new Promise((resolve) => setTimeout(() => resolve({ signals: { big: 'x'.repeat(3 * 1024 * 1024) } }), 10));" });
  assert.equal(submission.signals.big.length, 3 * 1024 * 1024);
});

test('a collector that leaves a timer running still ends', () => {
  const started = Date.now();
  runSource({ body: 'setInterval(() => {}, 1000); return { signals: {} };' }, { timeout: 60000 });
  assert.ok(Date.now() - started < 30000);
});

test('each failure of a collector has its own error', () => {
  const fails = (source, pattern, limits) => assert.throws(() => runSource(source, limits), (e) => { assert.match(e.message, pattern); return true; });
  fails({ body: 'return 5;' }, /did not return an object/);
  fails({ body: 'return undefined;' }, /did not return an object/);
  fails({ body: 'return [];' }, /did not return an object/);
  for (const key of ['verb', 'playbook_id', 'plugin', 'ok', 'air_gap_mode']) {
    fails({ body: `return { ${key}: true };` }, new RegExp(`returned the field "${key}", which is not accepted`)); // allow:dynamic-regex — the keys are the literals above
  }
  fails({ body: 'return { artifacts: [] };' }, /returned artifacts that is not an object/);
  fails({ body: 'return { artifacts: { a: 1 } };' }, /an artifact that is not an object/);
  fails({ body: 'return { artifacts: { a: { value: "x" } } };' }, /the artifact "a" without captured/);
  fails({ body: 'return { artifacts: { a: { captured: "false" } } };' }, /the artifact "a" without captured/);
  fails({ body: 'return { artifacts: { a: { captured: false, reason: " " } } };' }, /the artifact "a" with captured: false and no reason/);
  for (const locations of ['"a.js"', '[1]', '[{}]', '[{ uri: "a.js", startLine: 0 }]']) {
    fails({ body: `return { evidence_locations: { leak: ${locations} } };` }, /evidence_locations for "leak" that is not an array of paths/);
  }
  fails({ body: 'return { collector_errors: {} };' },/collector_errors that is not an array/);
  fails({ body: 'return { signals: JSON.parse(\'{"__proto__":{"x":1}}\') };' }, /returned the key "__proto__"/);
  fails({ body: 'process.exit(0);' }, /ended without a result \(exit code 0\)/);
  fails({ body: 'process.exit(7);' }, /ended without a result \(exit code 7\)/);
  fails({ body: "throw new Error('broken ' + String.fromCharCode(27));" }, /failed: broken <U\+001B>/);
  fails({ topLevel: 'syntax error here' }, /failed: /);
  fails({ body: 'for (;;) {}' }, /did not finish in 1\.5 seconds and was stopped/, { timeout: 1500 });
  fails({ body: "return { signals: { big: 'x'.repeat(33 * 1024 * 1024) } };" }, /returned more than 33554432 bytes and was stopped/);
  fails({ topLevel: "require('left-pad');" }, /cannot load "left-pad"/);
  fails({ topLevel: "require('../exceptd-plugin.json');" }, /cannot load "\.\.\/exceptd-plugin\.json"/);
  fails({ topLevel: "require('./lib/missing');" }, /cannot load "\.\/lib\/missing"/);
  fails(`module.exports = { playbook_id: 'secrets', collect() { return {}; } };\n`, /must export playbook_id "acme--bucket-exposure"/);
  fails(`module.exports = { playbook_id: '${ID}' };\n`, /does not export a collect function/);
});

test('a collector that changes built-in objects does not change them here', () => {
  runSource({ topLevel: 'Object.prototype.polluted = 1; JSON.parse = () => ({});', body: 'return { signals: {} };' });
  assert.equal({}.polluted, undefined);
  assert.deepEqual(JSON.parse('{"a":1}'), { a: 1 });
});

test('a collector that was not allowed does not run', () => {
  const marker = box.at('marker');
  if (plugins.record().plugins.length) command({ _: ['disable', 'acme'] });
  command({ _: ['enable', box.plugin({ dir: 'marked', collector: collectorSource({ topLevel: `require('fs').writeFileSync(${JSON.stringify(marker)}, 'ran');` }) })] });
  assert.throws(() => collect(ID, { cwd: box.work, quiet: true }), { code: 'EXCEPTD_COLLECTORS_NOT_ALLOWED', message: /exceptd plugin allow-collectors acme/ });
  assert.equal(fs.existsSync(marker), false);
});

test('a collector can return where it found a hit', () => {
  const { submission } = runSource({ body: 'return { evidence_locations: { leak: ["a.js", { uri: "b.js", startLine: 3 }] }, artifacts: { a: { captured: false, reason: "no file" } } };' });
  assert.deepEqual(submission.evidence_locations, { leak: ['a.js', { uri: 'b.js', startLine: 3 }] });
});

test('a permission that another process withdrew stops the next run', () => {
  runSource({ body: 'return { signals: {} };' });
  const text = fs.readFileSync(box.record, 'utf8');
  const doc = JSON.parse(text);
  doc.plugins[0].collectors_allowed = null;
  // The record changes on disk only. This process still has the old one in memory.
  fs.writeFileSync(box.record, JSON.stringify(doc));
  assert.throws(() => collect(ID, { cwd: box.work, quiet: true }), { code: 'EXCEPTD_COLLECTORS_NOT_ALLOWED' });
  fs.writeFileSync(box.record, text);
  assert.deepEqual(collect(ID, { cwd: box.work, quiet: true }).submission, { signals: {} });
});

test('text output of a submission is one line per field', () => {
  const esc = String.fromCharCode(27);
  const text = oneLineText({ artifacts: { [`a${esc}`]: { value: `one\ntwo${esc}[31m`, captured: true }, b: { value: 5 } }, collector_errors: [{ reason: 'x\r\ny' }] });
  assert.deepEqual(text, { artifacts: { a: { value: 'one two[31m', captured: true }, b: { value: '5' } }, collector_errors: [{ reason: 'x y' }] });
  // An artifact value is any JSON, so it can have an `artifacts` key of its own.
  assert.deepEqual(oneLineText({ artifacts: { a: { value: { artifacts: { n: null } } } } }), { artifacts: { a: { value: '{"artifacts":{"n":null}}' } } });
  assert.throws(() => checkSubmission(ID, null), /did not return an object/);
  for (const value of ['false', 0, null, {}]) {
    assert.throws(() => checkSubmission(ID, { precondition_checks: { ready: value } }), /precondition "ready" with a value that is not true or false/);
  }
  assert.deepEqual(checkSubmission(ID, { precondition_checks: { ready: false } }), { precondition_checks: { ready: false } });
});
