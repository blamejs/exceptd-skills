"use strict";


// ---- routed from lib-id-validation ----
require("node:test").describe("lib-id-validation", () => {
const __t = require("node:test"); const __preEnv = Object.assign({}, process.env); const __preCwd = process.cwd();
/**
 * Unit coverage for lib/id-validation.js.
 *
 * Three roles, three character classes:
 *   session  — `^[A-Za-z0-9._-]{1,64}$` + all-dots refusal
 *   playbook — `^[a-z][a-z0-9-]{0,63}$` (lowercase, starts with letter, no dots)
 *   filename — `^[A-Za-z0-9._-]{1,80}$` + all-dots refusal
 *
 * Adversarial inputs the regex MUST reject:
 *   "."           all-dots refusal
 *   ".."          all-dots refusal (path traversal)
 *   "../escape"   character-class rejection (slash not allowed)
 *   ""            empty refusal (caller bug, surface clearly)
 *   65-char str   length cap
 *   numeric/null  type refusal
 *   "Kernel"      playbook role: uppercase rejected
 *   ".hidden"     playbook role: leading dot rejected
 *
 * Each adversarial case asserts the EXACT `reason` string so a regression
 * that swaps one rejection class for another (length vs charset vs
 * all-dots) surfaces here. coincidence-passing tests are forbidden by the
 * anti-coincidence rule.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const { validateIdComponent, assertIdComponent, isPluginId, splitPluginId, RESERVED_PLUGIN_ID_RE, SESSION_RE, PLAYBOOK_RE, FILENAME_RE } =
  require(path.join(ROOT, 'lib', 'id-validation.js'));

// --- role:'session' --------------------------------------------------------

test('session: happy paths', () => {
  for (const id of ['abc', 'a', 'Session-1', 'session_1.json', 'A.B-C_1', 'x'.repeat(64)]) {
    const r = validateIdComponent(id, 'session');
    assert.equal(r.ok, true, `${JSON.stringify(id)} must validate as session; got ${JSON.stringify(r)}`);
  }
});

test('session: empty string rejected with "must not be empty"', () => {
  const r = validateIdComponent('', 'session');
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'must not be empty');
});

test('session: 65-char overflow rejected with charset/length constraint', () => {
  const r = validateIdComponent('x'.repeat(65), 'session');
  assert.equal(r.ok, false);
  assert.match(r.reason, /must match/);
});

test('session: traversal "../escape" rejected by charset (slash not allowed)', () => {
  const r = validateIdComponent('../escape', 'session');
  assert.equal(r.ok, false);
  assert.match(r.reason, /must match/, 'slash refusal should surface as charset rejection');
});

test('session: all-dots refusal applies regardless of length', () => {
  for (const allDots of ['.', '..', '...', '..........']) {
    const r = validateIdComponent(allDots, 'session');
    assert.equal(r.ok, false, `${JSON.stringify(allDots)} must be rejected`);
    assert.equal(r.reason, 'must not consist entirely of dots',
      `expected all-dots rejection; got ${JSON.stringify(r)}`);
  }
});

test('session: numeric type rejected with type-error reason', () => {
  const r = validateIdComponent(42, 'session');
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'expected string, got number');
});

test('session: null rejected with type-error reason', () => {
  const r = validateIdComponent(null, 'session');
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'expected string, got object');
});

// --- role:'playbook' -------------------------------------------------------

test('playbook: happy paths (lowercase, starts with letter)', () => {
  for (const id of ['kernel', 'mcp', 'ai-api', 'cred-stores', 'a', 'a-b-c-1']) {
    const r = validateIdComponent(id, 'playbook');
    assert.equal(r.ok, true, `${JSON.stringify(id)} must validate as playbook; got ${JSON.stringify(r)}`);
  }
});

test('playbook: uppercase rejected', () => {
  const r = validateIdComponent('Kernel', 'playbook');
  assert.equal(r.ok, false);
  assert.match(r.reason, /must match/);
});

test('playbook: starts-with-digit rejected', () => {
  const r = validateIdComponent('1kernel', 'playbook');
  assert.equal(r.ok, false);
  assert.match(r.reason, /must match/);
});

test('playbook: dots rejected (no all-dots fallback fires; the charset already excludes them)', () => {
  const r = validateIdComponent('kernel.test', 'playbook');
  assert.equal(r.ok, false);
  assert.match(r.reason, /must match/);
});

test('playbook: traversal "../foo" rejected', () => {
  const r = validateIdComponent('../foo', 'playbook');
  assert.equal(r.ok, false);
  assert.match(r.reason, /must match/);
});

// --- role:'filename' -------------------------------------------------------

test('filename: 80-char limit (one wider than session role)', () => {
  const r80 = validateIdComponent('x'.repeat(80), 'filename');
  assert.equal(r80.ok, true, '80-char filename accepted');
  const r81 = validateIdComponent('x'.repeat(81), 'filename');
  assert.equal(r81.ok, false, '81-char filename rejected');
});

test('filename: all-dots refusal applies', () => {
  const r = validateIdComponent('...', 'filename');
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'must not consist entirely of dots');
});

// --- unknown role ----------------------------------------------------------

test('unknown role returns explicit rejection', () => {
  const r = validateIdComponent('foo', 'gargoyle');
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'unknown role: gargoyle');
});

// --- assertIdComponent ------------------------------------------------------

test('assertIdComponent throws on invalid input', () => {
  assert.throws(
    () => assertIdComponent('../escape', 'session'),
    (err) => err && err.code === 'EXCEPTD_INVALID_ID' && err.role === 'session',
    'must throw an EXCEPTD_INVALID_ID error with role propagated'
  );
});

test('assertIdComponent returns value on valid input', () => {
  const v = assertIdComponent('kernel', 'playbook');
  assert.equal(v, 'kernel', 'returns the input unchanged on success');
});

// --- plugin ids -------------------------------------------------------------

test('splitPluginId: <plugin>--<name> splits into its two parts', () => {
  const x = (n) => 'x'.repeat(n);
  assert.deepEqual(splitPluginId('acme--bucket-exposure'), { plugin: 'acme', name: 'bucket-exposure' });
  assert.deepEqual(splitPluginId('a1-b2--c'), { plugin: 'a1-b2', name: 'c' });
  const longest = `${x(24)}--${x(38)}`;
  assert.deepEqual(splitPluginId(longest), { plugin: x(24), name: x(38) });
  assert.equal(longest.length, 64);
  assert.equal(validateIdComponent(longest, 'playbook').ok, true);
});

test('splitPluginId: every other id gives null', () => {
  const x = (n) => 'x'.repeat(n);
  for (const id of [
    'secrets', '', '--', 'acme--', '--name', 'acme---name', 'acme--a--b', 'a--name', `${x(25)}--a`, `acme--${x(39)}`,
    'Acme--name', 'acme--Name', '1acme--name', 'acme--1name', '-acme--name', 'acme--name-', 'acme--na_me', 'acme--../x', 'acme--x\n',
    'exceptd--x', 'blamejs--x', 'builtin--x', 'exceptd-tools--x', 'blamejs-tools--x', null, undefined, 42, {},
  ]) assert.equal(splitPluginId(id), null, JSON.stringify(id));
  assert.equal(isPluginId('exceptdx'), true);
  assert.equal(isPluginId('exceptd'), false);
  assert.deepEqual(['builtin', 'blamejs', 'exceptd-x', 'builtin-x', 'acme'].map((id) => RESERVED_PLUGIN_ID_RE.test(id)), [true, true, true, false, false]);
});

// --- exported regexes are the canonical patterns ----------------------------

test('exported regexes match the documented patterns', () => {
  // Pin the regex source so a future refactor that loosens the pattern
  // surfaces here. Use .source to compare canonical form.
  assert.equal(SESSION_RE.source, '^[A-Za-z0-9._-]{1,64}$');
  assert.equal(PLAYBOOK_RE.source, '^[a-z][a-z0-9-]{0,63}$');
  assert.equal(FILENAME_RE.source, '^[A-Za-z0-9._-]{1,80}$');
});
;{ const __postEnv = Object.assign({}, process.env); try { process.chdir(__preCwd); } catch (e) {}
  for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv);
  __t.before(() => { for (const k of Object.keys(__postEnv)) if (__postEnv[k] !== __preEnv[k]) process.env[k] = __postEnv[k]; });
  __t.after(() => { for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv); try { process.chdir(__preCwd); } catch (e) {}
    const __ROOT = require("path").resolve(__dirname, ".."); for (const k of Object.keys(require.cache)) { if (k.startsWith(__ROOT) && !k.includes("node_modules")) delete require.cache[k]; } });
}
});
