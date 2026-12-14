"use strict";


// ---- routed from standards-version-canonical ----
require("node:test").describe("standards-version-canonical", () => {
const __t = require("node:test"); const __preEnv = Object.assign({}, process.env); const __preCwd = process.cwd();
/**
 * tests/standards-version-canonical.test.js
 *
 * The single source of truth for the pinned CWE version is
 * data/cwe-catalog.json._meta.cwe_version. Every mention of a CWE version in
 * the docs, the skill bodies, the catalog-summary builder and its derived
 * index must equal it. A mention of an older or a newer version fails.
 *
 * The entry counts in ARCHITECTURE.md and CONTEXT.md, and the CWE source
 * record in sources/index.json, must match the catalog too.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const D3FEND = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'd3fend-catalog.json'), 'utf8'))._meta.d3fend_version;
const CATALOG = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'cwe-catalog.json'), 'utf8'));
const CWE = CATALOG._meta.cwe_version;

const DOC_FILES = [
  'README.md',
  'ARCHITECTURE.md',
  'CONTEXT.md',
  'AGENTS.md',
  '.cursorrules',
  'scripts/builders/catalog-summaries.js',
  'data/_indexes/catalog-summaries.json',
];

function skillBodies() {
  const dir = path.join(ROOT, 'skills');
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir)
    .map((n) => path.join('skills', n, 'skill.md'))
    .filter((rel) => fs.existsSync(path.join(ROOT, rel)));
}

// "D3FEND v1.3.0" / "D3FEND 1.3.0" — version must follow the framework name.
const D3FEND_RE = /D3FEND\s+v?(\d+\.\d+(?:\.\d+)?)/g;
// "CWE v5.0" / "CWE 5.0". The required space keeps "CWE-79" ids out.
const CWE_RE = /CWE\s+v?(\d+\.\d+(?:\.\d+)?)/g;

function scan(rel, re, canonical) {
  const abs = path.join(ROOT, rel);
  if (!fs.existsSync(abs)) return [];
  const text = fs.readFileSync(abs, 'utf8');
  const drift = [];
  for (const m of text.matchAll(re)) {
    if (m[1] !== canonical) {
      const lineNo = text.slice(0, m.index).split('\n').length;
      drift.push(`${rel}:${lineNo} — found ${m[1]}, canonical is ${canonical}`);
    }
  }
  return drift;
}

test('every CWE version mention equals the catalog pin', () => {
  const drift = [];
  for (const rel of [...DOC_FILES, ...skillBodies()]) drift.push(...scan(rel, CWE_RE, CWE));
  assert.equal(drift.length, 0,
    `CWE version drift (canonical v${CWE}):\n  ${drift.join('\n  ')}`);
});

test('README, ARCHITECTURE and CONTEXT each name the pinned CWE version', () => {
  for (const rel of ['README.md', 'ARCHITECTURE.md', 'CONTEXT.md']) {
    const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.ok([...text.matchAll(CWE_RE)].length >= 1, `${rel} names no CWE version`);
  }
});

test('documented CWE entry counts equal the catalog', () => {
  const live = Object.keys(CATALOG).filter((k) => k !== '_meta').length;
  const read = (rel, re) => {
    const m = re.exec(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
    assert.ok(m, `${rel} states no CWE entry count`);
    return Number(m[1]);
  };
  assert.equal(read('ARCHITECTURE.md', /^(\d+) CWE entries pinned to/m), live);
  assert.equal(read('CONTEXT.md', /^\| `cwe-catalog\.json` \| (\d+) \|/m), live);
});

test('sources/index.json records the pinned CWE release', () => {
  const { cwe } = JSON.parse(fs.readFileSync(path.join(ROOT, 'sources', 'index.json'), 'utf8')).sources;
  assert.equal(cwe.current_version, CWE);
  assert.equal(cwe.version_date, CATALOG._meta.cwe_version_release_date);
});

test('a common name that is not in the official name is listed in synonyms', () => {
  const expected = {
    'CWE-22': 'Path Traversal',
    'CWE-78': 'OS Command Injection',
    'CWE-79': 'Cross-site Scripting',
    'CWE-89': 'SQL Injection',
    'CWE-352': 'CSRF',
    'CWE-918': 'SSRF',
  };
  for (const [id, term] of Object.entries(expected)) {
    assert.ok(CATALOG[id].synonyms.includes(term), `${id} does not list "${term}"`);
  }
  for (const [id, entry] of Object.entries(CATALOG)) {
    if (id === '_meta' || !('synonyms' in entry)) continue;
    assert.ok(Array.isArray(entry.synonyms) && entry.synonyms.length > 0, `${id} has an empty synonyms field`);
    for (const term of entry.synonyms) {
      assert.equal(typeof term, 'string', `${id} has a synonym that is not text`);
      assert.notEqual(term, entry.name, `${id} repeats its name in synonyms`);
    }
  }
});

test('no skill or playbook cites a deprecated CWE id or a CWE grouping', () => {
  const ids = Object.keys(CATALOG).filter((id) => id !== '_meta');
  const deprecated = ids.filter((id) => /^DEPRECATED/.test(CATALOG[id].name));
  const groupings = ids.filter((id) => CATALOG[id].abstraction === 'Grouping');
  assert.ok(deprecated.length > 0, 'the catalog keeps at least one deprecated id');
  assert.ok(groupings.length > 0, 'the catalog keeps at least one grouping');
  const barred = new Set([...deprecated, ...groupings]);
  const citing = [];
  const check = (owner, refs) => { for (const id of refs || []) if (barred.has(id)) citing.push(`${owner} cites ${id}`); };
  for (const skill of JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8')).skills) check(skill.name, skill.cwe_refs);
  const playbookDir = path.join(ROOT, 'data', 'playbooks');
  for (const file of fs.readdirSync(playbookDir).filter((f) => f.endsWith('.json'))) {
    const text = fs.readFileSync(path.join(playbookDir, file), 'utf8');
    check(file, new Set(text.match(/CWE-\d+/g)));
  }
  assert.deepEqual(citing, []);
});
;{ const __postEnv = Object.assign({}, process.env); try { process.chdir(__preCwd); } catch (e) {}
  for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv);
  __t.before(() => { for (const k of Object.keys(__postEnv)) if (__postEnv[k] !== __preEnv[k]) process.env[k] = __postEnv[k]; });
  __t.after(() => { for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv); try { process.chdir(__preCwd); } catch (e) {}
    const __ROOT = require("path").resolve(__dirname, ".."); for (const k of Object.keys(require.cache)) { if (k.startsWith(__ROOT) && !k.includes("node_modules")) delete require.cache[k]; } });
}
});
