'use strict';

// ===========================================================================
// version-pin-validator — sources/validators/version-pin-validator.js
//
// checkAllPins(ctx) resolves each locally-pinned upstream catalog version
// (ATLAS / ATT&CK / D3FEND / CWE) from a caller-supplied context object and
// compares it against the latest release its upstream publishes. Drift is
// REPORT-ONLY (never throws). global.fetch is stubbed, so the comparison runs
// offline.
// ===========================================================================

const test = require('node:test');
const assert = require('node:assert/strict');

const { checkAllPins, PINS, latestFromPayload, resolveLocalVersion } = require('../sources/validators/version-pin-validator');

// --- fetch stubbing ---------------------------------------------------------

const pinOf = (name) => PINS.find((p) => p.pin_name === name);

// What each upstream answers when it publishes `version`. The two GitHub
// answers start with a draft and a prerelease that MUST be skipped.
function withNoise(tag) {
  return [
    { tag_name: 'v99.99', draft: true, prerelease: false, name: 'draft', html_url: 'u', published_at: 'd' },
    { tag_name: 'v98.98', draft: false, prerelease: true, name: 'rc', html_url: 'u', published_at: 'd' },
    { tag_name: tag, draft: false, prerelease: false, name: 'stable', html_url: 'https://gh/' + tag, published_at: '2026-01-01' },
  ];
}
const cwePage = (version) => `<html><p>Archive: CWE 4.1</p>\n<h2 class="header">CWE List Version ${version}</h2></html>`;

const CURRENT = {
  atlas_version: withNoise('v2026.05'),
  attack_version: withNoise('v19.1'),
  d3fend_version: { version: '1.5.0', ontology_version: '1.5.0', release_date: '2026-01-01T00:00:00Z' },
  cwe_version: cwePage('4.18'),
};

// routes: pin name -> payload | {httpError} | Error. Returns the requests made.
async function run(routes = {}, context = ctx()) {
  const all = { ...CURRENT, ...routes };
  const original = global.fetch;
  const requests = [];
  global.fetch = async (url, options) => {
    requests.push({ url: String(url), headers: options.headers });
    const pin = PINS.find((p) => p.url === String(url));
    if (!pin) throw new Error('unexpected fetch in test: ' + url);
    const route = all[pin.pin_name];
    if (route instanceof Error) throw route;
    const status = (route && route.httpError) || 200;
    return {
      ok: status === 200,
      status,
      json: async () => (typeof route === 'string' ? JSON.parse(route) : route),
      text: async () => String(route),
    };
  };
  try {
    const out = await checkAllPins(context);
    return { out, requests, by: (name) => out.find((r) => r.pin_name === name) };
  } finally {
    global.fetch = original;
  }
}

// Build a ctx whose four resolvable pins map to known local versions.
function ctx({ atlas = '2026.05', attack = '19.1', cwe = '4.18', d3fend = '1.5.0' } = {}) {
  return {
    manifest: { atlas_version: atlas, attack_version: attack },
    cweCatalog: cwe == null ? {} : { _meta: { cwe_version: cwe } },
    d3fendCatalog: d3fend == null ? {} : { _meta: { d3fend_version: d3fend } },
  };
}

// --- PINS table invariants --------------------------------------------------

test('PINS enumerates the four expected catalog pins with the required fields', () => {
  assert.deepEqual(PINS.map((p) => p.pin_name).sort(), ['atlas_version', 'attack_version', 'cwe_version', 'd3fend_version']);
  for (const p of PINS) {
    assert.equal(new URL(p.url).protocol, 'https:');
    assert.match(p.cache_id, /^[a-z0-9-]+(?:__[a-z0-9_-]+)+$/, 'the id is the name of a cache file');
    assert.equal(typeof p.local_path_hint, 'string');
    assert.equal(typeof p.read, 'function');
  }
  assert.equal(new Set(PINS.map((p) => p.cache_id)).size, 4);
});

test('every pin resolves to the version the shipped files carry', () => {
  const shipped = {
    manifest: require('../manifest.json'),
    cweCatalog: require('../data/cwe-catalog.json'),
    d3fendCatalog: require('../data/d3fend-catalog.json'),
  };
  for (const pin of PINS) {
    assert.match(String(resolveLocalVersion(pin.pin_name, shipped)), /^\d+(\.\d+)+$/, `${pin.pin_name} has no local version, so drift would never be reported`);
  }
});

// --- match / drift ----------------------------------------------------------

test('reports no drift when every upstream matches the local pin', async () => {
  const { out, by } = await run();
  assert.equal(out.length, 4);
  for (const r of out) {
    assert.equal(r.drift, false, `${r.pin_name} should not drift (local ${r.local_version} vs latest ${r.latest_version})`);
    assert.equal(r.unreachable, undefined);
  }
  assert.equal(by('atlas_version').latest_version, '2026.05', 'the "v" prefix is stripped from the upstream tag');
});

test('reports drift when an upstream tag is newer than the local pin', async () => {
  const { out, by } = await run({ atlas_version: withNoise('v2027.01') });
  const atlas = by('atlas_version');
  assert.equal(atlas.drift, true);
  assert.equal(atlas.local_version, '2026.05');
  assert.equal(atlas.latest_version, '2027.01');
  assert.equal(atlas.source_url, 'https://gh/v2027.01');
  assert.equal(atlas.latest_release_name, 'stable');
  assert.equal(atlas.latest_published_at, '2026-01-01');
  assert.equal(out.filter((r) => r.drift === true).length, 1);
});

test('reports drift for a new D3FEND release and a new CWE list', async () => {
  const { by } = await run({ d3fend_version: { version: '1.6.0', release_date: '2026-08-31T00:12:00Z' }, cwe_version: cwePage('5.0') });
  const d3fend = by('d3fend_version');
  assert.equal(d3fend.drift, true);
  assert.equal(d3fend.local_version, '1.5.0');
  assert.equal(d3fend.latest_version, '1.6.0');
  assert.match(d3fend.source_url, /^https:\/\/d3fend\.mitre\.org\//);
  const cwe = by('cwe_version');
  assert.equal(cwe.drift, true);
  assert.equal(cwe.local_version, '4.18');
  assert.equal(cwe.latest_version, '5.0');
  assert.match(cwe.source_url, /^https:\/\/cwe\.mitre\.org\//);
});

test('skips draft and prerelease entries when picking the latest stable tag', async () => {
  const { by } = await run();
  assert.equal(by('attack_version').latest_version, '19.1', 'draft/prerelease entries must be ignored');
  assert.equal(by('attack_version').drift, false);
});

// --- unreachable / error paths ---------------------------------------------

test('an HTTP error on one upstream yields unreachable with drift:null, others unaffected', async () => {
  const { by } = await run({ atlas_version: { httpError: 403 } });
  const atlas = by('atlas_version');
  assert.equal(atlas.unreachable, true);
  assert.equal(atlas.drift, null, 'unreachable must report drift:null, not a boolean');
  assert.equal(atlas.latest_version, null);
  assert.equal(atlas.error, 'HTTP 403');
  assert.equal(typeof atlas.source_url, 'string');
  assert.equal(by('attack_version').drift, false);
});

test('a thrown fetch is caught and surfaced as unreachable (never throws)', async () => {
  const { by } = await run({ attack_version: Object.assign(new Error('ECONNRESET'), { code: 'ECONNRESET' }) });
  assert.equal(by('attack_version').unreachable, true);
  assert.equal(by('attack_version').drift, null);
  assert.match(by('attack_version').error, /ECONNRESET/);
});

test('an answer that names no version is unreachable, not a match', async () => {
  const { by } = await run({
    atlas_version: [],
    d3fend_version: { version: 'latest' },
    cwe_version: '<html><h2>Downloads</h2></html>',
  });
  assert.equal(by('atlas_version').error, 'no stable release found');
  assert.equal(by('d3fend_version').error, 'no version in the payload');
  assert.match(by('cwe_version').error, /names no list version/);
  for (const name of ['atlas_version', 'd3fend_version', 'cwe_version']) {
    assert.equal(by(name).unreachable, true);
    assert.equal(by(name).drift, null);
  }
});

test('latestFromPayload refuses a payload of another shape', () => {
  for (const payload of [null, {}, [], 'text', { version: 5 }]) {
    for (const pin of PINS) {
      const r = latestFromPayload(pin, payload);
      assert.equal(typeof r.error, 'string', `${pin.pin_name} accepted ${JSON.stringify(payload)}`);
      assert.equal(r.version, undefined);
    }
  }
  assert.equal(latestFromPayload(pinOf('cwe_version'), { version: '5.0' }).version, '5.0');
});

// --- local-version resolution ----------------------------------------------

test('a missing local pin resolves to null and drift is false (cannot compare)', async () => {
  const { by } = await run({}, ctx({ atlas: null, cwe: null }));
  for (const [name, latest] of [['atlas_version', '2026.05'], ['cwe_version', '4.18']]) {
    assert.equal(by(name).local_version, null);
    assert.equal(by(name).latest_version, latest);
    assert.equal(by(name).drift, false, 'no local version means no drift signal, not a false positive');
  }
});
