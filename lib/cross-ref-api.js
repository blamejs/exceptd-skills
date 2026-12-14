'use strict';

/**
 * Cross-reference API — read-only queries over data/ and data/_indexes/. Every
 * function takes an identifier and returns the correlated catalog entries.
 * Catalogs load lazily and are cached for the lifetime of the process.
 */

const fs = require('fs');
const path = require('path');
const { resolveCatalogKey } = require('./catalog-ids');

const ROOT = path.join(__dirname, '..');
const DATA_DIR = process.env.EXCEPTD_DATA_DIR || path.join(ROOT, 'data');
const INDEX_DIR = path.join(DATA_DIR, '_indexes');

// Each entry stores the parsed payload beside the source file's stat signature,
// so a long-running process sees a catalog that `refresh --apply` rewrote.
const _cache = new Map();

// A malformed JSON file degrades to an empty catalog carrying a recorded load
// error, rather than throwing out of the run() entrypoint.
const _loadErrors = [];

/**
 * A replacement can keep the size and the mtime of the old file, so the change
 * time and the inode are compared too.
 */
function _statSignature(p) {
  try {
    const s = fs.statSync(p);
    return { mtime: s.mtimeMs, ctime: s.ctimeMs, size: s.size, ino: s.ino };
  } catch { return null; }
}

function _signatureEquals(a, b) {
  if (a === null && b === null) return true;
  if (a === null || b === null) return false;
  return a.mtime === b.mtime && a.ctime === b.ctime && a.size === b.size && a.ino === b.ino;
}

/**
 * `tracked` does not use the cached copy of a file that is gone. `retry` reads a
 * file whose last load failed again, even when its signature is unchanged.
 */
function _readThroughCache(kind, filename, { tracked = false, retry = false } = {}) {
  const full = path.join(kind === 'index' ? INDEX_DIR : DATA_DIR, filename);
  const sig = _statSignature(full);
  const key = `${kind}:${filename}`;
  const cached = _cache.get(key);
  if (cached && !(retry && cached.failed) && ((sig === null && !tracked) || _signatureEquals(cached.sig, sig))) {
    return cached.value;
  }
  if (tracked && sig === null) return {};
  if (!fs.existsSync(full)) {
    _cache.set(key, { value: {}, sig });
    return {};
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(full, 'utf8'));
    _cache.set(key, { value: parsed, sig, failed: !_hasEntries(parsed) });
    return parsed;
  } catch (e) {
    if (!_loadErrors.some((x) => x.kind === kind && x.file === filename && x.error === e.message)) {
      _loadErrors.push({ kind, file: filename, error: e.message });
    }
    const stub = {};
    Object.defineProperty(stub, '_loadError', { value: e.message, enumerable: false });
    _cache.set(key, { value: stub, sig, failed: true });
    return stub;
  }
}

/** True when an object has a key that holds data. `_meta` and other underscore keys, null and empty containers do not count. */
function _hasEntries(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  return Object.entries(value).some(([key, entry]) => !key.startsWith('_') && entry !== null
    && (typeof entry !== 'object' || Object.keys(entry).length > 0));
}

// The innermost trackLoads() call that is running, or null.
let _tracker = null;

function _load(kind, filename) {
  if (!_tracker) return _readThroughCache(kind, filename);
  const key = `${kind}:${filename}`;
  const value = _readThroughCache(kind, filename, { tracked: true, retry: !_tracker.read.has(key) });
  _tracker.read.add(key);
  if (_hasEntries(value)) return value;
  _tracker.onFailure({ kind, file: filename, error: (value && value._loadError) || 'the file is missing or has no entries' });
  return {};
}

const loadCatalog = (filename) => _load('catalog', filename);
const loadIndex = (filename) => _load('index', filename);

/**
 * Returns `fn()`, and calls `onFailure({ kind, file, error })` each time `fn`
 * loads a catalog or index that is missing, unreadable or empty. `fn` gets an
 * empty object for such a file. The first load of a file that failed before
 * reads it again, so a repaired file is used. `fn` is synchronous, and a nested
 * call reports to its own `onFailure` only.
 */
function trackLoads(onFailure, fn) {
  const outer = _tracker;
  _tracker = { onFailure, read: new Set() };
  try { return fn(); } finally { _tracker = outer; }
}

/** Every distinct parse failure since the process started, including those of files repaired since. */
function getLoadErrors() {
  return _loadErrors.slice();
}

function entries(catalog) {
  return Object.entries(catalog).filter(([k]) => !k.startsWith('_'));
}

// Auto-imported drafts carry null analytical fields. byCve, byCwe, byTtp and
// bySkill all exclude on this one predicate, so a draft never reads as curated.
function _isDraftEntry(c) {
  return !!c && c._auto_imported === true;
}

// These names must match the keys the index builder emits into
// data/_indexes/xref.json — a name it never writes yields empty correlations with
// no error. ATLAS ids (AML.*) live in atlas_refs, ATT&CK ids in attack_refs.
const XREF_KEYS = {
  cwe: 'cwe_refs',
  atlas: 'atlas_refs',
  attack: 'attack_refs',
};

function skillsForCwe(xref, cweId) {
  return (xref[XREF_KEYS.cwe] && xref[XREF_KEYS.cwe][cweId]) || [];
}

// An id resolves through the map owning its prefix, falling back to the other.
function skillsForTtp(xref, ttpId) {
  const atlas = xref[XREF_KEYS.atlas] || {};
  const attack = xref[XREF_KEYS.attack] || {};
  return (ttpId.startsWith('AML.') ? atlas[ttpId] : attack[ttpId]) || atlas[ttpId] || attack[ttpId] || [];
}

// No CVE->skill map exists, so the linkage runs through the CVE's declared CWEs.
// The union is sorted so the result does not depend on CWE ordering.
function skillsForCve(xref, cveEntry) {
  const out = new Set();
  for (const cwe of (cveEntry && cveEntry.cwe_refs) || []) {
    for (const skill of skillsForCwe(xref, cwe)) out.add(skill);
  }
  return [...out].sort();
}

/**
 * Full correlation for a CVE id: the catalog entry plus everything referencing
 * it across skills, framework gaps, theater fingerprints and zero-day lessons.
 * Auto-imported drafts are excluded unless `opts.include_drafts` is set, since
 * callers read what this returns as curated.
 */
function byCve(cveId, opts) {
  const includeDrafts = !!(opts && opts.include_drafts);
  const catalog = loadCatalog('cve-catalog.json');
  // A CVE id an entry lists in aliases[] resolves to that entry.
  const key = resolveCatalogKey(catalog, cveId);
  const entry = key ? catalog[key] : null;
  if (!entry) return { found: false, cve_id: cveId };
  if (!includeDrafts && _isDraftEntry(entry)) {
    return { found: false, cve_id: cveId, _draft_excluded: true };
  }

  const xref = loadIndex('xref.json');
  const theaterFp = loadIndex('theater-fingerprints.json');
  const gaps = loadCatalog('framework-control-gaps.json');
  const lessons = loadCatalog('zeroday-lessons.json');

  const skills = skillsForCve(xref, entry);
  // Theater fingerprints live under the index's `patterns` container; each records
  // a single `evidence.cve`, and `fast_test` is the distinguishing check.
  // References name either the requested CVE id or the entry's key.
  const refIds = new Set([cveId, key]);
  const theater = Object.entries(theaterFp.patterns || {})
    .filter(([, t]) => t && t.evidence && refIds.has(t.evidence.cve))
    .map(([id, t]) => ({ id, pattern_name: t.pattern_name, distinguisher: t.fast_test }));
  const framework_gaps = entries(gaps).filter(([, g]) =>
    Array.isArray(g.evidence_cves) && g.evidence_cves.some((c) => refIds.has(c))
  ).map(([id, g]) => ({ id, framework: g.framework, control: g.control_id, status: g.status }));
  const lessons_learned = [...refIds].filter((id) => lessons[id]);

  return {
    found: true,
    cve_id: cveId,
    ...(key !== cveId ? { catalog_key: key } : {}),
    entry,
    rwep_score: entry.rwep_score,
    cisa_kev: !!entry.cisa_kev,
    active_exploitation: entry.active_exploitation,
    ai_discovered: !!entry.ai_discovered,
    atlas_refs: entry.atlas_refs || [],
    attack_refs: entry.attack_refs || [],
    skills,
    framework_gaps,
    theater_tests: theater,
    zeroday_lessons: lessons_learned
  };
}

function byCwe(cweId) {
  const catalog = loadCatalog('cwe-catalog.json');
  const entry = catalog[cweId];
  if (!entry) return { found: false, cwe_id: cweId };
  const xref = loadIndex('xref.json');
  const skills = skillsForCwe(xref, cweId).slice();
  const relatedCves = entries(loadCatalog('cve-catalog.json'))
    .filter(([, c]) => !_isDraftEntry(c) && Array.isArray(c.cwe_refs) && c.cwe_refs.includes(cweId))
    .map(([id]) => id);
  return { found: true, cwe_id: cweId, entry, skills, related_cves: relatedCves };
}

function byTtp(ttpId) {
  // TTP ids span two disjoint catalogs: ATLAS ids start with AML., and all
  // others are ATT&CK ids.
  const techniques = loadCatalog(String(ttpId).startsWith('AML.') ? 'atlas-ttps.json' : 'attack-techniques.json');
  const xref = loadIndex('xref.json');
  const entry = techniques[ttpId] || null;
  const skills = skillsForTtp(xref, ttpId).slice();
  const relatedCves = entries(loadCatalog('cve-catalog.json'))
    .filter(([, c]) =>
      !_isDraftEntry(c) && (
        (Array.isArray(c.atlas_refs) && c.atlas_refs.includes(ttpId)) ||
        (Array.isArray(c.attack_refs) && c.attack_refs.includes(ttpId))
      )
    )
    .map(([id]) => id);
  // D3FEND maps a countermeasure through `counters_attack_techniques`; the
  // `counters` field is empty catalog-wide, so filtering on it is dead.
  const d3fend = entries(loadCatalog('d3fend-catalog.json'))
    .filter(([, d]) => Array.isArray(d.counters_attack_techniques) && d.counters_attack_techniques.includes(ttpId))
    .map(([id]) => id);
  return { found: !!entry, ttp_id: ttpId, entry, skills, related_cves: relatedCves, d3fend_countermeasures: d3fend };
}

function bySkill(skillName) {
  const xref = loadIndex('xref.json');
  const summary = loadIndex('summary-cards.json');
  const card = summary[skillName] || summary.skills?.[skillName] || null;
  // Invert both TTP maps; both id spaces contribute.
  const ttpRefs = Object.entries({
    ...(xref[XREF_KEYS.atlas] || {}),
    ...(xref[XREF_KEYS.attack] || {}),
  })
    .filter(([, skills]) => Array.isArray(skills) && skills.includes(skillName))
    .map(([ttp]) => ttp)
    .sort();
  const cveCatalog = loadCatalog('cve-catalog.json');
  const cveRefs = entries(cveCatalog)
    .filter(([, c]) => !_isDraftEntry(c) && (c.cwe_refs || []).some(cwe => skillsForCwe(xref, cwe).includes(skillName)))
    .map(([cve]) => cve)
    .sort();
  return { skill: skillName, summary_card: card, cve_refs: cveRefs, ttp_refs: ttpRefs };
}

// global-frameworks.json is keyed by region, each region holding a nested
// `frameworks: { SHORTKEY: {...} }` map, so a flat `global[frameworkId]` lookup
// never matches. Match the short key, full_name or any catalog_alias, normalized.
function resolveFrameworkMeta(global, frameworkId) {
  if (!global || frameworkId == null) return null;
  const norm = (s) => String(s == null ? '' : s).toLowerCase().replace(/\([^)]*\)/g, '').replace(/[\s_-]/g, '');
  const want = norm(frameworkId);
  if (!want) return null;
  for (const [region, rv] of Object.entries(global)) {
    if (region === '_meta' || !rv || typeof rv !== 'object') continue;
    const fws = rv.frameworks || {};
    for (const [shortKey, fv] of Object.entries(fws)) {
      if (!fv || typeof fv !== 'object') continue;
      const aliases = Array.isArray(fv.catalog_aliases) ? fv.catalog_aliases.map(norm) : [];
      if (shortKey === frameworkId ||
          norm(shortKey) === want ||
          (fv.full_name && norm(fv.full_name) === want) ||
          aliases.some((a) => a && (a === want || a.includes(want) || want.includes(a)))) {
        return { ...fv, _framework_key: shortKey, _region: region, _jurisdiction: rv.jurisdiction || null };
      }
    }
  }
  return null;
}

function byFramework(frameworkId) {
  const gaps = loadCatalog('framework-control-gaps.json');
  const global = loadCatalog('global-frameworks.json');
  const fwMeta = resolveFrameworkMeta(global, frameworkId);
  // Match gap rows against the framework's whole label set: the catalog files
  // gaps under labels (au-ism / AU ISM / ACSC ISM) that diverge from the key.
  const norm = (s) => String(s == null ? '' : s).toLowerCase().replace(/\([^)]*\)/g, '').replace(/[\s_-]/g, '');
  const labels = new Set([norm(frameworkId)]);
  if (fwMeta) {
    if (fwMeta._framework_key) labels.add(norm(fwMeta._framework_key));
    if (fwMeta.full_name) labels.add(norm(fwMeta.full_name));
    for (const a of (Array.isArray(fwMeta.catalog_aliases) ? fwMeta.catalog_aliases : [])) labels.add(norm(a));
  }
  labels.delete('');
  const labelMatch = (fw) => {
    const n = norm(fw);
    if (!n) return false;
    for (const l of labels) if (n === l || n.includes(l) || l.includes(n)) return true;
    return false;
  };
  const matching = entries(gaps)
    .filter(([, g]) => {
      if (g.framework === 'ALL') return true;
      const fwList = Array.isArray(g.framework) ? g.framework : [g.framework];
      return fwList.some(labelMatch);
    })
    .map(([id, g]) => ({ id, ...g }));
  return { framework: frameworkId, framework_meta: fwMeta, gaps: matching, gap_count: matching.length };
}

/**
 * For a finding shape, the test that distinguishes paper compliance from actual
 * security. Drives the validate phase when emit.theater_check is true.
 */
// Each requested CVE id, plus the key of the entry that holds it when the id is an
// entry's alias, so references keyed by either form match.
function withOwnerKeys(cveIds) {
  const catalog = loadCatalog('cve-catalog.json');
  const out = new Set();
  for (const id of cveIds || []) {
    out.add(id);
    const key = resolveCatalogKey(catalog, id);
    if (key) out.add(key);
  }
  return out;
}

function theaterTestsFor({ cveIds = [], frameworkIds = [], skillIds = [] }) {
  const fp = loadIndex('theater-fingerprints.json');
  const cveSet = withOwnerKeys(cveIds);
  const matches = [];
  // A framework match accepts either the bare control id ("SI-2") or the
  // qualified "framework::control_id" form the by_control index keys on.
  for (const [id, t] of Object.entries(fp.patterns || {})) {
    if (!t) continue;
    const cveMatch = t.evidence && cveSet.has(t.evidence.cve);
    const fwMatch = (t.controls || []).some(c =>
      frameworkIds.includes(c.control_id) || frameworkIds.includes(`${c.framework}::${c.control_id}`)
    );
    const skillMatch = skillIds.includes(t.source_skill);
    if (cveMatch || fwMatch || skillMatch) {
      matches.push({ id, pattern_name: t.pattern_name, distinguisher: t.fast_test, controls: t.controls });
    }
  }
  return matches;
}

/**
 * Given a finding's CVE/TTP set, the relevant gaps across EU (NIS2/DORA/EU AI
 * Act), UK (CAF), AU (ISM / Essential 8), ISO 27001:2022 and NIST.
 */
function globalFrameworkContext({ cveIds = [], ttpIds = [] }) {
  const gaps = loadCatalog('framework-control-gaps.json');
  const cveSet = withOwnerKeys(cveIds);
  const ttpSet = new Set(ttpIds);
  const grouped = {};
  for (const [id, g] of entries(gaps)) {
    const cveHit = (g.evidence_cves || []).some(c => cveSet.has(c));
    const ttpHit = [...(g.atlas_refs || []), ...(g.attack_refs || [])].some(t => ttpSet.has(t));
    if (!cveHit && !ttpHit) continue;
    const fw = g.framework || 'unspecified';
    grouped[fw] = grouped[fw] || [];
    grouped[fw].push({ id, control: g.control_id, control_name: g.control_name, status: g.status });
  }
  return grouped;
}

function clearCache() { _cache.clear(); }

module.exports = {
  byCve,
  byCwe,
  byTtp,
  bySkill,
  byFramework,
  theaterTestsFor,
  globalFrameworkContext,
  clearCache,
  // Lower-level access (engine uses these directly)
  _loadCatalog: loadCatalog,
  _loadIndex: loadIndex,
  // [{kind, file, error}] per catalog or index whose JSON parse failed.
  getLoadErrors,
  trackLoads,
};
