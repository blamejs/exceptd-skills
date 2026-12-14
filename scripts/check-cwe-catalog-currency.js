#!/usr/bin/env node
"use strict";
/**
 * Checks data/cwe-catalog.json against the CWE release it is pinned to.
 *
 * These are compared, for the release named in `_meta.cwe_version`:
 *   1. every key is a CWE id that the release lists as a weakness or a
 *      grouping (named "Category" before CWE 5.0); a view id is an error
 *   2. every catalog name is exactly the name the release gives that id
 *   3. every abstraction is the one the release gives the weakness; a grouping
 *      has none, and the catalog records it as "Grouping"
 *   4. no id is deprecated in the release
 *   5. no id is a grouping, which MITRE prohibits for vulnerability mapping
 *   6. every entry has a `top_25_rank_<year>` for each Top 25 view named in
 *      `_meta.view_*`. It is the position of the id in that view, which lists
 *      its members in rank order, or null
 *   7. every view in `view_memberships` contains the id, and every view named
 *      in a `_meta.view_*` field is listed on each entry that belongs to it
 *   8. `_meta.cwe_version_release_date` and the view names in `_meta.view_*`
 *      are the ones in the release. The fields in REQUIRED_VIEWS and one for
 *      the newest Top 25 view must be present
 *
 * Divergences of the first five kinds that are recorded in
 * tests/.cwe-divergence-baseline.json are allowed. A new divergence fails. A
 * recorded divergence that no longer occurs also fails, so the file only
 * shrinks. Ranks and view memberships have no allowance.
 *
 * The release is fetched from cwe.mitre.org and cached as the zip file MITRE
 * publishes, under .cache/upstream/cwe/. A versioned file does not change, so
 * it is fetched once per pin. With no usable cache and no network the check
 * reports that it could not verify and exits 2.
 *
 * Usage: node scripts/check-cwe-catalog-currency.js [--json]
 */

const fs = require("node:fs");
const path = require("node:path");
const https = require("node:https");
const zlib = require("node:zlib");

const ROOT = path.resolve(__dirname, "..");
const CATALOG = path.join(ROOT, "data", "cwe-catalog.json");
const BASELINE = path.join(ROOT, "tests", ".cwe-divergence-baseline.json");
const CACHE_DIR = path.join(ROOT, ".cache", "upstream", "cwe");
const JSON_OUT = process.argv.includes("--json");

const CWE_ID = /^CWE-[1-9][0-9]*$/;
const PIN_SHAPE = /^[0-9]+\.[0-9]+(?:\.[0-9]+)?$/;
const MAX_ZIP_BYTES = 64 * 1024 * 1024;
const MAX_XML_BYTES = 256 * 1024 * 1024;
// This implicit view is defined as every entry in the list.
const DICTIONARY_VIEW = "CWE-2000";
// `_meta` fields that must be present, and the view each one names.
const REQUIRED_VIEWS = { view_general: "CWE-1003", view_research: "CWE-1000", view_ai_ml: "CWE-1448" };

function emit(line) {
  if (!JSON_OUT) process.stdout.write(line + "\n");
}

function fetchBuffer(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 5) return reject(new Error("too many redirects"));
    const req = https.get(url, { headers: { "user-agent": "exceptd-cwe-currency" } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        return resolve(fetchBuffer(new URL(res.headers.location, url).toString(), redirects + 1));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode} for ${url}`));
      }
      const chunks = [];
      let size = 0;
      res.on("data", (c) => {
        size += c.length;
        if (size > MAX_ZIP_BYTES) return req.destroy(new Error(`${url} is larger than ${MAX_ZIP_BYTES} bytes`));
        chunks.push(c);
      });
      res.on("end", () => resolve(Buffer.concat(chunks)));
      res.on("error", reject);
    });
    req.setTimeout(60000, () => req.destroy(new Error("timed out")));
    req.on("error", reject);
  });
}

// Returns the bytes of the one .xml file in a zip archive, after checking its
// recorded size and CRC-32.
function readXmlFromZip(zip) {
  let end = -1;
  for (let i = zip.length - 22; i >= 0 && i >= zip.length - 22 - 0xffff; i--) {
    if (zip.readUInt32LE(i) === 0x06054b50) { end = i; break; }
  }
  if (end < 0) throw new Error("the file is not a complete zip archive");
  const found = [];
  let at = zip.readUInt32LE(end + 16);
  for (let n = zip.readUInt16LE(end + 10); n > 0; n--) {
    if (zip.readUInt32LE(at) !== 0x02014b50) throw new Error("the zip directory is damaged");
    const nameLength = zip.readUInt16LE(at + 28);
    const name = zip.toString("utf8", at + 46, at + 46 + nameLength);
    if (name.endsWith(".xml")) {
      found.push({
        method: zip.readUInt16LE(at + 10),
        crc: zip.readUInt32LE(at + 16),
        packed: zip.readUInt32LE(at + 20),
        size: zip.readUInt32LE(at + 24),
        local: zip.readUInt32LE(at + 42),
      });
    }
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  if (found.length !== 1) throw new Error(`the zip holds ${found.length} .xml files; one was expected`);
  const f = found[0];
  if (zip.readUInt32LE(f.local) !== 0x04034b50) throw new Error("the zip entry header is damaged");
  const start = f.local + 30 + zip.readUInt16LE(f.local + 26) + zip.readUInt16LE(f.local + 28);
  const body = zip.subarray(start, start + f.packed);
  let out;
  if (f.method === 0) out = body;
  else if (f.method === 8) out = zlib.inflateRawSync(body, { maxOutputLength: MAX_XML_BYTES });
  else throw new Error(`the zip entry uses unsupported compression method ${f.method}`);
  if (out.length !== f.size || zlib.crc32(out) !== f.crc) throw new Error("the zip entry does not match its recorded size and checksum");
  return out;
}

const NAMED_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };

function decodeEntities(s) {
  return s.replace(/&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|(amp|lt|gt|quot|apos));/g, (_, hex, dec, named) =>
    (named ? NAMED_ENTITIES[named] : String.fromCodePoint(hex ? parseInt(hex, 16) : Number(dec))));
}

function attributes(text) {
  const out = {};
  for (const m of text.matchAll(/([A-Za-z_][\w:.-]*)\s*=\s*"([^"]*)"/g)) out[m[1]] = decodeEntities(m[2]);
  return out;
}

// A comment is matched first, so markup inside one is not read.
const MARKUP = /<!--[\s\S]*?-->|<(\/?)(Weakness_Catalog|Weakness|Grouping|Category|View|Related_Weakness|Has_Member)((?:\s+[\w:.-]+\s*=\s*"[^"]*")*)\s*(\/?)>/g;
const ENTRY_KINDS = { Weakness: "weakness", Grouping: "grouping", Category: "grouping", View: "view" };

// Reads the CWE list into:
//   version, date   from the root element
//   entries         id -> { kind, name, abstraction, status, type }
//   members         view id -> the ids the view lists, in document order
//   memberOf        id -> the set of view ids that contain it
// A weakness belongs to a view that lists it, to a view in which it has a
// parent, and to a view in which a grouping lists it.
function parseRelease(xml) {
  const entries = new Map();
  const members = new Map();
  const memberOf = new Map();
  const join = (id, view) => {
    if (!memberOf.has(id)) memberOf.set(id, new Set());
    memberOf.get(id).add(view);
  };
  let root = null;
  let closed = false;
  let current = null;
  for (const m of xml.matchAll(MARKUP)) {
    const tag = m[2];
    if (!tag) continue;
    if (tag === "Weakness_Catalog") {
      if (m[1]) closed = true;
      else root = attributes(m[3]);
      continue;
    }
    if (m[1]) {
      if (ENTRY_KINDS[tag]) current = null;
      continue;
    }
    const a = attributes(m[3]);
    if (ENTRY_KINDS[tag]) {
      const id = `CWE-${a.ID}`;
      const entry = { kind: ENTRY_KINDS[tag], name: a.Name || "", abstraction: a.Abstraction || "", status: a.Status || "", type: a.Type || "" };
      entries.set(id, entry);
      if (entry.kind === "view") members.set(id, []);
      current = m[4] ? null : { id, kind: entry.kind };
    } else if (current && tag === "Related_Weakness") {
      if (a.Nature === "ChildOf") join(current.id, `CWE-${a.View_ID}`);
    } else if (current && tag === "Has_Member") {
      const member = `CWE-${a.CWE_ID}`;
      if (current.kind === "view") {
        members.get(current.id).push(member);
        join(member, current.id);
      } else {
        join(member, `CWE-${a.View_ID}`);
      }
    }
  }
  if (!root || !closed) throw new Error("the file is not a complete CWE list");
  return { version: root.Version || "", date: root.Date || "", entries, members, memberOf };
}

// year -> the view id of that year's Top 25.
function topViews(release) {
  const out = new Map();
  for (const [id, e] of release.entries) {
    const m = e.kind === "view" && /\bin the ([0-9]{4}) CWE Top 25\b/.exec(e.name);
    if (m) out.set(m[1], id);
  }
  return out;
}

// year -> the ids of that year's Top 25 view, in rank order.
function topLists(release) {
  return new Map([...topViews(release)].map(([year, view]) => [year, release.members.get(view) || []]));
}

// Reads the `_meta.view_*` fields, each written "CWE View <number> (<name>)".
function trackedViews(meta, release) {
  const views = [];
  const problems = [];
  for (const [field, id] of Object.entries(REQUIRED_VIEWS)) {
    const value = meta && meta[field];
    if (!String(value).startsWith(`CWE View ${id.slice(4)} (`)) {
      problems.push(`_meta.${field} is ${JSON.stringify(value)}; it must name ${id}`);
    }
  }
  for (const [field, value] of Object.entries(meta || {})) {
    if (!field.startsWith("view_")) continue;
    const m = /^CWE View ([0-9]+) \((.+)\)$/.exec(String(value));
    if (!m) { problems.push(`_meta.${field} is ${JSON.stringify(value)}; write it as "CWE View <number> (<name>)"`); continue; }
    const id = `CWE-${m[1]}`;
    const theirs = release.entries.get(id);
    if (!theirs || theirs.kind !== "view") { problems.push(`_meta.${field} names ${id}, which is not a view in the release`); continue; }
    if (theirs.name !== m[2]) problems.push(`_meta.${field} names ${id} ${JSON.stringify(m[2])}; the release names it ${JSON.stringify(theirs.name)}`);
    views.push(id);
  }
  return { views, problems };
}

function viewProblems(id, listed, release, tracked) {
  const problems = [];
  if (!Array.isArray(listed)) return [`${id} has no view_memberships list`];
  const actual = release.memberOf.get(id) || new Set();
  for (const v of listed) {
    const view = release.entries.get(v);
    if (!view || view.kind !== "view") problems.push(`${id} lists ${v} in view_memberships, which is not a view in the release`);
    else if (v === DICTIONARY_VIEW) continue;
    else if (view.type === "Implicit") problems.push(`${id} lists ${v} in view_memberships; the release does not enumerate the members of that view, so the membership cannot be checked`);
    else if (!actual.has(v)) problems.push(`${id} lists ${v} in view_memberships; the release does not put it in that view`);
  }
  for (const v of tracked) {
    if (actual.has(v) && !listed.includes(v)) problems.push(`${id} belongs to ${v} in the release, but view_memberships does not list it`);
  }
  return problems;
}

// The ranks to check are those of every year with a tracked Top 25 view, plus
// every year that an entry has a rank field for.
function rankYears(catalog, ids, release, tracked) {
  const problems = [];
  const years = new Set();
  const views = topViews(release);
  const newest = [...views.keys()].sort().pop();
  if (!newest) problems.push("the release has no CWE Top 25 view that this check can read, so the ranks cannot be checked");
  const carried = new Set();
  for (const id of ids) {
    for (const k of Object.keys(catalog[id] || {})) {
      const m = /^top_25_rank_(.+)$/.exec(k);
      if (m) carried.add(m[1]);
    }
  }
  for (const [year, view] of views) {
    if (tracked.includes(view)) years.add(year);
    else if (year === newest || carried.has(year)) problems.push(`no _meta.view_* field names ${view}, the ${year} CWE Top 25 view`);
  }
  for (const year of carried) {
    years.add(year);
    if (!views.has(year)) problems.push(`entries carry top_25_rank_${year}, and the release has no ${year} CWE Top 25 view`);
  }
  return { years, problems };
}

function rankProblems(id, entry, years, lists) {
  const problems = [];
  for (const year of years) {
    const list = lists.get(year);
    if (!list) continue;
    const field = `top_25_rank_${year}`;
    const theirs = list.indexOf(id) + 1 || null;
    if (entry[field] === undefined) problems.push(`${id} has no ${field}; the release gives ${theirs}`);
    else if (entry[field] !== theirs) problems.push(`${id} has ${field} ${JSON.stringify(entry[field])}; the release gives ${theirs}`);
  }
  return problems;
}

// Returns every divergence between the catalog and the release, unfiltered.
function findDivergences(catalog, release) {
  const ids = Object.keys(catalog).filter((k) => !k.startsWith("_"));
  const missing = [];
  const misnamed = [];
  const wrongAbstraction = [];
  const deprecated = [];
  const groupings = [];
  const other = [];

  const tracked = trackedViews(catalog._meta, release);
  const lists = topLists(release);
  const { years, problems: yearProblems } = rankYears(catalog, ids, release, tracked.views);
  other.push(...tracked.problems, ...yearProblems);
  for (const year of years) {
    const list = lists.get(year);
    if (list && (list.length === 0 || new Set(list).size !== list.length)) {
      other.push(`the ${year} CWE Top 25 view of the release is empty or lists an id twice, so its ranks cannot be checked`);
    }
    (list || []).forEach((id, i) => {
      if (!ids.includes(id)) other.push(`${id} has rank ${i + 1} in the ${year} CWE Top 25, and the catalog has no entry for it`);
    });
  }

  for (const id of ids) {
    const entry = catalog[id] || {};
    const ours = String(entry.name || "");
    if (!CWE_ID.test(id) || entry.id !== id) {
      other.push(`${id} has id ${JSON.stringify(entry.id)}; the key and the id must be the same CWE id`);
      continue;
    }
    const theirs = release.entries.get(id);
    if (!theirs || theirs.kind === "view") {
      missing.push({ id, ours, why: theirs ? `is the view ${JSON.stringify(theirs.name)}` : "does not exist" });
      continue;
    }
    if (ours !== theirs.name) misnamed.push({ id, ours, theirs: theirs.name });
    const abstraction = theirs.kind === "grouping" ? "Grouping" : theirs.abstraction;
    if (entry.abstraction !== abstraction) wrongAbstraction.push({ id, ours: entry.abstraction, theirs: abstraction });
    if (theirs.status === "Deprecated") deprecated.push({ id, ours });
    if (theirs.kind === "grouping") groupings.push({ id, ours });
    other.push(...rankProblems(id, entry, years, lists), ...viewProblems(id, entry.view_memberships, release, tracked.views));
  }
  return { ids, missing, misnamed, wrongAbstraction, deprecated, groupings, other };
}

function emptyBaseline() {
  return { names: {}, abstractions: {}, missing_ids: [], deprecated_ids: [], grouping_ids: [] };
}

// Each allowance covers one finding: a recorded name or abstraction excuses
// that value on that id only.
function checkCatalog(catalog, release, baseline, pin, baselineLabel = "the baseline file") {
  const d = findDivergences(catalog, release);
  const b = { ...emptyBaseline(), ...baseline };
  const problems = [...d.other];
  const recorded = (map, x) => Object.prototype.hasOwnProperty.call(map, x.id) && map[x.id] === x.ours;

  if (!d.ids.length) problems.push("the catalog has no entries");
  const releaseDate = catalog._meta && catalog._meta.cwe_version_release_date;
  if (releaseDate !== release.date) {
    problems.push(`_meta.cwe_version_release_date is ${JSON.stringify(releaseDate)}; CWE ${pin} is dated ${JSON.stringify(release.date)}`);
  }
  for (const x of d.misnamed.filter((m) => !recorded(b.names, m))) {
    problems.push(`${x.id} is named ${JSON.stringify(x.ours)}; CWE ${pin} names it ${JSON.stringify(x.theirs)}`);
  }
  for (const x of d.wrongAbstraction.filter((m) => !recorded(b.abstractions, m))) {
    problems.push(`${x.id} has abstraction ${JSON.stringify(x.ours)}; CWE ${pin} gives ${JSON.stringify(x.theirs)}`);
  }
  for (const x of d.missing.filter((m) => !b.missing_ids.includes(m.id))) {
    problems.push(`${x.id} (${JSON.stringify(x.ours)}) ${x.why} in CWE ${pin}`);
  }
  for (const x of d.deprecated.filter((m) => !b.deprecated_ids.includes(m.id))) {
    problems.push(`${x.id} (${JSON.stringify(x.ours)}) is deprecated in CWE ${pin}`);
  }
  for (const x of d.groupings.filter((m) => !b.grouping_ids.includes(m.id))) {
    problems.push(`${x.id} (${JSON.stringify(x.ours)}) is a grouping, not a weakness, in CWE ${pin}`);
  }

  const stale = (id, what) => problems.push(`${id} is recorded as ${what}, which is no longer the case; remove it from ${baselineLabel}`);
  for (const id of Object.keys(b.names)) {
    if (!d.misnamed.some((x) => x.id === id && x.ours === b.names[id])) stale(id, "a name divergence");
  }
  for (const id of Object.keys(b.abstractions)) {
    if (!d.wrongAbstraction.some((x) => x.id === id && x.ours === b.abstractions[id])) stale(id, "an abstraction divergence");
  }
  for (const id of b.missing_ids) if (!d.missing.some((x) => x.id === id)) stale(id, "absent from the release");
  for (const id of b.deprecated_ids) if (!d.deprecated.some((x) => x.id === id)) stale(id, "a deprecated id in the catalog");
  for (const id of b.grouping_ids) if (!d.groupings.some((x) => x.id === id)) stale(id, "a grouping in the catalog");

  return {
    problems,
    checked: d.ids.length,
    found: {
      names: d.misnamed.length,
      abstractions: d.wrongAbstraction.length,
      missing_ids: d.missing.length,
      deprecated_ids: d.deprecated.length,
      grouping_ids: d.groupings.length,
      other: d.other.length,
    },
  };
}

// Reads a release zip and confirms that it holds the pinned version.
function readRelease(zip, pin) {
  const release = parseRelease(readXmlFromZip(zip).toString("utf8"));
  if (release.version !== pin) throw new Error(`the file holds CWE ${release.version || "(no version)"}, not CWE ${pin}`);
  if (![...release.entries.values()].some((e) => e.kind === "weakness")) throw new Error("the file lists no weaknesses");
  return release;
}

async function loadRelease(pin) {
  if (!PIN_SHAPE.test(pin)) throw new Error(`_meta.cwe_version ${JSON.stringify(pin)} is not a release number`);
  const file = `cwec_v${pin}.xml.zip`;
  const cached = path.join(CACHE_DIR, file);
  let zip = null;
  try { zip = fs.readFileSync(cached); }
  catch (e) { if (e.code !== "ENOENT") throw e; }
  if (zip !== null) {
    try { return { release: readRelease(zip, pin), source: "cache" }; }
    catch { /* a cache file that cannot be read is fetched again */ }
  }
  const body = await fetchBuffer(`https://cwe.mitre.org/data/xml/${file}`);
  const release = readRelease(body, pin);
  fs.mkdirSync(CACHE_DIR, { recursive: true });
  fs.writeFileSync(cached, body);
  return { release, source: "network" };
}

function readBaseline() {
  try {
    const j = JSON.parse(fs.readFileSync(BASELINE, "utf8"));
    return {
      names: j.names || {},
      abstractions: j.abstractions || {},
      missing_ids: j.missing_ids || [],
      deprecated_ids: j.deprecated_ids || [],
      grouping_ids: j.grouping_ids || [],
    };
  } catch (e) {
    if (e.code === "ENOENT") return emptyBaseline();
    process.stderr.write(`[check-cwe-catalog-currency] cannot read the baseline: ${e.message}\n`);
    return null;
  }
}

async function main() {
  const catalog = JSON.parse(fs.readFileSync(CATALOG, "utf8"));
  const pin = catalog._meta && catalog._meta.cwe_version;
  if (!pin) {
    process.stderr.write("[check-cwe-catalog-currency] data/cwe-catalog.json has no _meta.cwe_version\n");
    process.exitCode = 1;
    return;
  }

  const baseline = readBaseline();
  if (!baseline) { process.exitCode = 1; return; }

  let loaded;
  try {
    loaded = await loadRelease(String(pin));
  } catch (e) {
    process.stderr.write(
      `[check-cwe-catalog-currency] COULD NOT VERIFY: ${e.message}\n` +
      "The catalog was not compared to anything. " +
      `Re-run with network access, or place cwec_v<version>.xml.zip under ${path.relative(ROOT, CACHE_DIR)}.\n`
    );
    process.exitCode = 2;
    return;
  }

  emit(`[check-cwe-catalog-currency] CWE ${pin} (${loaded.source}): ${loaded.release.entries.size} entries`);
  const baselineLabel = path.relative(ROOT, BASELINE).split(path.sep).join("/");
  const r = checkCatalog(catalog, loaded.release, baseline, pin, baselineLabel);
  emit(`  ids checked: ${r.checked}`);
  emit(`  divergences found: ${r.found.names} name(s), ${r.found.abstractions} abstraction(s), ${r.found.missing_ids} absent id(s), ${r.found.deprecated_ids} deprecated id(s), ${r.found.grouping_ids} grouping(s), ${r.found.other} rank, view or format problem(s)`);

  if (JSON_OUT) {
    process.stdout.write(JSON.stringify({
      ok: r.problems.length === 0, pin, source: loaded.source,
      checked: r.checked, problems: r.problems, found: r.found,
    }, null, 2) + "\n");
  }

  if (r.problems.length) {
    process.stderr.write(`[check-cwe-catalog-currency] FAIL: ${r.problems.length} problem(s) against CWE ${pin}:\n`);
    for (const p of r.problems) process.stderr.write(`  - ${p}\n`);
    process.stderr.write(
      "\nCorrect data/cwe-catalog.json to match the pinned release. A name, an abstraction, an absent id, a deprecated id or a grouping " +
      `can be recorded in ${baselineLabel} instead.\n`
    );
    process.exitCode = 1;
    return;
  }

  emit(`[check-cwe-catalog-currency] PASS: every id, name, abstraction, Top 25 rank and view membership agrees with CWE ${pin}, or is a recorded divergence`);
}

if (require.main === module) {
  main().catch((e) => {
    process.stderr.write(`[check-cwe-catalog-currency] ${e.stack || e.message}\n`);
    process.exitCode = 2;
  });
}

module.exports = { readXmlFromZip, parseRelease, topLists, findDivergences, checkCatalog, readRelease };
