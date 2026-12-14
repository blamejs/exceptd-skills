#!/usr/bin/env node
"use strict";

/**
 * Incident citation gate. Exit 0 when every citation is known, 1 when one is
 * not, 2 when the check could not run.
 *
 * Two kinds of citation are compared with tests/.incident-citations.json, the
 * list of ids whose page has been opened and read:
 *   1. a CISA publication id (AAyy-nnnX, ARyy-nnnX, TAyy-nnnX, ICSA-yy-nnn-nn,
 *      ICSMA-yy-nnn-nn, ICS-ALERT-yy-nnn-nn) in the shipped data, skills,
 *      manifest, library, scripts and top-level documents. Every one must be in the list.
 *      A token that starts like one of these ids and does not have its full
 *      shape is reported.
 *   2. a CVE id in a playbook, a skill, a hand-written data file, an index
 *      builder or a document. It must be in data/cve-catalog.json, as a key or
 *      an alias, or in the list with one line that says what the CVE is.
 *
 * CVE ids are not checked in data/cve-catalog.json and data/zeroday-lessons.json,
 * whose entries name other CVEs of the same product, in
 * data/attack-techniques.json, which holds MITRE's text, or in code outside
 * scripts/builders and scripts/backfill-theater-test.js, where an id can be an
 * example.
 *
 * Ids are compared without regard to case, so an advisory URL counts as a
 * citation, and a Unicode hyphen or dash counts as a hyphen. A list entry that
 * nothing cites is an error, and so is a listed CVE that the catalog holds. The
 * check is offline. It compares ids only and does not read the sentence around
 * a citation. An advisory entry with `only_in` is accepted in that file alone.
 *
 * Usage: node scripts/check-incident-citations.js [--json]
 */

const fs = require("node:fs");
const path = require("node:path");
const { trackedCveIds } = require("../lib/catalog-ids.js");

const ROOT = path.resolve(__dirname, "..");

// Scanned for advisory ids, relative to the repository root, together with every
// top-level .md file. CHANGELOG.md records past releases, and CLAUDE.md is a
// local file that the repository does not track.
const SCAN_DIRS = ["data", "skills", "lib", "scripts", "agents", "orchestrator", "bin", "sources/validators"];
const SKIP_DOCS = new Set(["CHANGELOG.md", "CLAUDE.md"]);
const SKIP_DIRS = new Set(["_indexes", "node_modules", "vendor"]);
// Scanned files whose CVE ids are not checked.
const CVE_SKIP = new Set(["data/cve-catalog.json", "data/zeroday-lessons.json", "data/attack-techniques.json"]);
// The only .js files whose CVE ids are checked.
const CVE_CODE = ["scripts/builders/", "scripts/backfill-theater-test.js"];

// Wider than the id shapes, so that a malformed id is read and reported.
const ADVISORY = /(?<![A-Za-z0-9])(?:(?:AA|AR|TA)(?:[0-9]{2}|20[0-9]{2})-+[A-Za-z0-9]+|(?:ICSM?A|ICS-ALERT)-+[0-9]+(?:-+[A-Za-z0-9]+){0,2})/gi;
const CVE = /(?<![A-Za-z0-9])CVE-+[0-9]+-+[0-9][A-Za-z0-9]*/gi;

// The AA, AR and TA letter is optional because CISA published AA23-108 without
// one. An ICS id ends in a letter when it names one revision.
const ADVISORY_ID = /^(?:(?:AA|AR|TA)[0-9]{2}-[0-9]{3}[A-Z]?|(?:ICSM?A|ICS-ALERT)-[0-9]{2}-[0-9]{3}-[0-9]{2}[A-Z]?)$/;
const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/;

// The soft hyphen, the minus sign and every Unicode dash.
const DASHES = /[\xAD\u{2212}\p{Pd}]/gu;
// Part of a UUID can look like the start of an advisory id.
const UUID = /(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])/gi;

/** Every match of a pattern in a text, in upper case, with its 1-based line. */
function findCitations(text, pattern) {
  const out = [];
  text.split("\n").forEach((line, i) => {
    const plain = line.replace(DASHES, "-").replace(UUID, " ");
    for (const m of plain.matchAll(pattern)) out.push({ id: m[0].toUpperCase(), line: i + 1 });
  });
  return out;
}

function advisoryUrl(id) {
  // The cisa.gov address of a TA page holds its date and title. This one redirects to it.
  if (id.startsWith("TA")) return `https://www.us-cert.gov/ncas/alerts/${id}`;
  const section = id.startsWith("AA") ? "cybersecurity-advisories"
    : id.startsWith("AR") ? "analysis-reports"
    : id.startsWith("ICSMA") ? "ics-medical-advisories"
    : id.startsWith("ICS-ALERT") ? "ics-alerts" : "ics-advisories";
  return `https://www.cisa.gov/news-events/${section}/${id.toLowerCase()}`;
}

function checksCves(file) {
  if (CVE_SKIP.has(file)) return false;
  return !file.endsWith(".js") || CVE_CODE.some((p) => file.startsWith(p));
}

function isCalendarDate(s) {
  if (typeof s !== "string" || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

/** Problems in the reviewed list itself. */
function listProblems(reviewed) {
  const problems = [];
  for (const [group, shape] of [["advisories", ADVISORY_ID], ["cves", CVE_ID]]) {
    const entries = reviewed && reviewed[group];
    if (!Array.isArray(entries)) {
      problems.push(`reviewed list: ${group} is not an array`);
      continue;
    }
    const seen = new Set();
    for (const e of entries) {
      const id = e && e.id;
      if (typeof id !== "string" || !shape.test(id)) {
        problems.push(`reviewed list: ${JSON.stringify(id)} is not a valid id for ${group}`);
        continue;
      }
      if (seen.has(id)) problems.push(`reviewed list: ${id} is listed twice`);
      seen.add(id);
      if (typeof e.title !== "string" || !e.title.trim() || /[\r\n]/.test(e.title)) {
        problems.push(`reviewed list: ${id} needs a one-line title`);
      }
      if (e.only_in !== undefined && (group !== "advisories" || typeof e.only_in !== "string" || !e.only_in)) {
        problems.push(`reviewed list: only_in of ${id} must be the path of one file, and only an advisory can have it`);
      }
      if (!isCalendarDate(e.checked)) {
        problems.push(`reviewed list: ${id} needs a checked date in the form YYYY-MM-DD`);
      }
    }
  }
  return problems;
}

/**
 * @param {{path: string, text: string}[]} files - repository-relative paths
 * @param {object} reviewed - parsed tests/.incident-citations.json
 * @param {object} catalog - parsed data/cve-catalog.json
 */
function checkCitations(files, reviewed, catalog) {
  const problems = listProblems(reviewed);
  const idsOf = (group) => new Set(
    (reviewed && Array.isArray(reviewed[group]) ? reviewed[group] : []).map((e) => e && e.id)
  );
  const advisories = idsOf("advisories");
  const onlyIn = new Map(
    (reviewed && Array.isArray(reviewed.advisories) ? reviewed.advisories : []).filter((e) => e && e.only_in).map((e) => [e.id, e.only_in])
  );
  const cves = idsOf("cves");
  const catalogued = trackedCveIds(catalog);
  const citedAdvisories = new Set();
  const citedCves = new Set();
  let advisoryCitations = 0;
  let cveCitations = 0;

  for (const f of files) {
    for (const c of findCitations(f.text, ADVISORY)) {
      advisoryCitations++;
      if (!ADVISORY_ID.test(c.id)) {
        problems.push(`${f.path}:${c.line}: ${c.id} does not have the shape of a CISA advisory id, such as AA23-320A or ICSA-23-348-15. Correct the citation`);
        continue;
      }
      if (onlyIn.has(c.id) && onlyIn.get(c.id) !== f.path) {
        problems.push(`${f.path}:${c.line}: ${c.id} is accepted in ${onlyIn.get(c.id)} only. The reviewed list says why. Correct the citation`);
        continue;
      }
      citedAdvisories.add(c.id);
      if (!advisories.has(c.id)) {
        problems.push(`${f.path}:${c.line}: ${c.id} is not in the reviewed list. Open ${advisoryUrl(c.id)}, confirm that the title fits the sentence, then add it or correct the citation`);
      }
    }
    if (!checksCves(f.path)) continue;
    for (const c of findCitations(f.text, CVE)) {
      cveCitations++;
      if (!CVE_ID.test(c.id)) {
        problems.push(`${f.path}:${c.line}: ${c.id} does not have the shape of a CVE id, such as CVE-2026-12345. Correct the citation`);
        continue;
      }
      citedCves.add(c.id);
      if (!catalogued.has(c.id) && !cves.has(c.id)) {
        problems.push(`${f.path}:${c.line}: ${c.id} is neither in data/cve-catalog.json nor in the reviewed list. Open its CVE record, confirm that it is the flaw the sentence describes, then add it or correct the citation`);
      }
    }
  }

  for (const id of advisories) {
    if (id && !citedAdvisories.has(id)) problems.push(`reviewed list: nothing cites ${id}, so remove it`);
  }
  for (const id of cves) {
    if (!id) continue;
    if (catalogued.has(id)) problems.push(`reviewed list: ${id} is in data/cve-catalog.json, so remove it`);
    else if (!citedCves.has(id)) problems.push(`reviewed list: no checked file cites ${id}, so remove it`);
  }
  return { problems, advisoryCitations, cveCitations, advisories: citedAdvisories.size, cves: citedCves.size };
}

/**
 * Throws when a scanned directory or manifest.json is absent, because a skipped
 * one would pass unread. This script is left out: its messages hold example ids.
 */
function scanFiles(root) {
  const files = [];
  const add = (p) => {
    const rel = path.relative(root, p).split(path.sep).join("/");
    if (rel !== "scripts/check-incident-citations.js") files.push({ path: rel, text: fs.readFileSync(p, "utf8") });
  };
  add(path.join(root, "manifest.json"));
  for (const e of fs.readdirSync(root, { withFileTypes: true })) {
    if (e.isFile() && e.name.endsWith(".md") && !SKIP_DOCS.has(e.name)) add(path.join(root, e.name));
  }
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(p); }
      else if (/\.(json|md|js)$/.test(e.name)) add(p);
    }
  };
  for (const d of SCAN_DIRS) walk(path.join(root, d));
  return files;
}

function main() {
  const json = process.argv.includes("--json");
  const reviewed = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", ".incident-citations.json"), "utf8"));
  const catalog = JSON.parse(fs.readFileSync(path.join(ROOT, "data", "cve-catalog.json"), "utf8"));
  const files = scanFiles(ROOT);
  const r = checkCitations(files, reviewed, catalog);

  if (json) {
    process.stdout.write(JSON.stringify({ ok: r.problems.length === 0, files: files.length, ...r }, null, 2) + "\n");
  } else {
    process.stdout.write(
      `[check-incident-citations] ${files.length} files: ${r.advisoryCitations} citations of ${r.advisories} CISA advisories, ` +
      `${r.cveCitations} citations of ${r.cves} CVEs\n`
    );
  }
  if (r.problems.length) {
    process.stderr.write(`[check-incident-citations] FAIL: ${r.problems.length} problem(s):\n`);
    for (const p of r.problems) process.stderr.write(`  - ${p}\n`);
    process.exitCode = 1;
    return;
  }
  if (!json) process.stdout.write("[check-incident-citations] PASS: every advisory and CVE that the gate reads is in the catalog or the reviewed list\n");
}

if (require.main === module) {
  try {
    main();
  } catch (e) {
    process.stderr.write(`[check-incident-citations] COULD NOT RUN: ${e.stack || e.message}\n`);
    process.exitCode = 2;
  }
}

module.exports = { ADVISORY, CVE, findCitations, advisoryUrl, listProblems, checkCitations, scanFiles };
